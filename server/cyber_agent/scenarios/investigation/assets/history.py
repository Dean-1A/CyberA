"""Per-asset observation history: what each Step saw of an asset, paged by
bytes, with Fact visibility for the current Goal."""

from sqlalchemy import func, or_, select

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets.coverage import NON_PROBE_SOURCES
from cyber_agent.scenarios.investigation.assets.models import (
    OBSERVATION_CONDITION_FIELDS,
)
from cyber_agent.scenarios.investigation.assets.service import require_assets

A = t.investigation_assets
OBS = t.investigation_asset_observations
R = t.investigation_asset_relations


def _history_fact_visibility(conn, project_id, goal_id):
    """Match FGS scope: current references and otherwise unlinked project Facts."""
    from cyber_agent.scenarios.investigation.fgs.context import subgoal_fact_ids

    current, linked = set(), set()
    for row in conn.execute(
        select(t.investigation_goals.c.id, t.investigation_goals.c.seed_facts_json)
        .where(t.investigation_goals.c.project_id == project_id)
    ).mappings():
        refs = set(row["seed_facts_json"] or [])
        linked.update(refs)
        if row["id"] == goal_id:
            current.update(refs)
    for row in conn.execute(
        select(t.investigation_subgoals.c.goal_id,
               t.investigation_subgoals.c.evidence_facts_json,
               t.investigation_subgoals.c.summary_basis_json)
        .where(t.investigation_subgoals.c.project_id == project_id)
    ).mappings():
        refs = subgoal_fact_ids(row)
        linked.update(refs)
        if row["goal_id"] == goal_id:
            current.update(refs)
    steps, edges, facts = repo.intents, repo.edges, repo.facts
    current_steps = select(steps.c.id).where(
        steps.c.project_id == project_id,
        or_(steps.c.goal_id == goal_id, steps.c.goal_id.is_(None)),
    )
    current_edges = select(edges.c.fact_id).where(
        edges.c.project_id == project_id, edges.c.intent_id.in_(current_steps)
    )
    all_edges = select(edges.c.fact_id).where(edges.c.project_id == project_id)
    current_targets = select(steps.c.to_fact_id).where(
        steps.c.project_id == project_id, steps.c.id.in_(current_steps),
        steps.c.to_fact_id.is_not(None),
    )
    all_targets = select(steps.c.to_fact_id).where(
        steps.c.project_id == project_id, steps.c.to_fact_id.is_not(None),
    )
    return or_(
        facts.c.id.in_(current), facts.c.id.in_(current_edges),
        facts.c.id.in_(current_targets),
        (~facts.c.id.in_(linked) & ~facts.c.id.in_(all_edges)
         & ~facts.c.id.in_(all_targets)),
    )


HISTORY_PAGE_BYTES = 64 * 1024


class _HistoryScope:
    """Visibility and revisions of one (project, Goal), computed once per call.

    The fact visibility stays a SQL condition; its Python-side inputs (Goal and
    SubGoal references) and the version aggregates are read here and shared by
    every asset of the same prompt build.
    """

    def __init__(self, conn, project_id, goal_id):
        repo.scope(conn, project_id)
        repo.record(conn, repo.goals, project_id, goal_id)
        self.project_id, self.goal_id = project_id, goal_id
        self.state = tuple(conn.execute(
            select(t.investigation_projects.c.asset_revision,
                   t.investigation_projects.c.frontier_revision)
            .where(t.investigation_projects.c.project_id == project_id)
        ).one())
        self.visible_steps = select(repo.intents.c.id).where(
            repo.intents.c.project_id == project_id,
            or_(repo.intents.c.goal_id == goal_id, repo.intents.c.goal_id.is_(None)),
        )
        self.fact_visibility = _history_fact_visibility(conn, project_id, goal_id)
        self.visible_fact_ids = select(repo.facts.c.id).where(
            repo.facts.c.project_id == project_id, self.fact_visibility)
        self.referenced_observations = select(
            t.investigation_fact_observations.c.observation_id
        ).where(
            t.investigation_fact_observations.c.project_id == project_id,
            t.investigation_fact_observations.c.fact_id.in_(self.visible_fact_ids))
        self.observation_visibility = or_(
            OBS.c.intent_id.in_(self.visible_steps),
            # Platform-written rows (DNS probes, imports, migrations) belong to
            # no Step: visible to every Goal.
            OBS.c.intent_id.like("system:%"),
            OBS.c.id.in_(self.referenced_observations))
        # Decide writes intentionally do not wake another Decide. Bind pages to
        # the actual visible evidence and links as well as normal asset writes:
        # appended rows move COUNT/MAX(pk_id); withdrawals move the third count.
        self.facts_state = tuple(conn.execute(
            select(func.count(), func.coalesce(func.max(repo.facts.c.pk_id), 0),
                   func.count(repo.facts.c.withdrawn_at))
            .where(repo.facts.c.project_id == project_id, self.fact_visibility)
        ).one())
        links = t.investigation_fact_observations
        self.links_state = tuple(conn.execute(
            select(func.count(), func.coalesce(func.max(links.c.pk_id), 0))
            .where(links.c.project_id == project_id,
                   links.c.fact_id.in_(self.visible_fact_ids))
        ).one())

    def visible(self, asset_id):
        return (OBS.c.project_id == self.project_id, OBS.c.asset_id == asset_id,
                self.observation_visibility)

    def versions(self, conn, asset_ids):
        from cyber_agent.scenarios.investigation.fgs.context import source_signature

        states = {row[0]: row[1:] for row in conn.execute(
            select(OBS.c.asset_id, func.count(), func.coalesce(func.max(OBS.c.pk_id), 0))
            .where(OBS.c.project_id == self.project_id, OBS.c.asset_id.in_(asset_ids),
                   self.observation_visibility)
            .group_by(OBS.c.asset_id)
        )}
        return {
            asset_id: source_signature({
                "schema_version": 3, "project_id": self.project_id,
                "goal_id": self.goal_id, "asset_id": asset_id,
                "revisions": list(self.state), "facts": list(self.facts_state),
                "observations": list(states.get(asset_id, (0, 0))),
                "links": list(self.links_state),
            })
            for asset_id in asset_ids
        }


def history(conn, project_id, goal_id, asset_id, *, cursor=0, limit=20,
            view_version=None, observation_id=None, offset=0, chars=4096):
    """Bounded, read-only evidence history; asset similarity is never causality.

    System observations have no Goal and are labelled as such. Agent observations
    need a visible Step or an explicit visible Fact reference. Original Goal and
    identity conditions remain attached; peer project inventory is never read.
    """
    scope = _HistoryScope(conn, project_id, goal_id)
    require_assets(conn, project_id, [asset_id])
    if cursor < 0 or not 1 <= limit <= 50:
        raise repo.SolvingConflict("invalid history page bounds")
    return _history_page(
        conn, scope, asset_id, scope.versions(conn, [asset_id])[asset_id],
        cursor=cursor, limit=limit, view_version=view_version,
        observation_id=observation_id, offset=offset, chars=chars,
        budget_bytes=HISTORY_PAGE_BYTES)


def history_many(conn, project_id, goal_id, asset_ids, *, limit=20,
                 budget_bytes=HISTORY_PAGE_BYTES):
    """First history page of each asset; visibility and versions are shared."""
    asset_ids = list(dict.fromkeys(asset_ids))
    if not asset_ids:
        return {}
    scope = _HistoryScope(conn, project_id, goal_id)
    require_assets(conn, project_id, asset_ids)
    if not 1 <= limit <= 50:
        raise repo.SolvingConflict("invalid history page bounds")
    versions = scope.versions(conn, asset_ids)
    return {
        asset_id: _history_page(
            conn, scope, asset_id, versions[asset_id], cursor=0, limit=limit,
            view_version=None, observation_id=None, offset=0, chars=4096,
            budget_bytes=budget_bytes)
        for asset_id in asset_ids
    }


def _history_page(conn, scope, asset_id, version, *, cursor, limit, view_version,
                  observation_id, offset, chars, budget_bytes):
    import json

    project_id, goal_id, state = scope.project_id, scope.goal_id, scope.state
    fact_visibility = scope.fact_visibility
    visible = scope.visible(asset_id)
    fact_observations = t.investigation_fact_observations
    if cursor and view_version is not None and view_version != version:
        return {"project_id": project_id, "goal_id": goal_id,
                "asset_id": asset_id, "view_version": version,
                "view_changed": True, "items": [], "next_cursor": 0,
                "reason": "asset or investigation evidence changed; restart history"}
    if observation_id is not None:
        if offset < 0 or not 1 <= chars <= 12000:
            raise repo.SolvingConflict("invalid observation slice bounds")
        observation = conn.execute(
            select(OBS).where(*visible, OBS.c.id == observation_id)
        ).mappings().first()
        if observation is None:
            raise repo.SolvingNotFound("observation is outside this project/Goal history")
        raw = json.dumps(repo.public_row(observation), ensure_ascii=False, default=str)
        end = min(len(raw), offset + chars)
        return {"project_id": project_id, "goal_id": goal_id, "asset_id": asset_id,
                "observation_id": observation_id, "view_version": version,
                "content": raw[offset:end], "offset": offset,
                "next_offset": end if end < len(raw) else None, "total_chars": len(raw),
                "coverage_effect": "read_only"}
    query = select(OBS).where(*visible)
    if cursor:
        query = query.where(OBS.c.pk_id < cursor)
    rows = list(conn.execute(
        query.order_by(OBS.c.pk_id.desc()).limit(limit + 1)
    ).mappings())
    source_goals = dict(conn.execute(
        select(repo.intents.c.id, repo.intents.c.goal_id).where(
            repo.intents.c.project_id == project_id,
            repo.intents.c.id.in_([row["intent_id"] for row in rows[:limit]]),
        )
    ).all())
    items = []
    identity = conn.execute(select(A.c.identity_json).where(A.c.id == asset_id)).scalar_one_or_none() or {}
    for row in rows[:limit]:
        attrs = row["attributes_json"] or {}
        source = ("system_dns" if row["intent_id"] == "system:dns" else
                  "imported" if row["intent_id"] == "system:import" else
                  "exclusion" if attrs.get("source_kind") == "agent_exclusion"
                  else "risk_coverage" if attrs.get("source_kind") == "agent_dimension_outcome"
                  else "material_surface" if attrs.get("source_kind") == "material_surface"
                  else "direct_step_observation")
        entry = repo.public_row(row)
        entry.update(source_kind=source, source_goal_id=source_goals.get(row["intent_id"]),
                     # Missing identity is unknown, never inferred from asset equality.
                     conditions={key: attrs.get(key) if key != "method" else attrs.get(key) or identity.get("method")
                                 for key in OBSERVATION_CONDITION_FIELDS},
                     conditions_source=attrs.get("conditions_source"),
                     method_source="observation" if attrs.get("method") else "asset_identity" if identity.get("method") else None,
                     read_more={"kind": "step", "id": row["intent_id"]}
                     if not (row["intent_id"] or "").startswith("system:")
                     else None)
        items.append(entry)
    source_kind = OBS.c.source_kind
    counts = conn.execute(
        select(OBS.c.intent_id, source_kind, func.count()).where(*visible)
        .group_by(OBS.c.intent_id, source_kind)
    ).all()
    direct_count = sum(n for step, kind, n in counts
                       if not (step or "").startswith("system:")
                       and kind not in NON_PROBE_SOURCES)
    material_count = sum(n for _, kind, n in counts if kind == "material_surface")
    facts = list(conn.execute(
        select(repo.facts.c.id, func.substr(repo.facts.c.claim, 1, 800).label("claim"),
               (func.length(repo.facts.c.claim) > 800).label("claim_truncated"),
               repo.facts.c.withdrawn_at,
               func.substr(repo.facts.c.withdrawn_reason, 1, 800).label("withdrawn_reason"))
        .join(t.investigation_fact_assets,
              (t.investigation_fact_assets.c.fact_id == repo.facts.c.id)
              & (t.investigation_fact_assets.c.project_id == repo.facts.c.project_id))
        .where(repo.facts.c.project_id == project_id,
               t.investigation_fact_assets.c.asset_id == asset_id,
               fact_visibility)
        .order_by(repo.facts.c.pk_id.desc()).limit(21)
    ).mappings())
    observation_refs = {}
    for fact, observation in conn.execute(
        select(fact_observations.c.fact_id, fact_observations.c.observation_id)
        .where(fact_observations.c.project_id == project_id,
               fact_observations.c.fact_id.in_([f["id"] for f in facts[:20]]))
        .order_by(fact_observations.c.pk_id)
    ):
        observation_refs.setdefault(fact, []).append(observation)
    relations = list(conn.execute(
        select(R.c.id, R.c.src_asset_id, R.c.dst_asset_id, R.c.kind, R.c.basis)
        .where(R.c.project_id == project_id,
               or_(R.c.src_asset_id == asset_id, R.c.dst_asset_id == asset_id))
        .order_by(R.c.pk_id).limit(51)
    ).mappings())
    result = {
        "project_id": project_id, "goal_id": goal_id, "asset_id": asset_id,
        "view_version": version, "view_changed": False,
        "asset_revision": state[0], "items": items,
        "next_cursor": rows[limit - 1]["pk_id"] if len(rows) > limit else None,
        "evidence_status": {
            "direct_step_observations": direct_count,
            "material_observations": material_count,
            "system_dns_observations": sum(n for step, _, n in counts if step == "system:dns"),
            "imported_observations": sum(n for step, _, n in counts if step == "system:import"),
            "exclusion_observations": sum(n for _, kind, n in counts if kind == "agent_exclusion"),
            "missing_direct_observation": direct_count == 0,
            "identity": "unknown unless explicitly recorded in source conditions",
        },
        "facts": [repo.public_row(row) | {"basis": "unknown",
                   "observation_ids": observation_refs.get(row["id"], []),
                   "read_more": {"kind": "fact", "id": row["id"]}}
                  for row in facts[:20]],
        "facts_truncated": len(facts) > 20,
        "relations": [dict(row) | {"evidence_role": "indirect_relation"}
                      for row in relations[:50]],
        "relations_truncated": len(relations) > 50,
        "coverage_effect": "read_only",
    }
    # Leave framing headroom beneath the 64 KiB tool response budget. Keep a
    # cursor for every omitted observation, and a scoped slice for oversized old
    # rows so identity/control conditions are never silently lost.
    result["budget_bytes"] = budget_bytes
    result["truncated"] = False
    while len(json.dumps(result, ensure_ascii=False, default=str).encode()) > budget_bytes - 512:
        result["truncated"] = True
        if len(result["items"]) > 1:
            result["items"].pop()
            result["next_cursor"] = rows[len(result["items"]) - 1]["pk_id"]
        elif result["relations"]:
            result["relations"].pop()
            result["relations_truncated"] = True
        elif result["facts"]:
            result["facts"].pop()
            result["facts_truncated"] = True
        elif not result["items"] or result["items"][0].get("conditions_truncated"):
            break  # Nothing left to cut: a smaller shared budget must still terminate.
        else:
            row = result["items"][0]
            result["items"][0] = {
                "id": row["id"], "source_kind": row["source_kind"],
                "source_goal_id": row["source_goal_id"],
                "summary": row["summary"][:800], "conditions_truncated": True,
                "read_more": {"view": "history", "asset_id": asset_id,
                              "observation_id": row["id"], "offset": 0},
            }
    return result
