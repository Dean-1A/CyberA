"""Asset writes run inside the caller's project lock and ToolReceipt transaction."""

import re
from uuid import uuid4

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.mysql import insert

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.scope import namespace
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets.coverage import (
    EXCLUSION_CLAIM_PREFIX,
    run_probe,
)
from cyber_agent.scenarios.investigation.assets.identity import normalize
from cyber_agent.scenarios.investigation.assets.models import (
    OBSERVATION_CONDITION_FIELDS,
    ObservationArgumentsError,
    RecordExclusions,
    RecordObservations,
    RecordRiskCoverage,
)


def new_id(prefix):
    return f"{prefix}_{uuid4().hex}"


def revision(conn, project_id):
    return conn.execute(
        select(t.investigation_projects.c.asset_revision).where(
            t.investigation_projects.c.project_id == project_id
        )
    ).scalar_one()


def changed(conn, project_id):
    conn.execute(
        update(t.investigation_projects)
        .where(t.investigation_projects.c.project_id == project_id)
        .values(asset_revision=t.investigation_projects.c.asset_revision + 1)
    )


def asset_realm(conn, project_id):
    """The shared asset bucket the project was created in."""
    realm = conn.execute(
        select(t.investigation_projects.c.asset_realm).where(
            t.investigation_projects.c.project_id == project_id
        )
    ).scalar_one()
    if not realm:
        raise repo.SolvingConflict("project has no asset realm")
    return realm


def ensure_link(conn, table, **values):
    statement = insert(table).values(**values)
    conn.execute(statement.on_duplicate_key_update(pk_id=table.c.pk_id))


def require_assets(conn, project_id, ids):
    if len(set(ids)) != len(ids):
        raise repo.SolvingConflict("asset references must be unique")
    if not ids:
        return
    members = t.investigation_project_assets
    owned = set(
        conn.execute(
            select(members.c.asset_id).where(
                members.c.project_id == project_id, members.c.asset_id.in_(ids)
            )
        ).scalars()
    )
    if owned != set(ids):
        raise repo.SolvingConflict("asset belongs to another project or does not exist")


def identity_id(conn, realm, item):
    table = t.investigation_assets
    values = dict(
        id=new_id("a"),
        namespace=namespace(conn),
        realm_id=realm,
        kind=item.kind,
        identity_version=1,
        identity_digest=item.digest,
        identity_json=item.fields,
        label=item.label,
        created_at=utc_now(),
    )
    conn.execute(insert(table).values(**values).on_duplicate_key_update(id=table.c.id))
    row = (
        conn.execute(
            select(table).where(
                table.c.namespace == namespace(conn),
                table.c.realm_id == realm,
                table.c.kind == item.kind,
                table.c.identity_version == 1,
                table.c.identity_digest == item.digest,
            )
        )
        .mappings()
        .one()
    )
    if row["identity_json"] != item.fields:
        raise repo.SolvingConflict("asset identity digest collision")
    return row["id"]


def record_observations(conn, project, run, attempt, arguments):
    project.require_capability("asset_inventory")
    body = RecordObservations.model_validate(arguments)
    normalized = []
    for index, value in enumerate(body.observations):
        if value.context_ref:
            validate_fact_refs(conn, project.id, [], value.context_ref)
        try:
            normalized.append((value, normalize(value)))
        except ValueError as exc:
            raise ObservationArgumentsError(f"observations.{index}: {exc}") from None
    # Write-side gate (namespace intercept rule table): blocked hosts
    # never enter any bucket; allow rules override block for the same host.
    from cyber_agent.scenarios.investigation.assets import intercept

    blocked = intercept.blocked_hosts(
        conn,
        {
            topology.identities[topology.host_index].fields["host"]
            for _, topology in normalized
        },
    )
    if blocked:
        raise repo.SolvingConflict(
            "asset policy denies these hosts; omit them and retry: "
            + ", ".join(blocked)
        )
    realm = asset_realm(conn, project.id)
    # Scope tri-state (design §4.10): membership is judged from project declarations.
    from cyber_agent.scenarios.investigation.assets import scope as asset_scope

    declarations = asset_scope.load_declarations(conn, project.id)
    topology_states = [
        asset_scope.judge_topology(topology, declarations)
        for _, topology in normalized
    ]
    # Phase 1: insert every identity first, globally ordered by (kind, digest), so
    # concurrent projects lock shared rows in the same order (design §4.3, H2).
    unique = {
        (identity.kind, identity.digest): identity
        for _, topology in normalized
        for identity in topology.identities
    }
    identity_ids = {
        key: identity_id(conn, realm, unique[key]) for key in sorted(unique)
    }
    members = t.investigation_project_assets
    result = []
    for (value, topology), states in zip(normalized, topology_states, strict=True):
        ids = [identity_ids[(item.kind, item.digest)] for item in topology.identities]
        host_id = ids[topology.host_index]
        root_id = ids[topology.root_index] if topology.root_index is not None else None
        is_material = value.basis == "static_material"
        source_kind = "material_surface" if is_material else "agent_reported"
        target_role = "material" if is_material else "observed"
        now = utc_now()
        for index, (asset_id, identity) in enumerate(
            zip(ids, topology.identities, strict=True)
        ):
            existing = (
                conn.execute(
                    select(members).where(
                        members.c.project_id == project.id,
                        members.c.asset_id == asset_id,
                    )
                )
                .mappings()
                .one_or_none()
            )
            level = (
                ("root" if asset_id == root_id else "subdomain")
                if identity.kind == "domain" and root_id
                else None
            )
            actual_host = asset_id if identity.kind in {"domain", "ip"} else host_id
            if existing:
                if root_id and existing["root_asset_id"] not in (None, root_id):
                    raise repo.SolvingConflict(
                        "conflicting root-domain grouping; omit the root claim and retain the observation"
                    )
                upgrade = states[index] != "unknown"
                next_role = existing["role"]
                if index == topology.target_index:
                    # Live probes promote every role; static material promotes
                    # derived/imported rows without downgrading observed ones.
                    if target_role == "observed" or existing["role"] != "observed":
                        next_role = target_role
                conn.execute(
                    update(members)
                    .where(members.c.pk_id == existing["pk_id"])
                    .values(
                        role=next_role,
                        root_asset_id=root_id or existing["root_asset_id"],
                        domain_level=level or existing["domain_level"],
                        last_seen_at=now,
                        # Declarations may have grown since the first sighting;
                        # only ever upgrade unknown -> determined, never regress.
                        **(
                            {"scope_status": states[index]}
                            if upgrade and existing["scope_status"] == "unknown"
                            else {}
                        ),
                    )
                )
            else:
                conn.execute(
                    insert(members).values(
                        project_id=project.id,
                        asset_id=asset_id,
                        host_asset_id=actual_host,
                        root_asset_id=root_id,
                        domain_level=level,
                        role=target_role
                        if index == topology.target_index
                        else "derived",
                        scope_status=states[index],
                        first_seen_at=now,
                        last_seen_at=now,
                    )
                )
        for src, dst, kind in topology.relations:
            ensure_link(
                conn,
                t.investigation_asset_relations,
                id=new_id("ar"),
                project_id=project.id,
                src_asset_id=ids[src],
                dst_asset_id=ids[dst],
                kind=kind,
                basis="identity_v1",
            )
        asset_id = ids[topology.target_index]
        observation_id = new_id("o")
        fingerprints = {
            key: item
            for key, item in {
                "status_code": value.status_code,
                "page_title": value.page_title,
                "content_length": value.content_length,
                "technologies": [
                    entry.strip() for entry in value.technologies if entry.strip()
                ][:16],
            }.items()
            if item
        }
        conn.execute(
            insert(t.investigation_asset_observations).values(
                id=observation_id,
                project_id=project.id,
                asset_id=asset_id,
                run_id=run.run_id,
                attempt=attempt,
                intent_id=run.work_ref,
                summary=value.summary,
                source_kind=source_kind,
                attributes_json={
                    "source_kind": source_kind,
                    "root_domain": value.root_domain,
                    "resolved_ip": value.resolved_ip,
                    "parameters": [p.model_dump() for p in value.parameters],
                    **value.model_dump(include=set(OBSERVATION_CONDITION_FIELDS), exclude_none=True),
                    **({"method": value.method.upper()} if value.method else {}),
                    "conditions_source": {
                        "kind": source_kind, "observation_id": observation_id,
                        "run_id": run.run_id, "step_id": run.work_ref,
                    },
                    **fingerprints,
                    **carried_attrs(
                        conn,
                        project.id,
                        asset_id,
                        descriptor=value.descriptor,
                        material_ref=(
                            value.material_ref.model_dump(exclude_none=True)
                            if value.material_ref is not None
                            else None
                        ),
                    ),
                },
                created_at=now,
            )
        )
        ensure_link(
            conn,
            t.investigation_intent_assets,
            project_id=project.id,
            intent_id=run.work_ref,
            asset_id=asset_id,
            role="discovered",
        )
        result.append(
            {
                "client_ref": value.client_ref,
                "asset_id": asset_id,
                "observation_id": observation_id,
                "scope_status": (
                    states[topology.target_index] if states else "unknown"
                ),
            }
        )
    changed(conn, project.id)
    return {
        "saved": True,
        "asset_revision": revision(conn, project.id),
        "items": result,
    }


def carried_attrs(conn, project_id, asset_id, *, descriptor=None, material_ref=None):
    """Keep one-line purpose and material provenance on the newest observation.

    Later probes, exclusions and risk notes rarely restate them, and list views
    read only the latest observation, so omitted values carry forward.
    """
    if descriptor is None or material_ref is None:
        observations = t.investigation_asset_observations
        previous = conn.execute(
            select(observations.c.attributes_json)
            .where(
                observations.c.project_id == project_id,
                observations.c.asset_id == asset_id,
            )
            .order_by(observations.c.pk_id.desc())
            .limit(1)
        ).scalar_one_or_none() or {}
        if descriptor is None:
            descriptor = previous.get("descriptor")
        if material_ref is None:
            material_ref = previous.get("material_ref")
    carried = {}
    if descriptor:
        carried["descriptor"] = descriptor
    if material_ref:
        carried["material_ref"] = material_ref
    return carried


def descriptor_attr(conn, project_id, asset_id, descriptor=None):
    return carried_attrs(conn, project_id, asset_id, descriptor=descriptor)


def validate_fact_refs(conn, project_id, asset_ids, observation_ids):
    """Check Fact references without writing links or advancing revisions."""
    require_assets(conn, project_id, asset_ids)
    if len(set(observation_ids)) != len(observation_ids):
        raise repo.SolvingConflict("observation references must be unique")
    observations = t.investigation_asset_observations
    rows = (
        list(
            conn.execute(
                select(observations.c.id, observations.c.asset_id).where(
                    observations.c.project_id == project_id,
                    observations.c.id.in_(observation_ids),
                )
            ).mappings()
        )
        if observation_ids
        else []
    )
    if {r["id"] for r in rows} != set(observation_ids):
        raise repo.SolvingConflict(
            "observation belongs to another project or does not exist"
        )
    return rows


def link_fact(conn, project_id, fact_id, asset_ids, observation_ids):
    rows = validate_fact_refs(conn, project_id, asset_ids, observation_ids)
    for asset_id in sorted(set(asset_ids) | {r["asset_id"] for r in rows}):
        ensure_link(
            conn,
            t.investigation_fact_assets,
            project_id=project_id,
            fact_id=fact_id,
            asset_id=asset_id,
        )
    for observation_id in observation_ids:
        ensure_link(
            conn,
            t.investigation_fact_observations,
            project_id=project_id,
            fact_id=fact_id,
            observation_id=observation_id,
        )
    if asset_ids or observation_ids:
        changed(conn, project_id)


def fact_refs(conn, project_id, fact_id):
    result = {}
    for key, table, column in (
        ("asset_ids", t.investigation_fact_assets, "asset_id"),
        ("observation_ids", t.investigation_fact_observations, "observation_id"),
    ):
        result[key] = list(
            conn.execute(
                select(table.c[column])
                .where(table.c.project_id == project_id, table.c.fact_id == fact_id)
                .order_by(table.c.pk_id)
            ).scalars()
        )
    return result


def link_intent(conn, project_id, intent_id, asset_ids):
    require_assets(conn, project_id, asset_ids)
    for asset_id in asset_ids:
        ensure_link(
            conn,
            t.investigation_intent_assets,
            project_id=project_id,
            intent_id=intent_id,
            asset_id=asset_id,
            role="planned",
        )


def delete_products(conn, project_id):
    # Identity rows may be referenced elsewhere. A guarded orphan delete cannot
    # remove a shared identity while another membership still exists.
    ids = list(
        conn.execute(
            select(t.investigation_project_assets.c.asset_id).where(
                t.investigation_project_assets.c.project_id == project_id
            )
        ).scalars()
    )
    from sqlalchemy import inspect as sa_inspect

    inspector = sa_inspect(conn)
    for table in t.INVESTIGATION_PRODUCT_TABLES:
        if inspector.has_table(table.name):
            conn.execute(delete(table).where(table.c.project_id == project_id))
    from cyber_agent.security.repository import SecurityRepository

    SecurityRepository().delete_project(conn, project_id)
    if ids:
        members = t.investigation_project_assets
        conn.execute(
            delete(t.investigation_assets).where(
                t.investigation_assets.c.id.in_(ids),
                ~select(members.c.asset_id)
                .where(members.c.asset_id == t.investigation_assets.c.id)
                .exists(),
            )
        )


def latest_probe(conn, project_id, asset_id):
    """This project's most recent Run-made probe observation for one asset."""
    o = t.investigation_asset_observations
    return (
        conn.execute(
            select(o.c.id, o.c.summary)
            .where(o.c.project_id == project_id, o.c.asset_id == asset_id, run_probe(o))
            .order_by(o.c.pk_id.desc())
            .limit(1)
        )
        .mappings()
        .first()
    )


def record_exclusions(conn, project, run, attempt, arguments):
    """Append a coverage ledger entry backed by a real project probe."""
    project.require_capability("asset_inventory")
    body = RecordExclusions.model_validate(arguments)
    checked = []
    for value in body.exclusions:
        row = (
            conn.execute(
                select(
                    t.investigation_assets.c.id,
                    t.investigation_assets.c.kind,
                    t.investigation_assets.c.label,
                )
                .join(
                    t.investigation_project_assets,
                    t.investigation_project_assets.c.asset_id
                    == t.investigation_assets.c.id,
                )
                .where(
                    t.investigation_project_assets.c.project_id == project.id,
                    t.investigation_assets.c.id == value.asset_id,
                )
                .order_by(t.investigation_assets.c.pk_id)
            )
            .mappings()
            .first()
        )
        if row is None:
            raise repo.SolvingConflict(
                f"asset {value.asset_id} is not part of this project"
            )
        probe = latest_probe(conn, project.id, value.asset_id)
        if probe is None:
            raise repo.SolvingConflict(
                f"asset {value.asset_id} has no probe observation from this "
                "project yet — observe it at least once before excluding it"
            )
        checked.append((value, row, probe))
    result = []
    now = utc_now()
    for value, row, probe in checked:
        observation_id = new_id("o")
        conn.execute(
            insert(t.investigation_asset_observations).values(
                id=observation_id,
                project_id=project.id,
                asset_id=value.asset_id,
                run_id=run.run_id,
                attempt=attempt,
                intent_id=run.work_ref,
                summary=(
                    f"{EXCLUSION_CLAIM_PREFIX}{value.reason_code}] {row['kind']} "
                    f"{(row['label'] or '')[:80]}：{value.rationale[:160]}"
                ),
                source_kind="agent_exclusion",
                attributes_json={
                    "source_kind": "agent_exclusion",
                    "reason_code": value.reason_code,
                    "rationale": value.rationale,
                    "retest_when": value.retest_when,
                    "probe_observation_id": probe["id"],
                    **descriptor_attr(conn, project.id, value.asset_id),
                },
                created_at=now,
            )
        )
        result.append(
            {
                "asset_id": value.asset_id,
                "observation_id": observation_id,
            }
        )
    changed(conn, project.id)
    return {"exclusions": result, "asset_revision": revision(conn, project.id)}


def _coverage_gap(entry):
    """Advisory gap: a negative that rests on nothing, or a disposition with no reason."""
    if entry.outcome == "no_issue_found" and not entry.evidence:
        return "no_evidence"
    if entry.outcome in ("ruled_out", "not_applicable") and not entry.reason:
        return "no_reason"
    return None


# Evidence is free text; the ids it names must exist in this project.
EVIDENCE_REFS = re.compile(
    r"\b(?:(?P<fact>f\d{3,})|(?P<observation>o_[0-9a-f]{32})|(?P<traffic>\d{1,12}-[0-9a-f]{8}))\b"
)


def _missing_evidence_refs(conn, project_id, evidence):
    from cyber_agent.scenarios.investigation import traffic

    refs = {"fact": set(), "observation": set(), "traffic": set()}
    for match in EVIDENCE_REFS.finditer(evidence or ""):
        refs[match.lastgroup].add(match.group())
    missing = set(refs["fact"]) - set(conn.scalars(
        select(t.investigation_facts.c.id).where(
            t.investigation_facts.c.project_id == project_id,
            t.investigation_facts.c.id.in_(refs["fact"]),
        )
    )) if refs["fact"] else set()
    if refs["observation"]:
        missing |= refs["observation"] - set(conn.scalars(
            select(t.investigation_asset_observations.c.id).where(
                t.investigation_asset_observations.c.project_id == project_id,
                t.investigation_asset_observations.c.id.in_(refs["observation"]),
            )
        ))
    missing |= refs["traffic"] - traffic.known_ids(project_id, refs["traffic"])
    return sorted(missing)


def record_risk_coverage(conn, project, run, attempt, arguments):
    """Append risk-class coverage notes, negatives included, without a completion gate.

    Each row is a structured observation with source_kind=agent_dimension_outcome,
    which run_probe() already keeps out of probe evidence, so these never inflate
    asset coverage. Evidence ids that do not exist in this project reject the
    entry; missing evidence or reason is stored as a gap, not rejected.
    """
    project.require_capability("asset_inventory")
    body = RecordRiskCoverage.model_validate(arguments)
    members = set(
        conn.scalars(
            select(t.investigation_project_assets.c.asset_id).where(
                t.investigation_project_assets.c.project_id == project.id,
                t.investigation_project_assets.c.asset_id.in_(
                    {entry.asset_id for entry in body.entries}
                ),
            )
        )
    )
    if outside := sorted({entry.asset_id for entry in body.entries} - members):
        raise repo.SolvingConflict(
            "risk coverage applies to assets of this project: " + ", ".join(outside[:10])
        )
    for entry in body.entries:
        if entry.outcome == "no_issue_found" and (
            missing := _missing_evidence_refs(conn, project.id, entry.evidence)
        ):
            raise repo.SolvingConflict(
                f"{entry.asset_id}/{entry.risk_area}: evidence cites ids not found in this project: "
                + ", ".join(missing[:10])
            )
    now, result = utc_now(), []
    for entry in body.entries:
        observation_id = new_id("o")
        gap = _coverage_gap(entry)
        conn.execute(
            insert(t.investigation_asset_observations).values(
                id=observation_id,
                project_id=project.id,
                asset_id=entry.asset_id,
                run_id=run.run_id,
                attempt=attempt,
                intent_id=run.work_ref,
                summary=f"风险覆盖[{entry.risk_area}:{entry.outcome}]"
                + (f" 缺口：{gap}" if gap else ""),
                source_kind="agent_dimension_outcome",
                attributes_json={
                    "source_kind": "agent_dimension_outcome",
                    "risk_area": entry.risk_area,
                    "outcome": entry.outcome,
                    "evidence": entry.evidence,
                    "reason": entry.reason,
                    **({"gap": gap} if gap else {}),
                    **descriptor_attr(conn, project.id, entry.asset_id),
                },
                created_at=now,
            )
        )
        result.append(
            {
                "asset_id": entry.asset_id,
                "risk_area": entry.risk_area,
                "observation_id": observation_id,
                **({"gap": gap} if gap else {}),
            }
        )
    changed(conn, project.id)
    return {"risk_coverage": result, "asset_revision": revision(conn, project.id)}
