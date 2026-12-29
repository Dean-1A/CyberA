"""Bounded working views over the immutable evidence graph, not a new graph store.

Offsets refer to JSON characters (not UTF-8 bytes); every response is additionally
byte-bounded. A node can always be reconstructed from its consecutive slices.
"""

import hashlib
import json
import re

from fastapi.encoders import jsonable_encoder

from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs.graph import dependency_blocks
from cyber_agent.scenarios.investigation.models import STEP_TITLE_CHARS
from cyber_agent.scenarios.investigation.prompting import tool_description

# Agents run on 1M-context models. Task text -- Step descriptions, SubGoal
# scope and criteria, Hints -- and closed work's conclusions stay whole; size
# is bounded by degrading whole items, never by cutting a field. Bulk material
# (Fact evidence) is read on demand.
DECIDE_PROMPT_BYTES = 128 * 1024
STRUCTURED_DECIDE_PROMPT_BYTES = 192 * 1024
PROMPT_BYTES = 64 * 1024
READ_BYTES = 64 * 1024
# Tool maximum of SubGoal summary and finish_decide summary.
NOTE_CHARS = 4000


def encode(value):
    return json.dumps(
        jsonable_encoder(value), ensure_ascii=False, separators=(",", ":")
    )


def short(value, limit=400):
    text = str(value or "")
    return (
        text
        if len(text) <= limit
        else text[:limit] + tool_description("get_node.truncated_hint")
    )


# Dispatcher's error code for a result the Server rejected after the Agent stopped.
CALLBACK_REJECTED = "callback_rejected"


def rejected_finish(runs, intent_id):
    """Why the server rejected this task's last finish, when that ended the attempt.

    The next attempt resumes the same session but never saw the rejection.
    """
    last = next(
        (
            run
            for run in reversed(list(runs))
            if run.work_ref == intent_id and run.task_kind != "decide"
        ),
        None,
    )
    if (
        last is None
        or last.status != "failed"
        or last.context.get("dispatcher_error_code") != CALLBACK_REJECTED
    ):
        return None
    return "上次收尾被拒：" + short(last.error_detail or CALLBACK_REJECTED, NOTE_CHARS)


def product_ids(step):
    """Modern product edges and the legacy terminal Fact share one contract."""
    return list(dict.fromkeys(
        fid for fid in [*(step.get("produced") or []), step.get("to")]
        if fid and fid not in {"origin", "goal"}
    ))


CORRECTION = re.compile(r"由 (f\d+) 更正")


def correction_reason(fact_id):
    """The withdrawal reason record_fact corrects writes for the Fact it replaces."""
    return f"由 {fact_id} 更正"


def corrected_by(fact):
    """The Fact that replaced this withdrawn one through record_fact corrects."""
    match = fact.get("withdrawn_at") and CORRECTION.fullmatch(
        fact.get("withdrawn_reason") or ""
    )
    return match[1] if match else None


def subgoal_fact_ids(subgoal):
    basis = subgoal.get("summary_basis") or subgoal.get("summary_basis_json") or {}
    return set(subgoal.get("evidence_facts") or subgoal.get("evidence_facts_json") or []) | set(basis.get("fact_ids") or [])


def scoped(detail, goal_id):
    goal = next((g for g in detail["goals"] if g["id"] == goal_id), None)
    if goal is None:
        raise repo.SolvingNotFound("Goal does not exist")
    steps = [i for i in detail["intents"] if i.get("goal_id") in (None, goal_id)]
    subgoals = [s for s in detail.get("subgoals", []) if s["goal_id"] == goal_id]
    refs = set(goal.get("seed_facts") or [])
    for step in steps:
        refs.update(step.get("from_facts") or [])
        refs.update(step.get("produced") or [])
        if step.get("to"):
            refs.add(step["to"])
    for sg in subgoals:
        refs.update(subgoal_fact_ids(sg))
    for primitive in detail.get("primitives") or []:
        if (
            isinstance(primitive, dict)
            and (primitive.get("status") or "active") == "active"
            and primitive.get("source_fact_id")
        ):
            refs.add(primitive["source_fact_id"])
    for opp in detail.get("chain_opportunities") or []:
        if isinstance(opp, dict):
            refs.update(opp.get("source_fact_ids") or [])
            refs.update(opp.get("fact_ids") or [])
    # Unlinked facts are project-level evidence. Historical linked facts are
    # visible only when explicitly referenced by the current Goal's work.
    all_linked = set()
    for step in detail["intents"]:
        all_linked.update(step.get("from_facts") or [])
        all_linked.update(step.get("produced") or [])
        if step.get("to"):
            all_linked.add(step["to"])
    for sg in detail.get("subgoals", []):
        all_linked.update(subgoal_fact_ids(sg))
    for other in detail["goals"]:
        all_linked.update(other.get("seed_facts") or [])
    facts = [f for f in detail["facts"] if f["id"] in refs or f["id"] not in all_linked]
    return goal, subgoals, steps, facts


def source_signature(value):
    """Content fingerprint; a display timestamp alone is never a source version."""
    raw = json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), default=jsonable_encoder
    )
    return hashlib.sha256(raw.encode()).hexdigest()


def summary_basis_status(subgoal, facts, *, fact_signatures=None):
    basis = subgoal.get("summary_basis") or subgoal.get("summary_basis_json")
    if not basis:
        return {"status": "unknown", "invalid_reasons": ["摘要依据版本未知"]}
    reasons = list(basis.get("invalid_reasons") or [])
    if basis.get("scope_signature") and basis["scope_signature"] != source_signature(
        {
            "description": subgoal.get("description"),
            "success_criteria": subgoal.get("success_criteria"),
        }
    ):
        reasons.append("摘要适用范围变化")
    for fid, signature in basis.get("fact_signatures", {}).items():
        fact = facts.get(fid)
        if fact is None:
            reasons.append(f"依据 {fid} 不在当前可见范围")
        elif fact.get("withdrawn_at"):
            reasons.append(f"依据 {fid} 已撤回")
        elif (
            fact_signatures[fid]
            if fact_signatures is not None
            else source_signature(fact)
        ) != signature:
            reasons.append(f"依据 {fid} 内容变化")
    return {"status": "stale" if reasons else "valid", "invalid_reasons": reasons}


def step_state(step):
    execution = step.get("execution") or {}
    return (
        "closed"
        if step.get("concluded_at")
        else "awaiting_replan"
        if execution.get("awaiting_replan")
        else "running"
        if step.get("claimed_run_id")
        else "open"
    )


def step_title(step):
    """The Step's one-line direction; older Steps fall back to the first
    sentence of their description."""
    if step.get("title"):
        return step["title"]
    lines = (step.get("description") or "").strip().splitlines() or [""]
    first = re.split(r"[。；;]", lines[0], maxsplit=1)[0].strip()
    return first[:STEP_TITLE_CHARS]


def closed_outcome(step):
    execution = step.get("execution") or {}
    return "abandoned" if execution.get("abandoned") else execution.get("outcome")


def direction_key(title):
    """Canonical direction fingerprint: case-folded, whitespace collapsed, every digit
    run replaced by '#', so the same work on another id or path collides."""
    return re.sub(r"\d+", "#", " ".join(title.casefold().split()))


REPEAT_THRESHOLD = 3


def repeated_directions(
    steps,
    finding_step_ids,
    *,
    limit=3,
    hypotheses=None,
    hypothesis_tree_active=False,
):
    """Directions closed at least REPEAT_THRESHOLD times without any of those
    Steps reporting a Finding. Abandoned Steps do not count as attempts.

    When ``hypothesis_tree_active`` is enabled with explicit ``hypotheses``,
    Steps explicitly linked to a Hypothesis are governed by the Hypothesis Tree
    and excluded from title folding, while unlinked Steps remain covered so
    creating a single unrelated Hypothesis never blinds repetition detection.
    """
    linked_step_ids = set()
    if hypothesis_tree_active and hypotheses:
        for hyp in hypotheses:
            if isinstance(hyp, dict):
                linked_step_ids.update(hyp.get("linked_step_ids") or ())
    groups = {}
    for step in steps:
        if not step.get("concluded_at") or closed_outcome(step) == "abandoned":
            continue
        if step["id"] in linked_step_ids:
            continue
        title = step_title(step)
        if title:
            groups.setdefault(direction_key(title), []).append(step)
    result = []
    for group in groups.values():
        if len(group) < REPEAT_THRESHOLD:
            continue
        if any(step["id"] in finding_step_ids for step in group):
            continue
        result.append(
            {
                "title": step_title(group[0]),
                "step_ids": [step["id"] for step in group][-8:],
                "attempts": len(group),
            }
        )
    result.sort(key=lambda item: -item["attempts"])
    return result[:limit]


def primitives_summary(primitives, *, limit=32):
    """Compact structured summary of active Attack Primitives for Decide."""
    active = [
        p
        for p in (primitives or [])
        if isinstance(p, dict) and (p.get("status") or "active") == "active"
    ]
    if not active:
        return None
    by_kind = {}
    for p in active:
        kind = p.get("kind") or "unknown"
        by_kind[kind] = by_kind.get(kind, 0) + 1
    items = []
    for p in active[:limit]:
        entry = {
            "id": p["id"],
            "kind": p["kind"],
            "subtype": p.get("subtype"),
            "summary": short(p.get("summary"), 240),
        }
        if p.get("account_slot"):
            entry["account_slot"] = p["account_slot"]
        if p.get("asset_id"):
            entry["asset_id"] = p["asset_id"]
        if p.get("source_fact_id"):
            entry["source_fact_id"] = p["source_fact_id"]
        if p.get("verified_targets"):
            entry["verified_targets"] = list(p["verified_targets"])[:16]
        items.append(entry)
    result = {
        "total": len(active),
        "by_kind": by_kind,
        "items": items,
    }
    if len(active) > limit:
        result["omitted"] = len(active) - limit
    return result


def chain_opportunities_summary(opportunities, *, limit=16):
    """Compact structured summary of Reactive Chain Matcher opportunities for Decide."""
    normalized = []
    for opp in opportunities or []:
        if hasattr(opp, "to_dict"):
            normalized.append(opp.to_dict())
        elif isinstance(opp, dict):
            normalized.append(opp)
    if not normalized:
        return None
    items = [
        {
            "opportunity_key": opp.get("opportunity_key") or opp.get("id"),
            "rule": opp.get("rule"),
            "title": short(opp.get("title"), 160),
            "summary": short(opp.get("summary"), 240),
            "primitive_ids": list(opp.get("primitive_ids") or [])[:8],
            "asset_ids": list(opp.get("asset_ids") or [])[:8],
            "source_fact_ids": list(
                opp.get("source_fact_ids") or opp.get("fact_ids") or []
            )[:8],
            "recommended_action": short(opp.get("recommended_action"), 240),
            "priority": opp.get("priority", 9),
        }
        for opp in normalized[:limit]
    ]
    result = {"total": len(normalized), "items": items}
    if len(normalized) > limit:
        result["omitted"] = len(normalized) - limit
    return result


def hypotheses_summary(hypotheses, goal_id=None, *, limit=24):
    """Compact structured Hypothesis Tree summary for Decide."""
    if not hypotheses:
        return None
    if isinstance(hypotheses, dict) and "roots" in hypotheses and "counts" in hypotheses:
        tree = hypotheses
    else:
        from cyber_agent.scenarios.investigation.hypotheses import (
            build_hypothesis_tree_view,
        )

        tree = build_hypothesis_tree_view(list(hypotheses), goal_id=goal_id)
    if not tree.get("counts", {}).get("total"):
        return None
    return {
        "goal_id": tree.get("goal_id", goal_id),
        "counts": tree["counts"],
        "open_summary": list(tree.get("open_summary") or [])[:limit],
        "refuted_summary": list(tree.get("refuted_summary") or [])[:limit],
        "confirmed_summary": list(tree.get("confirmed_summary") or [])[:limit],
        "roots": list(tree.get("roots") or [])[:limit],
    }


def decide_context_extras(
    detail,
    goal_id,
    *,
    steps=None,
    finding_step_ids=(),
    capabilities=(),
    capability_flags=None,
):
    """Build optional structured primitives, hypotheses, chain_opportunities, and
    dedup fields for Decide from ``detail``.

    Legacy projects without hypotheses retain ``repeated_directions``; projects
    with an active Hypothesis Tree prefer ``hypotheses`` over blind title folding.
    """
    flags = capability_flags if isinstance(capability_flags, dict) else {}
    extras = {}

    if flags.get("primitive_graph", True) and detail.get("primitives"):
        summary = primitives_summary(detail.get("primitives"))
        if summary is not None:
            extras["primitives"] = summary

    if flags.get("chain_matcher", True) and detail.get("chain_opportunities"):
        summary = chain_opportunities_summary(detail.get("chain_opportunities"))
        if summary is not None:
            extras["chain_opportunities"] = summary

    hyp_enabled = bool(flags.get("hypothesis_tree", True)) and (
        not capabilities or "hypothesis_tree" in capabilities
    )
    hyp_data = detail.get("hypotheses")
    if hyp_enabled and hyp_data:
        summary = hypotheses_summary(hyp_data, goal_id=goal_id)
        if summary is not None:
            extras["hypotheses"] = summary

    target_steps = steps
    if target_steps is None and any(
        g.get("id") == goal_id for g in (detail.get("goals") or [])
    ):
        _, _, target_steps, _ = scoped(detail, goal_id)
    if target_steps:
        repeated = repeated_directions(
            target_steps,
            set(finding_step_ids),
            hypotheses=hyp_data if "hypotheses" in extras else None,
            hypothesis_tree_active="hypotheses" in extras,
        )
        if repeated:
            extras["repeated_directions"] = repeated
    return extras


def fact_only_steps(steps, finding_step_ids, *, withdrawn_fact_ids=(), limit=10):
    """Concluded, non-abandoned Steps that produced active Facts but zero
    Findings: surfaces proved-but-unregistered leads."""
    withdrawn = set(withdrawn_fact_ids)
    candidates = []
    for step in steps:
        if not step.get("concluded_at") or closed_outcome(step) == "abandoned":
            continue
        if step["id"] in finding_step_ids:
            continue
        active_facts = [
            fid for fid in product_ids(step) if fid not in withdrawn
        ]
        if not active_facts:
            continue
        candidates.append((step, active_facts))
    candidates.sort(
        key=lambda pair: (str(pair[0].get("concluded_at") or ""), pair[0]["id"]),
        reverse=True,
    )
    return [
        {
            "step_id": step["id"],
            "title": step_title(step),
            "fact_ids": active_facts[:5],
            "fact_count": len(active_facts),
        }
        for step, active_facts in candidates[:limit]
    ]


def split_operator_hints(view):
    """Move Hint text out of a working view, in place, and return it by id.

    Hints are the operator's own words (the /hints route, project creation,
    login decisions); everything else in the view is Agent-written or
    target-derived. The caller wraps the view as untrusted data and shows the
    returned Hints beside it as instructions. Each Hint keeps its id and a
    ``content_ref`` where its text was."""
    hints = {}

    def take(entry):
        if isinstance(entry, dict) and entry.get("id") is not None and "content" in entry:
            hints.setdefault(entry["id"], entry.pop("content"))
            entry["content_ref"] = "operator_hints"

    def walk(node):
        if isinstance(node, dict):
            if node.get("kind") == "hint":
                take(node)
            for key, value in node.items():
                if key == "hints" and isinstance(value, list):
                    for entry in value:
                        take(entry)
                else:
                    walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(view)
    return hints


SIBLING_BRIEF_ROWS = 8
SIBLING_BRIEF_TITLE_CHARS = 120
SIBLING_BRIEF_FACTS = 3


def sibling_brief(step, steps):
    """Compact coordination snapshot of the other Steps under this Goal for an
    Execute run: what is in flight, who holds the project
    browser, and what recently closed with which Facts, so the worker does not
    spend turns reading sibling traces just to coordinate. Predecessors are
    already shown in full and are skipped. Titles are agent-authored; the DAST
    prompt fences the whole graph as untrusted data (scenario._graph_block)."""
    skip = {step["id"], *(step.get("depends_on") or [])}
    others = [s for s in steps if s["id"] not in skip]
    in_flight = [s for s in others if not s.get("concluded_at")]
    in_flight.sort(key=lambda s: (step_state(s) != "running", str(s["id"])))
    closed = [
        s
        for s in others
        if s.get("concluded_at") and closed_outcome(s) != "abandoned"
    ]
    closed.sort(key=lambda s: (str(s["concluded_at"]), s["id"]), reverse=True)
    if not in_flight and not closed:
        return None

    def title(s):
        return step_title(s)[:SIBLING_BRIEF_TITLE_CHARS]

    lines = []
    for s in in_flight[:SIBLING_BRIEF_ROWS]:
        tags = [step_state(s)]
        if s.get("requires_browser"):
            tags.append("browser")
        lines.append(f"{s['id']} [{', '.join(tags)}] {title(s)}")
    for s in closed[:SIBLING_BRIEF_ROWS]:
        facts = product_ids(s)
        produced = f" -> {', '.join(facts[:SIBLING_BRIEF_FACTS])}" if facts else ""
        more = "…" if len(facts) > SIBLING_BRIEF_FACTS else ""
        lines.append(f"{s['id']} [{closed_outcome(s) or 'closed'}] {title(s)}{produced}{more}")
    brief = {
        "in_flight": len(in_flight),
        "recently_closed": len(closed),
        "rows": "\n".join(lines),
    }
    omitted = max(0, len(in_flight) - SIBLING_BRIEF_ROWS) + max(
        0, len(closed) - SIBLING_BRIEF_ROWS
    )
    if omitted:
        brief["omitted"] = omitted
    return brief


def step_links(step, by_id):
    blocked = [] if step.get("concluded_at") else dependency_blocks(step, by_id)
    return {
        **({"depends_on": list(step["depends_on"])} if step.get("depends_on") else {}),
        **({"blocked_by": blocked} if blocked else {}),
    }


def step_summary(step, by_id, *, brief=False):
    """Step view; `brief` is the in-flight row of a Decide SubGoal card. The
    description is whole, and a closed Step's checkpoint is its conclusion, so
    it is whole too. Size is bounded by dropping whole items, oldest closed
    work first. `by_id` maps every Step id in scope to its Step."""
    execution = step.get("execution") or {}
    checkpoint = execution.get("checkpoint")
    resume_reason = execution.get("resume_reason")
    summary = checkpoint or "" if step.get("concluded_at") else short(checkpoint, 800)
    links = step_links(step, by_id)
    resource_wait = (
        {"resource_wait": step["resource_wait"]} if step.get("resource_wait") else {}
    )
    resume_field = (
        {"resume_reason": short(resume_reason, 800)} if resume_reason else {}
    )
    if brief:
        return {
            "id": step["id"],
            "state": step_state(step),
            "priority": step.get("priority", 0),
            "requires_browser": step.get("requires_browser"),
            **resource_wait,
            **({"outcome": execution["outcome"]} if execution.get("outcome") else {}),
            **({"title": step["title"]} if step.get("title") else {}),
            "description": step["description"],
            **({"summary": summary} if summary else {}),
            **resume_field,
            **links,
        }
    return {
        "kind": "step",
        "id": step["id"],
        **(
            {"followup_finding_id": step["followup_finding_id"]}
            if step.get("followup_finding_id")
            else {}
        ),
        "subgoal_id": step.get("sub_goal_id"),
        **({"title": step["title"]} if step.get("title") else {}),
        "description": step["description"],
        "priority": step.get("priority", 0),
        "requires_browser": step.get("requires_browser"),
        **resource_wait,
        "state": step_state(step),
        "outcome": execution.get("outcome"),
        "from_facts": step.get("from_facts", [])[:8],
        "from_fact_count": len(step.get("from_facts", [])),
        "produced": product_ids(step)[:8],
        "produced_count": len(product_ids(step)),
        "target_asset_ids": step.get("target_asset_ids", [])[:16],
        "summary": summary,
        **resume_field,
        **links,
    }


CARD_OPEN_STEPS = 16
CARD_CLOSED_STEPS = 12


def compact_card(card):
    return {
        "kind": "subgoal",
        "id": card["id"],
        "status": card["status"],
        "description": card["description"],
        "success_criteria": card["success_criteria"],
        "unfinished_steps": card["unfinished_steps"],
        "open_step_ids": [step["id"] for step in card["open_steps"]],
        **{
            key: card[key]
            for key in ("open_steps_omitted", "new_facts_since_summary", "revisions")
            if key in card
        },
        "details": f"get_graph(subgoal_id={card['id']})",
    }


def subgoal_summary(sg, steps, facts=None, *, expand=False, by_id=None):
    """SubGoal card. `expand` is an open line in the Decide overview: its
    unfinished Steps inline, and how much branch evidence postdates the
    summary. `facts` maps Fact id to Fact and is read only when expanding."""
    attached = [i for i in steps if i.get("sub_goal_id") == sg["id"]]
    by_id = by_id or {item["id"]: item for item in steps}
    unfinished = [i for i in attached if not i.get("concluded_at")]
    summary = sg.get("summary") or sg.get("reason")
    basis_status = summary_basis_status(sg, facts or {})
    card = {
        "kind": "subgoal",
        "id": sg["id"],
        "status": sg["status"],
        "description": sg["description"],
        "success_criteria": sg.get("success_criteria"),
        "summary": None
        if basis_status["status"] == "stale"
        else (short(summary, NOTE_CHARS) or None)
        if expand
        else summary,
        "summary_basis_status": basis_status,
        "evidence_fact_ids": sg.get("evidence_facts", [])[:8],
        "evidence_fact_count": len(sg.get("evidence_facts", [])),
        "steps": len(attached),
        "unfinished_steps": len(unfinished),
    }
    revisions = sg.get("revisions") or []
    if revisions:
        # Replaced wording stays readable through get_node(kind=subgoal).
        card["revisions"] = len(revisions)
        card["last_revision_reason"] = short(revisions[-1].get("reason"), 200)
    if expand:
        card["open_steps"] = [
            step_summary(step, by_id, brief=True)
            for step in unfinished[:CARD_OPEN_STEPS]
        ]
        if len(unfinished) > CARD_OPEN_STEPS:
            card["open_steps_omitted"] = len(unfinished) - CARD_OPEN_STEPS
        # What this line already tried: one line per closed Step, newest first.
        closed = sorted(
            (i for i in attached if i.get("concluded_at")),
            key=lambda i: i["concluded_at"],
            reverse=True,
        )
        if closed:
            card["closed_steps"] = [
                {"id": i["id"], "title": step_title(i), "outcome": closed_outcome(i)}
                for i in closed[:CARD_CLOSED_STEPS]
            ]
            if len(closed) > CARD_CLOSED_STEPS:
                card["closed_steps_omitted"] = len(closed) - CARD_CLOSED_STEPS
        since = sg.get("updated_at")
        if facts is not None and since is not None:
            produced = {fid for step in attached for fid in product_ids(step)}
            card["new_facts_since_summary"] = sum(
                (fact := facts.get(fid)) is not None
                and not fact.get("withdrawn_at")
                and fact.get("created_at") is not None
                and fact["created_at"] > since
                for fid in produced
            )
        return card
    blocked = [
        {"step_id": step["id"], **block}
        for step in unfinished
        for block in dependency_blocks(step, by_id)
    ][:8]
    depends = [
        {"step_id": step["id"], "depends_on": list(step["depends_on"])}
        for step in unfinished
        if step.get("depends_on")
    ][:8]
    return {
        **card,
        "active_step_ids": [i["id"] for i in unfinished][:4],
        **({"depends_on": depends} if depends else {}),
        **({"blocked_by": blocked} if blocked else {}),
    }


def fact_summary(fact):
    item = {"kind": "fact", "id": fact["id"], "claim": fact.get("claim")}
    if fact.get("asset_ids"):
        item["asset_ids"] = fact["asset_ids"][:16]
    artifacts = fact.get("artifacts") or []
    if artifacts:
        item["artifacts"] = artifacts[:8]
    return item


WAKE_ITEMS = 32


def fact_producers(steps):
    return {
        fact_id: step
        for step in steps
        for fact_id in product_ids(step)
        if fact_id and fact_id != "origin"
    }


def attributed(item, producer):
    """Name the Step, and its SubGoal, that produced a Fact item."""
    if producer:
        item["step_id"] = producer["id"]
        if producer.get("sub_goal_id"):
            item["subgoal_id"] = producer["sub_goal_id"]
    return item


def wake_view(detail, sources, capabilities=()):
    facts = {f["id"]: f for f in detail.get("facts") or []}
    steps = {i["id"]: i for i in detail.get("intents") or []}
    hints = {h["id"]: h for h in detail.get("hints") or []}
    primitives = {p["id"]: p for p in detail.get("primitives") or [] if isinstance(p, dict) and p.get("id")}
    opportunities = {
        str(key): opp
        for opp in detail.get("chain_opportunities") or []
        if isinstance(opp, dict) and (key := opp.get("opportunity_key") or opp.get("id"))
    }
    producers = fact_producers(steps.values())
    items = []
    for source in sources:
        item = {"kind": source["kind"], "id": source["id"]}
        if source["kind"] == "fact" and source["id"] in facts:
            item["claim"] = facts[source["id"]].get("claim")
            attributed(item, producers.get(source["id"]))
        elif source["kind"] == "step" and source["id"] in steps:
            step = steps[source["id"]]
            item["state"] = step_state(step)
            if step.get("sub_goal_id"):
                item["subgoal_id"] = step["sub_goal_id"]
        elif source["kind"] == "hint" and source["id"] in hints:
            item["content"] = hints[source["id"]].get("content")
        elif source["kind"] == "chain_opportunity":
            opp = opportunities.get(str(source["id"]))
            if opp:
                item.update(
                    rule=opp.get("rule"),
                    title=short(opp.get("title"), 160),
                    summary=short(opp.get("summary"), 240),
                    primitive_ids=list(opp.get("primitive_ids") or [])[:8],
                    asset_ids=list(opp.get("asset_ids") or [])[:8],
                    source_fact_ids=list(opp.get("source_fact_ids") or [])[:8],
                    recommended_action=short(opp.get("recommended_action"), 240),
                )
            else:
                item["note"] = "跨阶段攻击链机会触发；结合活跃原语与原依据制定验证 Step"
        elif source["kind"] == "primitive" and source["id"] in primitives:
            prim = primitives[source["id"]]
            item.update(
                primitive_kind=prim.get("kind"),
                subtype=prim.get("subtype"),
                summary=short(prim.get("summary"), 240),
            )
            if prim.get("source_fact_id"):
                item["source_fact_id"] = prim["source_fact_id"]
        elif source["kind"] == "finding":
            # get_asset_context exists only with asset_inventory;
            # get_node(kind=finding) works for every scenario with findings.
            item["note"] = "已提交漏洞报告；" + (
                "读取 get_asset_context(view=findings) 或 get_node(kind=finding)"
                if "asset_inventory" in capabilities
                else "用 get_node(kind=finding) 读取正文，摘要见 products.findings"
            )
        items.append(item)
    return items


def products_slice(conn, project_id, goal_id, capabilities):
    """Bounded asset/finding summary for the Decide working view (design 9.4).

    Reads stay lazy: projects without the capabilities get no slice, and the
    slices share the working-view byte budget instead of growing the prompt.
    """
    result = {}
    if "asset_intel" in capabilities:
        # DAST Decide working view: coverage aggregates replace the flat list
        # (design §5) — the flat page stays for plain asset_inventory projects.
        from cyber_agent.scenarios.investigation.assets import coverage_queries, queries

        coverage = coverage_queries.coverage(conn, project_id, host_limit=8, top_limit=8)
        result["assets"] = {
            "total": coverage["total"],
            "tested": coverage["tested"],
            "excluded": coverage.get("excluded_total", 0),
            "material_unprobed_total": coverage.get("material_unprobed_total", 0),
            "imported_total": coverage["imported_total"],
            "untested_by_kind": coverage["untested_by_kind"],
            "untested_top": coverage["untested_top"],
            "bucket_unseen_total": coverage.get("bucket_unseen_total", 0),
            "peer_tested_total": coverage.get("peer_tested_total", 0),
            "note": coverage["note"],
            "read_more": "get_asset_context(view=coverage)",
        }
    elif "asset_inventory" in capabilities:
        from cyber_agent.scenarios.investigation.assets import coverage_queries, queries

        page = queries.page(conn, project_id, limit=20)
        items = []
        for item in page["items"]:
            entry = {
                "id": item["id"],
                "kind": item["kind"],
                "label": item["label"][:120],
                "scope": item["scope_status"],
            }
            latest = item.get("latest_observation") or {}
            descriptor = (latest.get("attributes_json") or {}).get("descriptor")
            if descriptor:
                entry["descriptor"] = descriptor
            observation = latest.get("summary")
            if observation:
                entry["last_observation"] = observation[:160]
            items.append(entry)
        result["assets"] = {
            "total": page["total"],
            "items": items,
            "read_more": "get_asset_context",
        }
    if "findings" in capabilities:
        from cyber_agent.scenarios.investigation import findings

        summary = findings.summaries(conn, project_id, goal_id, limit=10)
        result["findings"] = {
            "total": summary["total"],
            "items": [
                {
                    "id": row["id"],
                    "title": row["title"][:120],
                    "severity": row["severity"],
                }
                for row in summary["items"]
            ],
            "read_more": (
                "get_asset_context(view=findings)"
                if "asset_inventory" in capabilities
                else "get_node(kind=finding)"
            ),
        }
    if conn is not None and (
        "primitive_graph" in capabilities or "hypothesis_tree" in capabilities
    ):
        from sqlalchemy.exc import OperationalError

        from cyber_agent.scenarios.investigation import capability_flags

        try:
            raw_flags = conn.execute(
                repo.aggregate.select()
                .with_only_columns(repo.aggregate.c.capability_flags_json)
                .where(repo.aggregate.c.project_id == project_id)
            ).scalar_one_or_none()
        except OperationalError:
            raw_flags = None
        flags = capability_flags.resolve(raw_flags, project_capabilities=capabilities)

        if "primitive_graph" in capabilities and flags.get("primitive_graph"):
            from cyber_agent.scenarios.investigation import primitives as prim_store

            try:
                active_primitives = prim_store.list_primitives(
                    conn, project_id, status="active"
                )
            except OperationalError:
                active_primitives = []
            if summary := primitives_summary(active_primitives):
                result["primitives"] = summary
        if "hypothesis_tree" in capabilities and flags.get("hypothesis_tree"):
            from cyber_agent.scenarios.investigation import hypotheses as hyp_store

            try:
                goal_hypotheses = hyp_store.list_hypotheses(
                    conn, project_id, goal_id, include_closed=True
                )
            except OperationalError:
                goal_hypotheses = []
            if summary := hypotheses_summary(goal_hypotheses, goal_id=goal_id):
                result["hypotheses"] = summary
    return result or None


def nbytes(value):
    return len(encode(value).encode())


