"""The FGS heat projection: which Steps and Facts of the active Goal are hot
(open work, its inputs and fresh wake sources) and which fold into cold cards.
Shared by the Decide graph page, the Execute run-start view and the heat view."""

from cyber_agent.scenarios.investigation.fgs.context import (
    corrected_by,
    encode,
    product_ids,
    scoped,
    source_signature,
    step_summary,
    step_title,
    summary_basis_status,
)

HEAT_SCHEMA_VERSION = 1


def heat_projection(detail, goal_id, *, wake_sources=()):
    """Read-only causal projection. Covers and shared assets never seed heat.

    Each settled Step is an independent branch, including old root Steps and
    settled work inside open SubGoals. Claims/checkpoints stay attributed; no
    parser guesses identities, sample validity or observation strength.
    """
    goal, subgoals, steps, facts = scoped(detail, goal_id)
    by_step = {s["id"]: s for s in steps}
    by_fact = {f["id"]: f for f in facts}
    by_sg = {s["id"]: s for s in subgoals}
    producer_ids = {}
    for step in steps:
        for fid in product_ids(step):
            if fid:
                producer_ids.setdefault(fid, []).append(step["id"])
    step_signatures = {sid: source_signature(step) for sid, step in by_step.items()}
    fact_signatures = {fid: source_signature(fact) for fid, fact in by_fact.items()}
    subgoal_signatures = {sid: source_signature(sg) for sid, sg in by_sg.items()}
    reasons = {}
    hot_steps, hot_facts = set(), set()
    pending = []

    def mark(kind, node_id, reason):
        if node_id not in (by_step if kind == "step" else by_fact):
            return
        reasons.setdefault(node_id, [])
        if reason not in reasons[node_id]:
            reasons[node_id].append(reason)
        target = hot_steps if kind == "step" else hot_facts
        if node_id not in target:
            target.add(node_id)
            pending.append((kind, node_id))

    raw_primitives = detail.get("primitives") or []
    pinned_primitives = [
        primitive
        for primitive in raw_primitives
        if isinstance(primitive, dict)
        and (primitive.get("status") or "active") == "active"
    ]
    chain_opportunities = [
        opp
        for opp in (detail.get("chain_opportunities") or [])
        if isinstance(opp, dict)
    ]
    opportunities_by_key = {
        str(key): opp
        for opp in chain_opportunities
        if (key := opp.get("opportunity_key") or opp.get("id"))
    }

    for step in steps:
        if not step.get("concluded_at"):
            mark("step", step["id"], "未完成 Step")
    for fid in goal.get("seed_facts") or []:
        mark("fact", fid, "当前 Goal 的依据")
    for primitive in pinned_primitives:
        if fid := primitive.get("source_fact_id"):
            pid = primitive.get("id") or primitive.get("subtype") or ""
            mark("fact", fid, f"活跃攻击原语 {pid} 的依据".strip())
    for opp in chain_opportunities:
        opp_key = opp.get("opportunity_key") or opp.get("id") or opp.get("rule") or ""
        for fid in [*(opp.get("source_fact_ids") or []), *(opp.get("fact_ids") or [])]:
            mark("fact", fid, f"攻击链机会 {opp_key} 的依据".strip())
    for event in wake_sources:
        if event.get("kind") in {"step", "fact"}:
            mark(event["kind"], event["id"], "本轮未消费事件")
        elif event.get("kind") == "chain_opportunity":
            opp_key = str(event.get("id") or "")
            reason = f"攻击链机会 {opp_key} 的依据".strip()
            for fid in [
                *(event.get("source_fact_ids") or []),
                *(event.get("fact_ids") or []),
            ]:
                mark("fact", fid, reason)
            if opp_key in opportunities_by_key:
                matched_opp = opportunities_by_key[opp_key]
                for fid in [
                    *(matched_opp.get("source_fact_ids") or []),
                    *(matched_opp.get("fact_ids") or []),
                ]:
                    mark("fact", fid, reason)
        for fid in event.get("fact_ids") or []:
            if event.get("kind") != "chain_opportunity":
                mark("fact", fid, "本轮 Finding 的依据")
        if event.get("step_id"):
            mark("step", event["step_id"], "本轮 Finding 的来源")
    # A reopened branch's retained summary is no longer a settled conclusion.
    for sg in subgoals:
        basis = sg.get("summary_basis") or {}
        if "分支重开" in (basis.get("invalid_reasons") or []):
            for step in steps:
                if step.get("sub_goal_id") == sg["id"]:
                    mark("step", step["id"], "分支重开")
    while pending:
        kind, node_id = pending.pop()
        if kind == "fact":
            for sid in producer_ids.get(node_id, []):
                mark("step", sid, f"产出热依据 {node_id}")
            continue
        step = by_step[node_id]
        for predecessor in step.get("depends_on") or []:
            mark("step", predecessor, f"Step {node_id} 的直接前驱")
        for fid in step.get("from_facts") or []:
            mark("fact", fid, f"被 Step {node_id} 引用，恢复原证据")
        for fid in product_ids(step):
            if fid:
                mark("fact", fid, f"热 Step {node_id} 的产出")

    # A Fact its own Step withdrew by recording the correction is replaced, not
    # refuted: the Step rests on the live correction. Only an explicit citation
    # of the old version still invalidates a card.
    replaced = {
        f["id"]: corrector
        for f in facts
        if (corrector := corrected_by(f))
        and corrector in by_fact
        and not by_fact[corrector].get("withdrawn_at")
    }
    cards = []
    for step in steps:
        if not step.get("concluded_at") or step["id"] in hot_steps:
            continue
        sg = by_sg.get(step.get("sub_goal_id"))
        # Anchors (every upstream Step) only version the card. Its members and
        # validity rest on what this Step read and produced: an upstream
        # refutation reaches it once Decide withdraws a Fact it cited.
        anchors = {}
        pending_sources = [step]
        while pending_sources:
            source = pending_sources.pop()
            source_ids = [
                *(source.get("depends_on") or []),
                *[
                    sid
                    for fid in source.get("from_facts") or []
                    for sid in producer_ids.get(fid, [])
                ],
            ]
            for sid in source_ids:
                if sid != step["id"] and sid in by_step and sid not in anchors:
                    anchors[sid] = by_step[sid]
                    pending_sources.append(by_step[sid])
        own = [fid for fid in product_ids(step) if fid not in replaced]
        basis = [
            *(step.get("from_facts") or []),
            *((sg.get("summary_basis") or {}).get("fact_ids") or [] if sg else []),
        ]
        ids = list(dict.fromkeys([*(step.get("from_facts") or []), *own, *basis]))
        members = [by_fact[fid] for fid in ids if fid in by_fact]
        status = (
            summary_basis_status(sg, by_fact, fact_signatures=fact_signatures)
            if sg and sg.get("summary")
            else {"status": "valid", "invalid_reasons": []}
        )
        invalid = [
            *status["invalid_reasons"],
            *[
                f"依据 {f['id']} 已被 {replaced[f['id']]} 更正"
                if f["id"] in replaced
                else f"{'依据' if f['id'] in basis else '产出'} {f['id']} 已撤回"
                for f in members
                if f.get("withdrawn_at")
            ],
        ]
        execution = step.get("execution") or {}
        conclusion = execution.get("checkpoint") or ""
        conditions = [step["success_criteria"]] if step.get("success_criteria") else []
        if sg and sg.get("success_criteria"):
            conditions.append(sg["success_criteria"])
        # Preserve structured conditions only when they were actually recorded.
        for fact in members:
            if fact.get("context_ref"):
                conditions.append(encode(fact["context_ref"]))
        manifest = {
            "anchors": [
                {
                    "id": anchor["id"],
                    "signature": step_signatures[anchor["id"]],
                    "snapshot": step_summary(anchor, by_step),
                }
                for anchor in anchors.values()
            ],
            "steps": [
                {
                    "id": step["id"],
                    "signature": step_signatures[step["id"]],
                    "snapshot": step_summary(step, by_step),
                }
            ],
            "facts": [
                {
                    "id": f["id"],
                    "signature": fact_signatures[f["id"]],
                    "claim": f.get("claim"),
                    "basis": f.get("basis", "unknown"),
                    "context_ref": f.get("context_ref"),
                    "artifacts": f.get("artifacts") or [],
                    "withdrawn_at": f.get("withdrawn_at"),
                }
                for f in members
            ],
            "edges": {
                "depends_on": step.get("depends_on") or [],
                "from_facts": step.get("from_facts") or [],
                "produced": product_ids(step),
            },
            "subgoal": {
                "id": sg["id"],
                "signature": subgoal_signatures[sg["id"]],
                "summary_basis_status": status,
            }
            if sg
            else None,
        }
        cards.append(
            {
                "branch_key": f"step:{step['id']}",
                "subgoal_id": step.get("sub_goal_id"),
                "member_step_ids": [step["id"]],
                "member_fact_ids": [f["id"] for f in members],
                "title": step_title(step),
                "summary": conclusion or "未记录可读结论；展开原节点核对。",
                "observations": [
                    {
                        "fact_id": f["id"],
                        "claim": f.get("claim"),
                        "basis": f.get("basis", "unknown"),
                        "withdrawn": bool(f.get("withdrawn_at")),
                    }
                    for f in members
                ],
                "conditions": conditions
                or ["身份、对象及对照条件未结构化；以原证据为准"],
                "gaps": ([] if conclusion else ["缺少 Step 结论"])
                + ["未记录的身份与测量有效性保持未知"],
                "source_refs": [
                    {"kind": "step", "id": step["id"]},
                    *[{"kind": "fact", "id": f["id"]} for f in members],
                ],
                "status": "stale" if invalid else status["status"],
                "invalid_reasons": list(dict.fromkeys(invalid)),
                "version_id": source_signature(
                    {
                        "schema_version": HEAT_SCHEMA_VERSION,
                        "project_id": detail.get("project_id")
                        or (detail.get("project") or {}).get("id"),
                        "goal_id": goal_id,
                        "branch_key": f"step:{step['id']}",
                        "manifest": {
                            "steps": {step["id"]: step_signatures[step["id"]]},
                            "anchors": {sid: step_signatures[sid] for sid in anchors},
                            "facts": {
                                f["id"]: fact_signatures[f["id"]] for f in members
                            },
                            "edges": manifest["edges"],
                            "subgoal": subgoal_signatures[sg["id"]] if sg else None,
                        },
                    }
                ),
                "source_manifest": manifest,
            }
        )
    signature_payload = {
        "goal": goal,
        "project_id": detail.get("project_id")
        or (detail.get("project") or {}).get("id"),
        "steps": step_signatures,
        "facts": fact_signatures,
        "subgoals": subgoal_signatures,
        "wake": wake_sources,
    }
    if pinned_primitives:
        signature_payload["pinned_primitives"] = pinned_primitives
    if chain_opportunities:
        signature_payload["chain_opportunities"] = chain_opportunities
    signature = source_signature(signature_payload)
    return {
        "schema_version": HEAT_SCHEMA_VERSION,
        "source_signature": signature,
        "view_version": signature,
        "hot_steps": sorted(hot_steps),
        "hot_facts": sorted(hot_facts),
        "heat_reasons": reasons,
        "cold_cards": cards,
        "pinned_primitives": pinned_primitives,
    }
