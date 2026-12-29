"""Prompt pages over the FGS graph: the Decide graph page (with its structured
packing), the Execute run-start view, node read-back slices, and the shared
header. Size budgets and summaries come from fgs.context; heat from fgs.heat."""

import re

from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs import heat
from cyber_agent.scenarios.investigation.fgs.context import (
    DECIDE_PROMPT_BYTES,
    PROMPT_BYTES,
    READ_BYTES,
    STRUCTURED_DECIDE_PROMPT_BYTES,
    attributed,
    compact_card,
    encode,
    fact_producers,
    fact_summary,
    nbytes,
    product_ids,
    scoped,
    short,
    sibling_brief,
    source_signature,
    step_summary,
    step_title,
    subgoal_summary,
)
from cyber_agent.scenarios.investigation.prompting import tool_description


def add_finding_verification(page, reports, byte_limit=STRUCTURED_DECIDE_PROMPT_BYTES):
    """Keep the selected graph items first; add only whole optional fields."""
    available = byte_limit - nbytes(page)
    for event in page.get("wake", []):
        report = reports.get(str(event["id"])) if event["kind"] == "finding" else None
        if report:
            for key in (
                "fact_ids",
                "verification_status",
                "poe_level",
                "verification_note",
            ):
                value = report.get(key)
                if value in (None, "", []):
                    continue
                cost = nbytes({key: value}) - 1
                if cost <= available:
                    event[key] = value
                    available -= cost


def header(detail, goal):
    result = {
        "goal": {
            "kind": "goal",
            "id": goal["id"],
            "status": goal["status"],
            "description": short(goal["description"], 600),
        },
        "hints": [
            {"id": h["id"], "content": h["content"]}
            for h in detail.get("hints", [])[-3:]
        ],
        "hint_count": len(detail.get("hints", [])),
        "read_more": tool_description("get_graph.read_more"),
    }
    if detail.get("browser") is not None:
        result["browser"] = detail["browser"]
    if nbytes(result) > READ_BYTES // 2:
        # Legacy verdict payloads need not be well-typed scalars. Keep their
        # identities, never let their prose exhaust every page before its items.
        result["goal"]["description"] = short(goal["description"], 160)
        result["hints"] = [
            {"id": h["id"], "content": short(h["content"], 80)}
            for h in detail.get("hints", [])[-3:]
        ]
    return result


def item_key(item):
    # Active work, then the Facts it builds on (newest first), then archived
    # conclusions; closed Steps are newest first too, so a tight budget drops
    # the oldest history. Cursors are live-view keys; start again when a node
    # changes state during pagination.
    rank = {
        "subgoal": 0 if item.get("status") == "open" else 4,
        "step": 1 if item.get("state") != "closed" else 5,
        "hint": 2,
        "fact": 3,
        "digest": 5,
    }[item["kind"]]
    if item.get("heat_reasons"):
        rank = 1 if item["kind"] == "step" else 2
    newest_first = item["kind"] in {"fact", "digest"} or (
        item["kind"] == "step" and item.get("state") == "closed"
    )
    number = re.search(r"(\d+)$", str(item["id"])) if newest_first else None
    if number:
        return f"{rank}:{10**12 - int(number.group(1)):013d}:{item['id']}"
    return f"{rank}:{item['id']}"


def items_fit(empty_page, items, byte_limit):
    """Exact compact-JSON size with items in an initially empty array."""
    left = byte_limit - nbytes(empty_page)
    for index, item in enumerate(items):
        left -= nbytes(item) + (1 if index else 0)
        if left < 0:
            return False
    return left >= 0


def protected_steps(steps, wake):
    """Walk upstream within this Goal, including producers named by wake events."""
    by_id = {s["id"]: s for s in steps}
    producers = {}
    for step in steps:
        for fid in product_ids(step):
            if fid and fid not in {"origin", "goal"}:
                producers.setdefault(fid, set()).add(step["id"])
    pending = [s["id"] for s in steps if not s.get("concluded_at")]
    for event in wake:
        if event["kind"] == "step":
            pending.append(event["id"])
        elif event["kind"] == "fact":
            pending.extend(producers.get(event["id"], ()))
        elif event["kind"] == "finding" and event.get("step_id"):
            pending.append(event["step_id"])
    protected = set()
    while pending:
        sid = pending.pop()
        if sid in protected or sid not in by_id:
            continue
        protected.add(sid)
        step = by_id[sid]
        pending.extend(step.get("depends_on") or [])
        for fid in step.get("from_facts") or []:
            pending.extend(producers.get(fid, ()))
    return protected


def structured_decide_page(result, items, steps, wake, byte_limit):
    """Keep the ordinary sorted page until full; only cold, finished roots shrink."""
    if items_fit(result, items, byte_limit):
        return {**result, "items": items}

    protected = protected_steps(steps, wake)
    protected.update(
        s["id"] for s in steps if (s.get("execution") or {}).get("abandoned")
    )
    rows = []
    for item in items:
        if (
            item["kind"] == "step"
            and not item.get("subgoal_id")
            and item["state"] == "closed"
            and item.get("outcome") == "completed"
            and isinstance(item.get("summary"), str)
            and item["summary"].strip()
            and item["id"] not in protected
        ):
            fields = (
                "kind",
                "id",
                "state",
                "outcome",
                "summary",
                "produced",
                "produced_count",
            )
            item = {**{key: item[key] for key in fields}, "title": step_title(item)}
            item["details"] = "get_node"
        rows.append(item)
    if items_fit(result, rows, byte_limit):
        return {**result, "items": rows}

    # Large Fact/Hint texts in the wake itself can exceed the entire page.
    # Their source IDs still protect the chain and allow a lossless node read.
    if nbytes(result) > byte_limit - 512:
        wake_items = list(result.get("wake", []))
        for i, event in enumerate(wake_items):
            if "claim" in event or "content" in event:
                wake_items[i] = {
                    **{k: v for k, v in event.items() if k not in ("claim", "content")},
                    "details": "get_node",
                }
        result["wake"] = wake_items
    return pack_graph_page(result, rows, len(rows), byte_limit)


def hot_step_summary(step, by_id):
    row = step_summary(step, by_id)
    if step.get("concluded_at"):
        row.pop("description", None)
        row["details"] = "get_node"
        if len(row.get("summary") or "") > 400:
            row.pop("summary", None)
            row["summary_ref"] = "get_node"
    return row


def planner_cold_card(card):
    """No manifest/body duplication in the model view; the UI keeps full cards.

    Whole long checkpoint fields are read on demand. Produced Fact claims keep
    sample validity and identity statements verbatim; inherited facts are IDs.
    """
    edges = card["source_manifest"]["edges"]
    produced = set(edges["produced"])
    summary = card["summary"]
    row = {
        "kind": "digest",
        "id": card["branch_key"],
        "member_step_ids": card["member_step_ids"],
        "member_fact_ids": list(
            dict.fromkeys([*edges["from_facts"], *edges["produced"]])
        ),
        "version_id": card["version_id"],
        "conditions": card["conditions"],
        "observations": [o for o in card["observations"] if o["fact_id"] in produced],
        "details": "get_node/get_graph",
    }
    if card["status"] == "stale":
        row.update(
            status="stale",
            invalid_reasons=card["invalid_reasons"],
            summary="来源变化；旧结论已停用，读取原节点判断。",
        )
    elif len(summary) <= 400:
        row["summary"] = summary
    else:
        row["summary_ref"] = {"kind": "step", "id": card["member_step_ids"][0]}
    if card["status"] == "unknown":
        row["summary_basis_status"] = "unknown"
    if not produced:
        row["gaps"] = card["gaps"]
    return row


def graph_page(
    detail,
    goal_id,
    *,
    subgoal_id=None,
    cursor=None,
    limit=20,
    byte_limit=READ_BYTES,
    preface=None,
    overview=False,
    structured_decide_wake=None,
    heat_view=None,
    heat_enabled=True,
):
    """`limit=None` bounds the page by bytes only. `preface` (goal view only)
    shares the byte budget; `overview` (the Decide prompt) renders open
    SubGoals as full cards."""
    goal, subgoals, steps, facts = scoped(detail, goal_id)
    by_id = {step["id"]: step for step in steps}
    result = header(detail, goal)
    if subgoal_id is not None:
        sg = next((s for s in subgoals if s["id"] == subgoal_id), None)
        if sg is None:
            raise repo.SolvingNotFound("SubGoal is outside this Goal")
        result["subgoal"] = subgoal_summary(
            sg, steps, {f["id"]: f for f in facts}, by_id=by_id
        )
        attached = [i for i in steps if i.get("sub_goal_id") == subgoal_id]
        refs = set(sg.get("evidence_facts") or [])
        for step in attached:
            refs.update(step.get("from_facts") or [])
            refs.update(product_ids(step))
        items = [step_summary(i, by_id) for i in attached] + [
            fact_summary(f)
            for f in facts
            if f["id"] in refs and not f.get("withdrawn_at")
        ]
    else:
        result.update(preface or {})
        if overview:
            # Every Hint is an item below; the header preview would repeat it.
            result.pop("hints", None)
        # All SubGoals remain queryable, including archived conclusions.
        # No hidden recursion through the ancestors of a live Step.
        items = [
            {
                "kind": "hint",
                "id": h["id"],
                "content": h["content"],
            }
            for h in detail.get("hints", [])
        ]
        facts_by_id = {f["id"]: f for f in facts}
        items += [
            subgoal_summary(
                s,
                steps,
                facts_by_id,
                expand=overview and s["status"] == "open",
                by_id=by_id,
            )
            for s in subgoals
        ]
        roots = [i for i in steps if not i.get("sub_goal_id")]
        items += [step_summary(i, by_id) for i in roots]
        live_ids = {
            fid
            for step in steps
            if not step.get("concluded_at")
            for fid in [
                *(step.get("from_facts") or []),
                *product_ids(step),
                *(
                    fact_id
                    for pred_id in (step.get("depends_on") or [])
                    for fact_id in product_ids(by_id.get(pred_id) or {})
                ),
            ]
            if fid != "origin"
        }
        # Withdrawn facts stay readable via get_node but leave the planning view.
        producers = fact_producers(steps)
        items += [
            attributed(fact_summary(f), producers.get(f["id"]))
            for f in facts
            if f["id"] in live_ids and not f.get("withdrawn_at")
        ]
    if nbytes(result) > byte_limit - 2048 and subgoal_id is not None:
        result["subgoal"] = {"kind": "subgoal", "id": subgoal_id, "details": "get_node"}
    if structured_decide_wake is not None and heat_enabled:
        projection = (
            heat_view
            if heat_view is not None
            else heat.heat_projection(detail, goal_id, wake_sources=structured_decide_wake)
        )
        hot_steps = set(projection["hot_steps"])
        hot_facts = set(projection["hot_facts"])
        # Original hot nodes outrank branch cards regardless of their age.
        items = [item for item in items if item["kind"] not in {"step", "fact"}]
        items += [
            {
                **hot_step_summary(s, by_id),
                "heat_reasons": projection["heat_reasons"].get(s["id"], []),
            }
            for s in steps
            if s["id"] in hot_steps
        ]
        items += [
            {
                **fact_summary(f),
                "heat_reasons": projection["heat_reasons"].get(f["id"], []),
                "withdrawn_at": f.get("withdrawn_at"),
                "withdrawn_reason": f.get("withdrawn_reason"),
            }
            for f in facts
            if f["id"] in hot_facts
        ]
        items += [planner_cold_card(card) for card in projection["cold_cards"]]
        result["projection"] = {
            key: value
            for key, value in projection.items()
            if key not in {"cold_cards", "heat_reasons", "hot_steps", "hot_facts"}
        }
    items.sort(key=item_key)
    view_version = (
        heat_view["view_version"]
        if heat_view is not None
        else projection["view_version"]
        if structured_decide_wake is not None and heat_enabled
        else source_signature(
            {
                "project": detail.get("project_id"),
                "goal": goal_id,
                "goal_state": goal,
                "hints": detail.get("hints", []),
                "subgoal": subgoal_id,
                "steps": steps,
                "facts": facts,
                "subgoals": subgoals,
            }
        )
    )
    supplied_cursor = cursor
    if cursor and cursor.startswith("v1|"):
        _, previous_version, previous_key = cursor.split("|", 2)
        cursor = previous_key if previous_version == view_version else None
        if previous_version != view_version:
            result["view_changed"] = True
    result["view_version"] = view_version
    remaining = [item for item in items if cursor is None or item_key(item) > cursor]
    result.update(
        {
            "items": [],
            "total": len(items),
            "cursor": cursor,
            "next_cursor": None,
            "has_more": False,
        }
    )
    page = remaining if limit is None else remaining[:limit]
    if structured_decide_wake is not None:
        packed = structured_decide_page(result, page, steps, structured_decide_wake, byte_limit)
    else:
        packed = pack_graph_page(result, page, len(remaining), byte_limit)
    if packed["next_cursor"]:
        packed["next_cursor"] = f"v1|{view_version}|{packed['next_cursor']}"
    packed["cursor"] = supplied_cursor
    return packed


def pack_graph_page(result, page, remaining_count, byte_limit):
    # Running byte count: each item adds its own encoding plus a separator.
    # 512 bytes stay free for the final cursor and flags.
    budget = byte_limit - 512
    used = nbytes(result)
    # An open line must not vanish from the overview: a full card is used only
    # while the compact cards of the open lines after it still fit.
    compacts = {
        index: compact_card(item)
        for index, item in enumerate(page)
        if "open_steps" in item
    }
    sizes = {index: nbytes(card) + 1 for index, card in compacts.items()}
    reserve = sum(sizes.values())
    next_key = None
    for index, item in enumerate(page):
        reserve -= sizes.get(index, 0)
        cost = nbytes(item) + 1
        if index in compacts and used + cost + reserve > budget:
            item, cost = compacts[index], sizes[index]
        if used + cost > budget:
            if result["items"]:
                break
            # Even a large legacy node must not trap pagination at one cursor.
            item = {"kind": item["kind"], "id": item["id"], "details": "get_node"}
            cost = nbytes(item) + 1
        result["items"].append(item)
        used += cost
        next_key = item_key(page[index])
    result["has_more"] = len(result["items"]) < remaining_count
    result["next_cursor"] = next_key if result["has_more"] else None
    return result


def node_slice(
    detail,
    goal_id,
    kind,
    node_id,
    *,
    offset=0,
    limit=4096,
):
    goal, subgoals, steps, facts = scoped(detail, goal_id)
    collections = {
        "goal": [goal],
        "subgoal": subgoals,
        "step": steps,
        "fact": facts,
        "origin": [detail["origin"]],
        "hint": detail.get("hints", []),
    }
    node = next((n for n in collections[kind] if str(n["id"]) == node_id), None)
    if node is None:
        raise repo.SolvingNotFound("node is outside this Goal")
    text = encode(node)
    content = text[offset : offset + limit]
    result = {
        "kind": kind,
        "id": node_id,
        "format": "json",
        "offset": offset,
        "total_chars": len(text),
        "content": content,
        "next_offset": None,
    }
    while nbytes(result) > READ_BYTES - 128:
        content = content[: len(content) // 2]
        result["content"] = content
    end = offset + len(content)
    result["next_offset"] = end if end < len(text) else None
    return result


def prompt_context(
    detail,
    goal_id,
    *,
    intent_id=None,
    preface=None,
    overview=False,
    structured=False,
    wake_sources=(),
    heat_view=None,
    heat_enabled=True,
):
    """`overview` is the Decide view: byte-bounded only, open SubGoals as full
    cards. With an intent it is the Execute view; the template carries the
    Step's own text, so the view adds its state, links and full checkpoint."""
    if intent_id is None:
        decide_bytes = STRUCTURED_DECIDE_PROMPT_BYTES if structured else DECIDE_PROMPT_BYTES
        return graph_page(
            detail,
            goal_id,
            limit=None if overview else 20,
            byte_limit=decide_bytes if overview else PROMPT_BYTES,
            preface=preface,
            overview=overview,
            structured_decide_wake=wake_sources if structured and overview else None,
            heat_view=heat_view,
            heat_enabled=heat_enabled,
        )
    goal, subgoals, steps, facts = scoped(detail, goal_id)
    step = next(i for i in steps if i["id"] == intent_id)
    result = header(detail, goal)
    sg = next((s for s in subgoals if s["id"] == step.get("sub_goal_id")), None)
    by_id = {item["id"]: item for item in steps}
    result["subgoal"] = (
        subgoal_summary(sg, steps, {f["id"]: f for f in facts}, by_id=by_id)
        if sg
        else None
    )
    # The description is the template's task text and the checkpoint /
    # resume_reason follow in full (save_checkpoint accepts 16000 characters);
    # neither is repeated inside step.
    result["step"] = {
        key: value
        for key, value in step_summary(step, by_id).items()
        if key not in {"description", "summary", "resume_reason"}
    }
    execution = step.get("execution") or {}
    checkpoint = execution.get("checkpoint") or ""
    result["checkpoint"] = checkpoint if structured else short(checkpoint, 16000)
    resume_reason = execution.get("resume_reason")
    if resume_reason:
        result["resume_reason"] = (
            resume_reason if structured else short(resume_reason, 4000)
        )
    result["facts"] = []
    if nbytes(result) > PROMPT_BYTES - 1024:
        result["step"] = {"kind": "step", "id": step["id"], "details": "get_node"}
        result["subgoal"] = (
            {"kind": "subgoal", "id": sg["id"], "details": "get_node"} if sg else None
        )
        if not structured or nbytes(result) > PROMPT_BYTES - 512:
            del result["checkpoint"]
            if structured:
                result["checkpoint_ref"] = "get_node"
    pred_facts = predecessor_product_ids(step, steps)
    refs = (
        set(step.get("from_facts") or [])
        | set(product_ids(step))
        | set(pred_facts)
    )
    if structured:
        result["projection"] = {
            "schema_version": 1,
            "source_signature": source_signature(
                {"goal": goal, "step": step, "facts": facts}
            ),
            "view": "run_start",
        }
        result["predecessors"] = [
            step_summary(pred, by_id)
            for pred in steps
            if pred["id"] in (step.get("depends_on") or [])
        ]
        if nbytes(result) > PROMPT_BYTES - 1024:
            result["predecessors"] = [
                {"kind": "step", "id": pred["id"], "details": "get_node"}
                for pred in result["predecessors"]
            ]
        brief = sibling_brief(step, steps)
        if brief:
            result["sibling_brief"] = brief
            # Same headroom as the parts above: past it, keep the counts and let
            # the worker list siblings on demand instead of crowding out Facts.
            if nbytes(result) > PROMPT_BYTES - 1024:
                result["sibling_brief"] = {
                    "in_flight": brief["in_flight"],
                    "recently_closed": brief["recently_closed"],
                    "details": "list_sibling_steps",
                }
        selected = [f for f in facts if f["id"] in refs and not f.get("withdrawn_at")]
        direct = {fid: i for i, fid in enumerate(step.get("from_facts") or [])}
        selected.sort(key=lambda f: direct.get(f["id"], len(direct)))
        return add_worker_history(
            structured_execute_page(result, selected),
            (detail.get("worker_asset_history") or []) if heat_enabled else [],
            detail.get("worker_asset_history_more") if heat_enabled else None,
        )
    used = nbytes(result)
    for fact in facts:
        if fact["id"] not in refs or fact.get("withdrawn_at"):
            continue
        item = fact_summary(fact)
        item["evidence_excerpt"] = short(fact.get("evidence"), 1600)
        cost = nbytes(item) + 1
        if used + cost > PROMPT_BYTES - 128:
            break
        result["facts"].append(item)
        used += cost
    result["fact_count"] = sum(
        f["id"] in refs and not f.get("withdrawn_at") for f in facts
    )
    included = {item["id"] for item in result["facts"]}
    withdrawn = {fact["id"] for fact in facts if fact.get("withdrawn_at")}
    missing = [
        fact_id
        for fact_id in pred_facts
        if fact_id not in included and fact_id not in withdrawn
    ]
    if missing:
        # Keep the predecessor ids even when their bodies do not fit. Do not
        # raise the prompt budget and do not pull the rest of the ancestor chain.
        result["omitted_fact_ids"] = missing
        while result["facts"] and nbytes(result) > PROMPT_BYTES - 128:
            dropped = result["facts"].pop()
            if (
                dropped["id"] in pred_facts
                and dropped["id"] not in result["omitted_fact_ids"]
            ):
                result["omitted_fact_ids"].append(dropped["id"])
    result["facts_truncated"] = len(result["facts"]) < result["fact_count"]
    return result


def add_worker_history(result, histories, more=None):
    """Direct evidence spends the budget first; optional history shares the rest.

    Round-robin whole observations/facts keeps a multi-asset task's first asset
    from consuming every remaining byte. Similarity is explicitly not causality.
    """
    if more:
        # Assets beyond the per-prompt cap: counted and still readable on demand.
        result["worker_asset_history_more"] = more
    if not histories:
        return result
    rows = []
    queues = []
    for history in histories:
        row = {
            key: history[key]
            for key in (
                "asset_id",
                "read_more",
                "view_version",
                "next_cursor",
                "evidence_status",
                "facts_truncated",
                "truncated",
            )
            if key in history
        }
        row.update(facts=[], observations=[])
        entries = [
            (kind, item)
            for kind in ("facts", "observations")
            for item in history.get(kind) or []
        ]
        row["omitted_items"] = len(entries)
        rows.append(row)
        queues.append(entries)
    if nbytes({**result, "worker_asset_history": rows}) > PROMPT_BYTES:
        rows = [
            {
                "asset_id": h["asset_id"],
                "read_more": h.get("read_more"),
                "omitted_items": len(h.get("facts") or [])
                + len(h.get("observations") or []),
            }
            for h in histories
        ]
        candidate = {**result, "worker_asset_history": rows}
        # A full direct evidence body can consume the last bytes. Keep its ID
        # and immutable read route while making the history index discoverable.
        for fact in reversed(candidate.get("facts") or []):
            if nbytes(candidate) <= PROMPT_BYTES:
                break
            if "evidence" in fact:
                fact.pop("evidence")
                fact["evidence_ref"] = "get_node"
        if nbytes(candidate) <= PROMPT_BYTES:
            return candidate
        result["worker_asset_history_omitted"] = len(histories)
        result["worker_asset_history_ref"] = (
            "get_asset_context(view=history, asset_id=...)"
        )
        # The omission notice itself also spends bytes. Preserve direct IDs
        # before bodies; an extreme pointer-only page keeps its Step index.
        for index in reversed(range(len(result.get("facts") or []))):
            if nbytes(result) <= PROMPT_BYTES:
                break
            fact = result["facts"][index]
            result["facts"][index] = {"kind": "fact", "id": fact["id"], "details": "get_node"}
        while nbytes(result) > PROMPT_BYTES and result.get("facts"):
            result["facts"].pop()
            result["facts_truncated"] = True
            result["fact_index_ref"] = f"get_node(kind=step, id={result['step']['id']})"
        return result
    result["worker_asset_history"] = rows
    for offset in range(max((len(q) for q in queues), default=0)):
        for row, queue in zip(rows, queues, strict=True):
            if offset >= len(queue):
                continue
            kind, item = queue[offset]
            row[kind].append(item)
            row["omitted_items"] -= 1
            if nbytes(result) > PROMPT_BYTES:
                row[kind].pop()
                row["omitted_items"] += 1
    return result


def structured_execute_page(result, facts):
    """Reserve Fact identities, then their claims, before spending space on evidence."""
    result.update(facts=[], fact_count=len(facts), facts_truncated=False)
    rows = [{**fact_summary(f), "evidence": f.get("evidence") or ""} for f in facts]
    if items_fit(result, rows, PROMPT_BYTES):
        return {**result, "facts": rows}

    items = result["facts"]
    pointers = [
        {"kind": "fact", "id": row["id"], "details": "get_node"} for row in rows
    ]
    if not items_fit(result, pointers, PROMPT_BYTES):
        result["facts_truncated"] = True
        result["fact_index_ref"] = (
            f"get_node(kind=step, id={result['step']['id']}): from_facts, produced, depends_on"
        )
    used = nbytes(result)
    for pointer in pointers:
        cost = nbytes(pointer) + (1 if items else 0)
        if used + cost > PROMPT_BYTES:
            break
        items.append(pointer)
        used += cost

    full_sizes = []
    for i, pointer in enumerate(items):
        claim = {**fact_summary(facts[i]), "evidence_ref": "get_node"}
        claim_size = nbytes(claim)
        full_size = nbytes(rows[i])
        full_sizes.append(full_size)
        # Empty or very short evidence can cost less than a read-back marker.
        if full_size <= claim_size:
            claim, claim_size = rows[i], full_size
        cost = claim_size - nbytes(pointer)
        if used + cost <= PROMPT_BYTES:
            items[i] = claim
            used += cost
    for i, item in enumerate(items):
        cost = full_sizes[i] - nbytes(item)
        if used + cost <= PROMPT_BYTES:
            items[i] = rows[i]
            used += cost
    return result


def predecessor_product_ids(step, steps):
    deps = set(step.get("depends_on") or [])
    if not deps:
        return []
    ids = []
    seen = set()
    for pred in steps:
        if pred["id"] not in deps:
            continue
        for fact_id in product_ids(pred):
            if not fact_id or fact_id == "origin" or fact_id in seen:
                continue
            seen.add(fact_id)
            ids.append(fact_id)
    return ids
