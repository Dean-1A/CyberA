"""Read side of the risk-coverage ledger: current entries, counts, report and Decide summary.

Rows are append-only observations (source_kind=agent_dimension_outcome); the
newest row per (asset, risk_area) is that pair's current state. The ledger is
informational: it never gates completion, and an unexamined class or a gap is
never read as a clean target.
"""

from collections import Counter, defaultdict

from sqlalchemy import select

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation.assets.models import RISK_OUTCOMES
from cyber_agent.security.data_envelope import DataEnvelope

OBS = t.investigation_asset_observations
SOURCE_KIND = "agent_dimension_outcome"
REPORT_GAPS = 20
DECIDE_GAPS = 12
# How the project ended decides whether the ledger describes a complete run.
COMPLETENESS = {
    "complete": (True, "目标自然达成"),
    "manual": (False, "人工结项"),
    "timeout": (False, "执行时间耗尽"),
}


def _single_line(text, limit=200):
    cleaned = " ".join(str(text or "").split())
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def entry_gap(entry):
    """The open item an entry leaves: a stored gap, or an explicit follow-up."""
    if entry["gap"]:
        return entry["gap"]
    if entry["outcome"] == "needs_followup":
        return _single_line(entry.get("reason")) or "needs_followup"
    return None


def current(conn, project_id, asset_ids=None):
    """Newest entry per (asset, risk_area), oldest first."""
    query = select(
        OBS.c.pk_id, OBS.c.id, OBS.c.asset_id, OBS.c.intent_id, OBS.c.created_at,
        OBS.c.attributes_json,
    ).where(
        OBS.c.project_id == project_id,
        OBS.c.source_kind == SOURCE_KIND,
    )
    if asset_ids is not None:
        query = query.where(OBS.c.asset_id.in_(asset_ids))
    latest = {}
    for row in conn.execute(query.order_by(OBS.c.pk_id)).mappings():
        attrs = row["attributes_json"] or {}
        area = str(attrs.get("risk_area") or "unknown")
        latest[(row["asset_id"], area)] = {
            "observation_id": row["id"],
            "asset_id": row["asset_id"],
            "risk_area": area,
            "outcome": str(attrs.get("outcome") or "unknown"),
            "evidence": attrs.get("evidence"),
            "reason": attrs.get("reason"),
            "gap": attrs.get("gap"),
            "intent_id": row["intent_id"],
            "created_at": row["created_at"],
            "pk_id": row["pk_id"],
        }
    return sorted(latest.values(), key=lambda entry: entry["pk_id"])


def by_asset(conn, project_id, asset_ids):
    grouped = defaultdict(list)
    for entry in current(conn, project_id, asset_ids):
        entry = dict(entry)
        entry.pop("pk_id")
        grouped[entry["asset_id"]].append(entry)
    return grouped


def _by_area(entries):
    by_area = defaultdict(Counter)
    for entry in entries:
        by_area[entry["risk_area"]][entry["outcome"]] += 1
    return sorted(by_area.items())


def _outcome_text(outcomes):
    return "、".join(f"{o} {outcomes[o]}" for o in RISK_OUTCOMES if outcomes[o])


def counts(conn, project_id, entries=None):
    """Ledger totals plus the table's high-water mark for dating a snapshot.
    Pass ``entries`` from ``current`` to avoid reading the ledger again."""
    entries = current(conn, project_id) if entries is None else entries
    return {
        "entries": len(entries),
        "assets": len({entry["asset_id"] for entry in entries}),
        "gaps": sum(1 for entry in entries if entry_gap(entry)),
        "by_outcome": dict(Counter(entry["outcome"] for entry in entries)),
        "by_area": {area: dict(outcomes) for area, outcomes in _by_area(entries)},
        "pk_max": max((entry["pk_id"] for entry in entries), default=0),
    }


def gap_line(entry):
    return f"- {entry['asset_id']} · {entry['risk_area']} · {entry['outcome']}：{entry_gap(entry)}"


def completeness(kind):
    complete, label = COMPLETENESS[kind]
    return {"complete": complete, "state": kind, "label": label}


def report_section(entries, kind):
    """The `### 风险覆盖与缺口` report section, stored with the Goal completion.

    It is read by people and later rendered inside the fenced working graph, so
    it carries no nonce fence of its own: a stored nonce would mean nothing in
    any later prompt and shows up as noise in the report."""
    state = completeness(kind)
    lines = ["### 风险覆盖与缺口"]
    if state["complete"]:
        lines.append(f"完整度：完整（{state['label']}）。")
    else:
        lines.append(
            f"完整度：不完整（{state['label']}）：未报告漏洞不代表目标安全，未检查的风险类与缺口均未覆盖。"
        )
    lines.append("未检查或有缺口不等于没有风险。")
    if not entries:
        lines.append("本项目未登记风险覆盖。")
        return "\n".join(lines)
    lines.append(f"共登记 {len(entries)} 项（资产 × 风险类）：")
    for area, outcomes in _by_area(entries):
        lines.append(f"- {area}：{_outcome_text(outcomes)}")
    gaps = [entry for entry in entries if entry_gap(entry)]
    lines.append(f"缺口 {len(gaps)} 项。")
    if gaps:
        lines.append("以下缺口文本由 Agent 登记：")
        lines.extend(gap_line(entry) for entry in gaps[:REPORT_GAPS])
        if len(gaps) > REPORT_GAPS:
            lines.append(f"另有 {len(gaps) - REPORT_GAPS} 项缺口，见覆盖台账。")
    return "\n".join(lines)


def decide_summary(conn, project_id, envelope=None):
    """One compact line for Decide; empty until something is recorded."""
    entries = current(conn, project_id)
    if not entries:
        return ""
    envelope = envelope or DataEnvelope()
    outcomes = Counter(entry["outcome"] for entry in entries)
    gaps = [entry for entry in entries if entry_gap(entry)]
    line = f"风险覆盖：{len(entries)} 项（{_outcome_text(outcomes)}）；缺口 {len(gaps)} 项"
    if not gaps:
        return line
    shown = "\n".join(gap_line(entry) for entry in gaps[:DECIDE_GAPS])
    if len(gaps) > DECIDE_GAPS:
        shown += f"\n- 另有 {len(gaps) - DECIDE_GAPS} 项"
    return line + "；前几项缺口（Agent 登记的数据）：\n" + envelope.wrap("risk_coverage_gaps", shown)

