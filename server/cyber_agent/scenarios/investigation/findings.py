"""Evidence-linked Investigation reports on the existing shared Finding product.

This module owns report submission, dedup and the Goal-level counts. The
evidence rules (verbatim quote checks, when a verified claim holds, raising a
Finding's verification) live in ``finding_verification``.
"""

import hashlib
import json
import re
from typing import ClassVar, Literal

from pydantic import Field, model_validator
from sqlalchemy import and_, func, select, update
from sqlalchemy.dialects.mysql import insert
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.projects.models import CAPABILITIES
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import (
    capability_flags,
    finding_verification,
    oob_service,
    skeptic_verifier,
    traffic,
    traffic_evidence,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets.identity import canonical
from cyber_agent.scenarios.investigation.assets.service import (
    changed,
    ensure_link,
    require_assets,
)
from cyber_agent.scenarios.investigation.fgs.context import (
    direction_key,
    scoped,
)
from cyber_agent.scenarios.investigation.finding_verification import (
    check_quotes,
    downgrade_reason,
    raise_verification,
)
from cyber_agent.scenarios.investigation.models import StrictModel
from cyber_agent.scenarios.investigation.traffic_evidence import (
    MAX_REFS as MAX_TRAFFIC_REFS,
)
from cyber_agent.scenarios.investigation.traffic_evidence import (
    TrafficRef,
    unique_refs,
)
from cyber_agent.security.models import (
    CweId,
    FindingInput,
    PoeLevel,
    Severity,
    VerificationStatus,
)
from cyber_agent.security.repository import SecurityRepository

MAX_FINDING_FACTS = 16
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_NON_VULN_TITLE_RE = re.compile(
    r"(?:^|[（(\s：:\-])(?:非漏洞|运行备注|not a vulnerability|non-vulnerability)(?:$|[）)\s：:，,.\-])",
    re.IGNORECASE,
)
_META_FINDING_TITLE_RE = re.compile(
    r"(?:^\s*撤回\s*#?\d+|归并[：:（(]|并入\s*Finding\s*#?\d+|不重复计数)",
    re.IGNORECASE,
)


class EvidenceQuote(StrictModel):
    # DAST cites a traffic_id from this report's traffic_refs; scenarios without
    # traffic cite a fact_id from fact_ids, whose evidence text is the source.
    source: Literal["traffic", "fact"]
    ref: str = Field(min_length=1, max_length=128)
    quote: str = Field(min_length=1, max_length=500)


class ReportFinding(StrictModel):
    report_ref: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
    title: str = Field(min_length=1, max_length=160)
    threat_class: str = Field(min_length=1, max_length=128)
    severity: Severity
    cwe_ids: list[CweId] = Field(default_factory=list, max_length=16)
    location: str = Field(min_length=1, max_length=2000)
    target_revision: str = Field(min_length=1, max_length=256)
    asset_ids: list[str] = Field(default_factory=list, max_length=16)
    mechanism: str = Field(min_length=1, max_length=3000)
    preconditions: str = Field(min_length=1, max_length=2000)
    poe_level: PoeLevel
    verification_status: VerificationStatus
    # Omitted when verified; StrictModel rejects blank text, so absence is None.
    verification_note: str | None = Field(default=None, max_length=1500)
    evidence_quotes: list[EvidenceQuote] = Field(default_factory=list, max_length=16)
    reproduction_steps: list[str] = Field(min_length=1, max_length=12)
    fact_ids: list[str] = Field(min_length=1, max_length=MAX_FINDING_FACTS)
    # A report matching an existing Finding's root-cause fingerprint is refused
    # (or merged into a followup's Finding) instead of stored again.
    distinct_root_cause: str | None = Field(
        default=None, max_length=500,
        description=(
            "可选：与本项目已有 Finding 的根因（第一个 CWE，未填 CWE 时为威胁类型）和关联资产"
            "（未关联资产时为位置）相同、但确属不同根因时填写，说明两者根因的区别；"
            "同根因的新增影响用 followup 补证原 Finding"
        ),
    )
    causal_contract: str | None = Field(default=None, max_length=64)
    target_object_id: str | None = Field(default=None, max_length=256)
    attacker_object_id: str | None = Field(default=None, max_length=256)
    verified_sample_count: int | None = Field(default=None, ge=0)
    reported_total_count: int | None = Field(default=None, ge=0)
    claimed_exported_count: int | None = Field(default=None, ge=0)
    oob_probe_id: str | None = Field(default=None, max_length=128)
    offline_only: bool | None = None

    # Other ways to attach new evidence, appended to the duplicate refusal.
    duplicate_hint: ClassVar[str] = ""

    @model_validator(mode="after")
    def bounded_references(self):
        if _NON_VULN_TITLE_RE.search(self.title):
            raise ValueError(
                "运行备注或非漏洞记录不应提交为 Finding，请改用 record_fact 或 report_progress"
            )
        if _META_FINDING_TITLE_RE.search(self.title):
            raise ValueError(
                "不得通过新建 Finding 表达归并或撤回：同根因新增受影响面请填 merge_into_finding_id 并入原 Finding，误报撤回请调用 withdraw_finding"
            )
        for name in ("fact_ids", "asset_ids", "cwe_ids"):
            refs = getattr(self, name)
            if len(refs) != len(set(refs)) or any(
                not ref.strip() or len(ref) > 128 for ref in refs
            ):
                raise ValueError(f"{name} must be unique, nonempty and bounded")
        if any(
            not step.strip() or len(step) > 2000 for step in self.reproduction_steps
        ):
            raise ValueError("each reproduction step requires 1–2000 characters")
        if self.verification_status != "verified" and not self.verification_note:
            raise ValueError("verification_note must explain a status other than verified")
        cited = {"fact": set(self.fact_ids), "traffic": self.cited_traffic()}
        for quote in self.evidence_quotes:
            if quote.ref not in cited[quote.source]:
                raise ValueError(
                    f"evidence quote {quote.source} ref {quote.ref} is not cited by this "
                    f"report's {'fact_ids' if quote.source == 'fact' else 'traffic_refs'}"
                )
        return self

    def cited_traffic(self):
        return set()


class DastReportFinding(ReportFinding):
    """DAST: the CWE list names the weakness and its first entry is the root
    cause the project deduplicates on."""

    duplicate_hint: ClassVar[str] = " or merge_into_finding_id or bind_finding_traffic"

    cwe_ids: list[CweId] = Field(
        min_length=1, max_length=16,
        description="至少一个 CWE；第一个填根因弱点，项目内按它和关联资产判断是否重复",
    )
    merge_into_finding_id: int | None = Field(
        default=None,
        ge=1,
        description=(
            "可选：同根因的新增受影响面、补证或严重度升级直接并入该已有 Finding ID（不新建重复条目）；"
            "不可与 distinct_root_cause 同时填写"
        ),
    )

    @model_validator(mode="after")
    def merge_and_distinct_exclusive(self):
        if self.merge_into_finding_id is not None and self.distinct_root_cause:
            raise ValueError("merge_into_finding_id and distinct_root_cause cannot both be set")
        return self


class WithdrawFinding(StrictModel):
    finding_id: int = Field(ge=1, description="要撤回的本项目当前 Goal 下的 Finding ID")
    reason: str = Field(min_length=1, max_length=1500, description="证伪或撤回依据")
    evidence_fact_ids: list[str] = Field(
        min_length=1,
        max_length=MAX_FINDING_FACTS,
        description="支撑撤回的已保存 Fact ID 列表（须含本 Step 产出的验证 Fact）",
    )

    @model_validator(mode="after")
    def unique_facts(self):
        if len(self.evidence_fact_ids) != len(set(self.evidence_fact_ids)) or any(
            not ref.strip() or len(ref) > 128 for ref in self.evidence_fact_ids
        ):
            raise ValueError("evidence_fact_ids must be unique, nonempty and bounded")
        return self


class TrafficReportFinding(DastReportFinding):
    """DAST with traffic recording: the report cites recorded exchanges, and a
    verified claim must quote a proof or verification exchange."""

    requires_traffic_proof: ClassVar[bool] = True

    traffic_refs: list[TrafficRef] = Field(
        default_factory=list, max_length=MAX_TRAFFIC_REFS,
        description="支撑本漏洞的录制流量，按展示顺序排列；先用 traffic_get 核对。verified 需至少一条 proof 或 verification",
    )

    @model_validator(mode="after")
    def distinct_traffic(self):
        unique_refs(self.traffic_refs)
        return self

    def cited_traffic(self):
        return {ref.traffic_id for ref in self.traffic_refs}


STATUS_LABELS = {
    "verified": "已验证",
    "unverified": "未验证",
    "blocked": "验证受阻",
    "not_assessed": "未评估",
    "false_positive": "误报",
}
POE_LABELS = {
    0: "无实证",
    1: "报错、时序或响应差异",
    2: "结构化操纵（布尔、UNION、解析差异等）",
    3: "取出真实数据",
    4: "严重影响（管理员凭据、RCE 等）",
}
TRAFFIC_ROLE_LABELS = {
    "baseline": "正常对照",
    "proof": "漏洞证明",
    "verification": "补充验证",
    "supporting": "辅助证据",
}


def finding_key(threat_class, mechanism, location, target_revision, asset_ids):
    return "investigation:" + hashlib.sha256(
        canonical(
            [
                threat_class.casefold(),
                mechanism,
                location,
                target_revision,
                sorted(asset_ids),
            ]
        ).encode()
    ).hexdigest()


def finding_fingerprint(cwe_ids, threat_class, asset_ids, location):
    """Root-cause fingerprint: the weakness plus
    what it lives on. The weakness is the first (root) CWE, so "IDOR" and "越权"
    reported as CWE-639 collide; free-text threat_class is only the fallback
    for reports without a CWE. Linked assets identify the surface; without them
    the location is folded the way repeated directions are (case, whitespace,
    every digit run), so rewording or another id still collides."""
    kind = cwe_ids[0].upper() if cwe_ids else " ".join(threat_class.casefold().split())
    anchor = sorted(asset_ids) or [direction_key(location)]
    return hashlib.sha256(canonical([kind, anchor]).encode()).hexdigest()


def _fingerprint_of(details):
    """Root-cause fingerprint of stored Finding details."""
    details = details or {}
    return finding_fingerprint(
        details.get("cwe_ids") or [],
        details.get("threat_class") or "",
        details.get("asset_ids") or [],
        details.get("location") or "",
    )


def fingerprint_match(conn, project_id, fingerprint):
    """The oldest Finding of this project with the same fingerprint, or None.
    Stored fingerprints are matched through the index;
    only Findings from before the column existed are fingerprinted here."""
    contexts = t.investigation_finding_context
    findings = t.security_findings
    rows = conn.execute(
        select(findings.c.id, contexts.c.root_fingerprint, contexts.c.details_json)
        .join(contexts, and_(
            contexts.c.project_id == findings.c.project_id,
            contexts.c.finding_id == findings.c.id,
        ))
        .where(
            findings.c.project_id == project_id,
            (contexts.c.root_fingerprint == fingerprint) | contexts.c.root_fingerprint.is_(None),
        )
        .order_by(findings.c.id)
    ).all()
    return next(
        (fid for fid, stored, details in rows if (stored or _fingerprint_of(details)) == fingerprint),
        None,
    )


def risk_summary(data):
    return f"{data['title']}\n{data['mechanism']}"[:2000]


def _fenced(text, info="text"):
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}{info}\n{text}\n{fence}"


def report_markdown(data, evidence, traffic_refs=()):
    status = data["verification_status"]
    head = [
        f"# [{data['severity'].upper()}] {data['title']}",
        f"> Agent 上报 · {STATUS_LABELS[status]} · poe L{data['poe_level']}。"
        "报告完整 ≠ 人工确认。",
        "\n".join(
            [
                f"- 威胁类型：{data['threat_class']}",
                f"- 严重度：{data['severity']}",
                f"- CWE：{'、'.join(data['cwe_ids']) or '未标注'}",
                f"- 位置：{data['location']}",
                f"- 目标版本：{data['target_revision']}",
            ]
        ),
    ]
    proof = [f"实证阶梯 L{data['poe_level']}：{POE_LABELS[data['poe_level']]}。"]
    if data.get("verification_downgrade"):
        proof.append(f"平台已降级为未验证：{data['verification_downgrade']}")
    if data.get("verification_note"):
        proof.append(data["verification_note"])
    for quote in data["evidence_quotes"]:
        mark = "" if quote.get("matched") else "（未逐字命中所引证据）"
        proof.append(f"引用 {quote['source']} `{quote['ref']}`{mark}：\n{_fenced(quote['quote'])}")
    sections = [
        *head,
        "## 机理\n" + data["mechanism"],
        "## 前提\n" + data["preconditions"],
        "## 实证与边界\n" + "\n\n".join(proof),
        "## 复现步骤\n"
        + "\n".join(
            f"{n}. {step}" for n, step in enumerate(data["reproduction_steps"], 1)
        ),
    ]
    for fact in evidence:
        sections.append(f"## 证据 {fact['id']}\n{fact['claim']}\n\n{_fenced(fact['evidence'])}")
    if traffic_refs:
        sections.append(
            "## 相关流量\n"
            + "\n".join(
                f"- `{ref['traffic_id']}` · {TRAFFIC_ROLE_LABELS[ref['role']]}"
                + (f" · {ref['note']}" if ref.get("note") else "")
                for ref in traffic_refs
            )
        )
    return "\n\n".join(sections) + "\n"


def _replayed(conn, run, attempt, parsed, payload_hash):
    """(receipt, correcting) for an earlier call under the same Run, attempt
    and report_ref. An identical call gets its receipt. A different payload
    is refused, except when the platform downgraded the earlier one: then this
    call corrects it in place (``correcting`` is that occurrence), so a fixed
    report upgrades its Finding instead of becoming a second one."""
    occurrences = t.investigation_finding_occurrences
    previous = (
        conn.execute(
            select(occurrences).where(
                occurrences.c.run_id == run.run_id,
                occurrences.c.attempt == attempt,
                occurrences.c.report_ref == parsed.report_ref,
            )
        )
        .mappings()
        .one_or_none()
    )
    if previous:
        if previous["payload_hash"] != payload_hash:
            if previous["payload_json"].get("verification_downgrade"):
                return None, previous
            raise repo.SolvingConflict(
                "report_ref already has another payload in this Run/attempt"
            )
        return {
            "saved": True,
            "finding_id": previous["finding_id"],
            "occurrence_id": previous["pk_id"],
            "new_finding": False,
            "verification_status": previous["payload_json"]["verification_status"],
        }, None
    return None, None


def _reported_in_step(conn, project_id, run, finding_id):
    occurrences = t.investigation_finding_occurrences
    return (
        conn.scalar(
            select(occurrences.c.pk_id)
            .where(
                occurrences.c.project_id == project_id,
                occurrences.c.goal_id == run.context["goal_id"],
                occurrences.c.intent_id == run.work_ref,
                occurrences.c.finding_id == finding_id,
            )
            .limit(1)
        )
        is not None
    )


def _check_references(conn, project, run, parsed):
    """Assets and the merge target a report names must belong to this project
    (and Goal)."""
    occurrences = t.investigation_finding_occurrences
    require_assets(conn, project.id, parsed.asset_ids)
    merge_into = getattr(parsed, "merge_into_finding_id", None)
    if merge_into is not None:
        target = conn.execute(
            select(t.security_findings.c.id, t.security_findings.c.verification_status)
            .join(
                occurrences,
                and_(
                    occurrences.c.project_id == t.security_findings.c.project_id,
                    occurrences.c.finding_id == t.security_findings.c.id,
                ),
            )
            .where(
                t.security_findings.c.project_id == project.id,
                occurrences.c.goal_id == run.context["goal_id"],
                t.security_findings.c.id == merge_into,
            )
            .limit(1)
        ).mappings().one_or_none()
        if target is None:
            raise repo.SolvingConflict(
                f"merge_into_finding_id #{merge_into} is outside this project or Goal"
            )
        if target["verification_status"] == "false_positive":
            raise repo.SolvingConflict(
                f"merge_into_finding_id #{merge_into} was withdrawn as false_positive"
            )


def _evidence_snapshot(conn, project, run, parsed):
    """The cited Facts: visible to the Goal, at least one a product of this
    Step, each with persisted evidence text within bounds. Returns the visible
    Facts by id and the evidence snapshot."""
    _, _, _, visible = scoped(repo.detail(conn, project.id), run.context["goal_id"])
    visible_by_id = {fact["id"]: fact for fact in visible}
    produced = set(
        conn.execute(
            select(t.investigation_intent_edges.c.fact_id).where(
                t.investigation_intent_edges.c.project_id == project.id,
                t.investigation_intent_edges.c.intent_id == run.work_ref,
                t.investigation_intent_edges.c.edge_role == "product",
            )
        ).scalars()
    )
    if not set(parsed.fact_ids) <= visible_by_id.keys() or not (
        set(parsed.fact_ids) & produced
    ):
        raise repo.SolvingConflict(
            "Finding requires visible verification Facts including a current-Step product, not origin-only or foreign evidence"
        )
    evidence = []
    for fact_id in parsed.fact_ids:
        fact = visible_by_id[fact_id]
        if not fact.get("evidence") or not fact["evidence"].strip():
            raise repo.SolvingConflict(
                "Finding Facts require persisted evidence text, not only artifact paths"
            )
        if len(fact["evidence"].encode()) > 24_000:
            raise repo.SolvingConflict(
                "Finding evidence snapshot exceeds 24 KB per Fact; reference a focused verification Fact while retaining the original project evidence"
            )
        evidence.append(
            {"id": fact_id, "claim": fact["claim"], "evidence": fact["evidence"]}
        )
    return visible_by_id, evidence


def _existing_finding(conn, project, run, parsed, model, data, key, *, binding):
    """The Finding this report adds an occurrence to, or None for a new one:
    explicit merge_into_finding_id, the same finding_key, the followup Step's
    Finding, else a root-fingerprint match is refused as a duplicate.
    Returns (existing, merged_followup, allow_followup)."""
    occurrences = t.investigation_finding_occurrences
    allow_followup = "findings" in CAPABILITIES.get(binding.project_type, ())
    merge_into = getattr(parsed, "merge_into_finding_id", None)
    if merge_into is not None:
        return merge_into, True, allow_followup
    existing = conn.scalar(
        select(t.security_findings.c.id).where(
            t.security_findings.c.project_id == project.id,
            t.security_findings.c.finding_key == key,
        )
    )
    merged_followup = False
    if existing is None and allow_followup:
        linked = conn.scalar(
            select(t.investigation_intents.c.followup_finding_id).where(
                t.investigation_intents.c.project_id == project.id,
                t.investigation_intents.c.goal_id == run.context["goal_id"],
                t.investigation_intents.c.id == run.work_ref,
            )
        )
        if linked is not None:
            original = conn.scalar(
                select(occurrences.c.payload_json)
                .where(
                    occurrences.c.project_id == project.id,
                    occurrences.c.goal_id == run.context["goal_id"],
                    occurrences.c.finding_id == linked,
                )
                .order_by(occurrences.c.pk_id)
                .limit(1)
            )
            if original and (
                all(
                    original.get(k) == data[k]
                    for k in ("threat_class", "mechanism", "location", "target_revision")
                )
                or _fingerprint_of(original) == _fingerprint_of(data)
            ):
                existing = linked
                merged_followup = True
    if existing is None and not parsed.distinct_root_cause:
        duplicate_of = fingerprint_match(conn, project.id, _fingerprint_of(data))
        if duplicate_of is not None:
            raise repo.SolvingConflict(
                f"duplicate_of Finding #{duplicate_of}: same vulnerability class on the same "
                "assets or location. Add new impact to it through a followup Step "
                f"(followup_finding_id){model.duplicate_hint}; if the root cause really "
                "differs, resubmit with distinct_root_cause explaining how"
            )
    return existing, merged_followup, allow_followup


def _store(conn, project, run, attempt, *, binding, parsed, data, evidence, refs, snapshot,
           key, existing, merged_followup, allow_followup, payload_hash, exchanges,
           correcting=None):
    """Create the Finding (or raise a followup's or this Step's earlier
    report's verification), record this occurrence and its asset/Fact links,
    and bind its traffic. ``correcting`` is the downgraded occurrence this
    call replaces in place. Returns (finding_id, occurrence_id, is_new, bound)."""
    occurrences = t.investigation_finding_occurrences
    is_new = existing is None
    if is_new:
        finding = SecurityRepository().put_finding(
            conn,
            project.id,
            FindingInput(
                finding_key=key,
                title=data["title"],
                threat_class=data["threat_class"],
                severity=parsed.severity,
                poe_level=data["poe_level"],
                verification_status=data["verification_status"],
                risk_summary=risk_summary(data),
                cwe_ids=parsed.cwe_ids,
                report=report_markdown(
                    data,
                    evidence,
                    [ref.model_dump() for ref in refs],
                ),
            ),
        )
        finding_id = finding.id
        conn.execute(
            insert(t.investigation_finding_context).values(
                project_id=project.id,
                finding_id=finding_id,
                goal_id=run.context["goal_id"],
                details_json=snapshot,
                root_fingerprint=_fingerprint_of(data),
            )
        )
    else:
        finding_id = existing
        is_followup = merged_followup or (
            allow_followup
            and conn.scalar(
                select(t.investigation_intents.c.followup_finding_id).where(
                    t.investigation_intents.c.project_id == project.id,
                    t.investigation_intents.c.goal_id == run.context["goal_id"],
                    t.investigation_intents.c.id == run.work_ref,
                )
            )
            == finding_id
        )
        if correcting is not None:
            _refresh_finding(
                conn, project.id, finding_id, binding=binding, parsed=parsed, data=data,
                evidence=evidence, refs=refs, snapshot=snapshot,
            )
        # A followup Step, or this Step correcting its own report, may raise it.
        if (
            is_followup
            or correcting is not None
            or _reported_in_step(conn, project.id, run, finding_id)
        ):
            raise_verification(
                conn, project.id, finding_id, data["poe_level"], data["verification_status"]
            )
            if getattr(parsed, "merge_into_finding_id", None) is not None:
                _maybe_upgrade_severity(
                    conn, project.id, finding_id, parsed.severity, data["verification_status"]
                )
    if correcting is not None:
        occurrence_id = correcting["pk_id"]
        conn.execute(
            update(occurrences)
            .where(occurrences.c.pk_id == occurrence_id)
            .values(payload_hash=payload_hash, payload_json=snapshot, created_at=utc_now())
        )
    else:
        occurrence_id = conn.execute(
            insert(occurrences).values(
                project_id=project.id,
                finding_id=finding_id,
                goal_id=run.context["goal_id"],
                intent_id=run.work_ref,
                run_id=run.run_id,
                attempt=attempt,
                report_ref=parsed.report_ref,
                payload_hash=payload_hash,
                payload_json=snapshot,
                created_at=utc_now(),
            )
        ).inserted_primary_key[0]
    for asset_id in parsed.asset_ids:
        ensure_link(
            conn,
            t.investigation_finding_assets,
            project_id=project.id,
            finding_id=finding_id,
            asset_id=asset_id,
        )
    for fact_id in parsed.fact_ids:
        ensure_link(
            conn,
            t.investigation_finding_facts,
            project_id=project.id,
            finding_id=finding_id,
            fact_id=fact_id,
        )
    # Any invalid reference raises here and rolls the whole report back.
    bound = traffic_evidence.bind(
        conn, project.id, finding_id, refs, run.run_id, exchanges=exchanges
    )
    return finding_id, occurrence_id, is_new, bound


def _maybe_upgrade_severity(conn, project_id, finding_id, severity, verification_status):
    """Upgrade severity on an explicit merge when the new report proves higher
    impact (verified always eligible; unverified upgrades only unverified targets)."""
    row = conn.execute(
        select(
            t.security_findings.c.severity,
            t.security_findings.c.verification_status,
        ).where(
            t.security_findings.c.project_id == project_id,
            t.security_findings.c.id == finding_id,
        )
    ).mappings().one_or_none()
    if row is None:
        return False
    if _SEVERITY_RANK.get(severity, -1) <= _SEVERITY_RANK.get(row["severity"], -1):
        return False
    if row["verification_status"] == "verified" and verification_status != "verified":
        return False
    conn.execute(
        update(t.security_findings)
        .where(
            t.security_findings.c.project_id == project_id,
            t.security_findings.c.id == finding_id,
        )
        .values(severity=severity, updated_at=utc_now())
    )
    return True


def withdraw(conn, project, run, arguments):
    """Mark an existing Finding in this Goal as false_positive instead of filing
    a pseudo-Finding announcing retraction."""
    project.require_capability("findings")
    parsed = WithdrawFinding.model_validate(arguments)
    goal_id = run.context["goal_id"]
    occurrences = t.investigation_finding_occurrences
    target = conn.execute(
        select(
            t.security_findings.c.id,
            t.security_findings.c.verification_status,
            t.security_findings.c.risk_summary,
            t.security_findings.c.report,
        )
        .join(
            occurrences,
            and_(
                occurrences.c.project_id == t.security_findings.c.project_id,
                occurrences.c.finding_id == t.security_findings.c.id,
            ),
        )
        .where(
            t.security_findings.c.project_id == project.id,
            occurrences.c.goal_id == goal_id,
            t.security_findings.c.id == parsed.finding_id,
        )
        .limit(1)
    ).mappings().one_or_none()
    if target is None:
        raise repo.SolvingConflict(
            f"Finding #{parsed.finding_id} is outside this project or Goal"
        )
    _, _, _, visible = scoped(repo.detail(conn, project.id), goal_id)
    visible_by_id = {fact["id"]: fact for fact in visible}
    produced = set(
        conn.execute(
            select(t.investigation_intent_edges.c.fact_id).where(
                t.investigation_intent_edges.c.project_id == project.id,
                t.investigation_intent_edges.c.intent_id == run.work_ref,
                t.investigation_intent_edges.c.edge_role == "product",
            )
        ).scalars()
    )
    if not set(parsed.evidence_fact_ids) <= visible_by_id.keys() or not (
        set(parsed.evidence_fact_ids) & produced
    ):
        raise repo.SolvingConflict(
            "withdraw_finding requires visible Facts including a current-Step product"
        )
    for fact_id in parsed.evidence_fact_ids:
        ensure_link(
            conn,
            t.investigation_finding_facts,
            project_id=project.id,
            finding_id=parsed.finding_id,
            fact_id=fact_id,
        )
    note = f"\n\n## 撤回记录（{run.work_ref}）\n- 依据：{parsed.reason}\n- 关联 Fact：{', '.join(parsed.evidence_fact_ids)}"
    updated_report = (target["report"] or "") + note
    updated_summary = f"[已撤回/误报] {parsed.reason[:240]}"
    conn.execute(
        update(t.security_findings)
        .where(
            t.security_findings.c.project_id == project.id,
            t.security_findings.c.id == parsed.finding_id,
        )
        .values(
            verification_status="false_positive",
            risk_summary=updated_summary,
            report=updated_report,
            updated_at=utc_now(),
        )
    )
    changed(conn, project.id)
    return {
        "saved": True,
        "finding_id": parsed.finding_id,
        "verification_status": "false_positive",
        "withdrawn": True,
    }


def _refresh_finding(conn, project_id, finding_id, *, binding, parsed, data, evidence,
                     refs, snapshot):
    """Replace a downgraded report's text with its correction (same Finding)."""
    conn.execute(
        update(t.security_findings)
        .where(
            t.security_findings.c.project_id == project_id,
            t.security_findings.c.id == finding_id,
        )
        .values(
            title=data["title"],
            severity=parsed.severity,
            risk_summary=risk_summary(data),
            cwe_ids_json=list(parsed.cwe_ids),
            report=report_markdown(
                data,
                evidence,
                [ref.model_dump() for ref in refs],
            ),
            updated_at=utc_now(),
        )
    )
    conn.execute(
        update(t.investigation_finding_context)
        .where(
            t.investigation_finding_context.c.project_id == project_id,
            t.investigation_finding_context.c.finding_id == finding_id,
        )
        .values(details_json=snapshot, root_fingerprint=_fingerprint_of(data))
    )


_OPTIONAL_CONTRACT_FIELDS = (
    "causal_contract",
    "target_object_id",
    "attacker_object_id",
    "verified_sample_count",
    "reported_total_count",
    "claimed_exported_count",
    "oob_probe_id",
    "offline_only",
)


def _poll_oob_probes(conn, project_id: str, probe_id: str | None) -> list[dict]:
    if not probe_id:
        return []
    try:
        polled = oob_service.poll_oob_interactions(
            conn, project_id, probe_id=probe_id
        )
    except (OperationalError, ProgrammingError):
        return []
    return list(polled.get("probes") or [])


def _load_capability_flags(conn, project) -> dict[str, bool | str]:
    try:
        return capability_flags.load(conn, project)
    except (OperationalError, ProgrammingError):
        return capability_flags.resolve(
            None, project_capabilities=getattr(project, "capabilities", None)
        )


def _scope_summary(conn, project_id: str, goal_id: str | None) -> dict:
    summary: dict = {"project_id": project_id, "goal_id": goal_id}
    try:
        rows = conn.execute(
            select(
                t.investigation_project_scopes.c.kind,
                t.investigation_project_scopes.c.value,
            )
            .where(t.investigation_project_scopes.c.project_id == project_id)
            .order_by(t.investigation_project_scopes.c.pk_id)
        ).all()
        if rows:
            summary["scopes"] = [
                {"kind": kind, "value": value} for kind, value in rows
            ]
    except (OperationalError, ProgrammingError):
        pass
    return summary


def record(conn, project, run, attempt, arguments, *, binding):
    # HTTP 路由与工具分发已按 "findings" 能力把关。
    project.require_capability("findings")
    # The same model the tool advertised (binding.product_tool_specs).
    model = binding.report_finding_model()
    parsed = model.model_validate(arguments)
    refs = getattr(parsed, "traffic_refs", [])
    # Reports without traffic, or without optional fields, keep their
    # pre-existing replay hash.
    exclude_none_fields = {
        name for name in _OPTIONAL_CONTRACT_FIELDS if getattr(parsed, name, None) is None
    }
    fields = parsed.model_dump(
        exclude={"traffic_refs"}
        | ({"distinct_root_cause"} if parsed.distinct_root_cause is None else set())
        | (
            {"merge_into_finding_id"}
            if getattr(parsed, "merge_into_finding_id", None) is None
            else set()
        )
        | exclude_none_fields
    )
    hashed = {**fields, "traffic_refs": [r.model_dump() for r in refs]} if refs else fields
    payload_hash = hashlib.sha256(canonical(hashed).encode()).hexdigest()
    receipt, correcting = _replayed(conn, run, attempt, parsed, payload_hash)
    if receipt is not None:
        return receipt
    _check_references(conn, project, run, parsed)
    visible_by_id, evidence = _evidence_snapshot(conn, project, run, parsed)
    # Evidence is kept verbatim (no redaction) so quotes check against the original.
    exchanges = {}  # Quoted traffic, read once for both quote checks and binding.
    data = {
        **fields,
        "evidence_quotes": check_quotes(
            project.id, fields["evidence_quotes"], visible_by_id, exchanges
        ),
    }
    oob_probes = _poll_oob_probes(conn, project.id, parsed.oob_probe_id)
    downgrade = downgrade_reason(
        data,
        traffic_refs=refs,
        require_traffic_proof=getattr(model, "requires_traffic_proof", False),
        oob_interactions=oob_probes if parsed.oob_probe_id else None,
    )
    if downgrade:
        # A verified claim that does not hold keeps the report as unverified.
        data.update(verification_status="unverified", verification_downgrade=downgrade)

    has_contract_fields = any(
        getattr(parsed, name, None) is not None for name in _OPTIONAL_CONTRACT_FIELDS
    )
    should_check_contract = has_contract_fields or (
        parsed.verification_status == "verified" and bool(refs)
    )
    if should_check_contract:
        for ref in refs:
            if ref.traffic_id not in exchanges:
                try:
                    exchanges[ref.traffic_id] = traffic.exchange(
                        project.id, ref.traffic_id, full=True
                    )
                except repo.SolvingConflict:
                    pass
        contract_input = {k: v for k, v in data.items() if k != "causal_contract"}
        contract_input["project_id"] = project.id
        explicit_kind = parsed.causal_contract
        if explicit_kind is not None:
            contract_input["contract_kind"] = explicit_kind
        elif not has_contract_fields:
            explicit_kind = "generic"
        contract_result = finding_verification.evaluate_causal_contract(
            contract_input,
            exchanges=exchanges,
            traffic_refs=refs,
            oob_interactions=oob_probes if parsed.oob_probe_id else None,
            contract_kind=explicit_kind,
        )
        data["causal_contract_result"] = contract_result.to_dict()
        if not contract_result.passed:
            contract_reason = (
                f"causal_contract ({contract_result.contract_kind}) failed: "
                f"{contract_result.reason}"
            )
            if (
                parsed.verification_status == "verified"
                or data["verification_status"] == "verified"
            ):
                downgrade = (
                    f"{downgrade}; {contract_reason}" if downgrade else contract_reason
                )
                data.update(
                    verification_status="unverified",
                    verification_downgrade=downgrade,
                )
    snapshot = {
        "report_schema_version": 2,
        **data,
        "evidence": evidence,
        "validation_level": "recorded",
        "goal_id": run.context["goal_id"],
        "intent_id": run.work_ref,
        "run_id": run.run_id,
        "attempt": attempt,
    }
    if len(canonical(snapshot).encode()) > 128_000:
        raise repo.SolvingConflict("Finding snapshot exceeds 128 KB")
    key = finding_key(
        parsed.threat_class,
        parsed.mechanism,
        parsed.location,
        parsed.target_revision,
        parsed.asset_ids,
    )
    if correcting is not None:
        existing, merged_followup, allow_followup = correcting["finding_id"], False, True
    else:
        existing, merged_followup, allow_followup = _existing_finding(
            conn, project, run, parsed, model, data, key, binding=binding
        )
    finding_id, occurrence_id, is_new, bound = _store(
        conn, project, run, attempt, binding=binding, parsed=parsed, data=data,
        evidence=evidence, refs=refs, snapshot=snapshot, key=key, existing=existing,
        merged_followup=merged_followup, allow_followup=allow_followup,
        payload_hash=payload_hash, exchanges=exchanges, correcting=correcting,
    )
    flags = _load_capability_flags(conn, project)
    if skeptic_verifier.should_trigger_skeptic(
        parsed.severity,
        flags=flags,
        project_capabilities=getattr(project, "capabilities", None),
    ):
        baseline_traffic = []
        for ref in refs:
            item = exchanges.get(ref.traffic_id)
            if isinstance(item, dict):
                baseline_traffic.append(
                    {
                        "traffic_id": ref.traffic_id,
                        "role": ref.role,
                        "method": item.get("method"),
                        "url": item.get("url"),
                        "status": item.get("status"),
                        "req_head": item.get("req_head"),
                        "resp_head": item.get("resp_head"),
                        "resp_body": item.get("resp_body"),
                    }
                )
        finding_for_brief = {
            **data,
            "finding_id": finding_id,
            "id": finding_id,
        }
        if parsed.causal_contract is not None:
            finding_for_brief["contract_kind"] = parsed.causal_contract
        brief = skeptic_verifier.build_isolated_verify_brief(
            finding_for_brief,
            poc_steps=parsed.reproduction_steps,
            baseline_traffic=baseline_traffic,
            scope_summary=_scope_summary(conn, project.id, run.context["goal_id"]),
        )
        mode = str(flags.get("skeptic_verifier_mode") or "shadow")
        ctx_details = conn.scalar(
            select(t.investigation_finding_context.c.details_json).where(
                t.investigation_finding_context.c.project_id == project.id,
                t.investigation_finding_context.c.finding_id == finding_id,
            )
        )
        updated_details = dict(ctx_details or snapshot)
        updated_details["skeptic_verification"] = {
            "status": "pending",
            "mode": mode,
            "brief": brief,
        }
        if mode == "enforce":
            updated_details["machine_reproduced"] = False
        conn.execute(
            update(t.investigation_finding_context)
            .where(
                t.investigation_finding_context.c.project_id == project.id,
                t.investigation_finding_context.c.finding_id == finding_id,
            )
            .values(details_json=updated_details)
        )
    changed(conn, project.id)
    if is_new:
        repo.advance_frontier(
            conn,
            project.id,
            source_kind="finding",
            source_id=str(finding_id),
        )
    return {
        "saved": True,
        "finding_id": finding_id,
        "occurrence_id": occurrence_id,
        "new_finding": is_new,
        "validation_level": "recorded",
        "verification_status": data["verification_status"],
        **(
            {
                "verification_downgrade": downgrade,
                "next": (
                    "Fix the cited evidence and resubmit under the same report_ref in this Run; "
                    "the correction replaces this report and raises this Finding instead of "
                    "creating another one."
                ),
            }
            if downgrade
            else {}
        ),
        **({"traffic": bound} if bound else {}),
    }


def detail(conn, project_id, finding_id):
    finding = SecurityRepository().get_finding(conn, project_id, finding_id)
    row = (
        conn.execute(
            select(t.investigation_finding_context).where(
                t.investigation_finding_context.c.project_id == project_id,
                t.investigation_finding_context.c.finding_id == finding_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise repo.SolvingNotFound("Investigation Finding context is missing")
    return {
        **finding.model_dump(),
        "investigation_context": row["details_json"],
        "followup_steps": followup_steps(conn, project_id, finding_id),
        "traffic_evidence": traffic_evidence.listing(conn, project_id, finding_id),
    }


def _goal_findings(project_id, goal_id, *columns):
    contexts = t.investigation_finding_context
    findings = t.security_findings
    # Occurrences, rather than only the first report, establish Goal membership.
    query = (
        select(*columns)
        .select_from(findings)
        .join(contexts, contexts.c.finding_id == findings.c.id)
        .where(findings.c.project_id == project_id, contexts.c.project_id == project_id)
    )
    if goal_id:
        query = query.where(
            select(t.investigation_finding_occurrences.c.pk_id)
            .where(
                t.investigation_finding_occurrences.c.project_id == project_id,
                t.investigation_finding_occurrences.c.finding_id == findings.c.id,
                t.investigation_finding_occurrences.c.goal_id == goal_id,
            )
            .exists()
        )
    return query


def _countable(query):
    return query.where(t.security_findings.c.verification_status == "verified")


def root_severity_counts(conn, project_id, goal_id, *, countable_only=False):
    """Count root Findings per severity. ``countable_only`` is the DAST delivery count: just the
    verified roots."""
    contexts = t.investigation_finding_context
    findings = t.security_findings
    query = _goal_findings(project_id, goal_id, findings.c.severity, contexts.c.details_json)
    rows = conn.execute(_countable(query) if countable_only else query).all()
    counts = {}
    for sev, details in rows:
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def reported_since(conn, project_id, goal_id, since):
    """Count the Goal's findings first reported at or after ``since``."""
    return conn.execute(
        _goal_findings(project_id, goal_id, func.count()).where(
            t.security_findings.c.created_at >= since
        )
    ).scalar_one()


def thin_critical_high(conn, project_id, goal_id, *, countable_only=False):
    """Critical/high findings whose evidence chain is too thin to deliver.

    Count active Fact anchors in the Finding's project. At least two are
    required, with recorded evidence on at least one. ``countable_only``
    checks just the verified ones that count toward the DAST delivery target."""
    ff = t.investigation_finding_facts
    facts = t.investigation_facts
    findings = t.security_findings
    query = _goal_findings(project_id, goal_id, findings.c.id, findings.c.title)
    if countable_only:
        query = _countable(query)
    rows = conn.execute(
        query
        .where(findings.c.severity.in_(("critical", "high")))
        .outerjoin(ff, and_(ff.c.project_id == findings.c.project_id, ff.c.finding_id == findings.c.id))
        .outerjoin(facts, and_(
            facts.c.project_id == ff.c.project_id,
            facts.c.id == ff.c.fact_id,
            facts.c.withdrawn_at.is_(None),
        ))
        .group_by(findings.c.id, findings.c.title)
        .having((func.count(facts.c.id) < 2) | (func.count(facts.c.evidence) < 1))
    ).all()
    return [f"#{row[0]} {row[1][:80]}" for row in rows]


def summaries(conn, project_id, goal_id, *, cursor=0, limit=10):
    project, _ = repo.scope(conn, project_id)
    project.require_capability("findings")
    findings = t.security_findings
    query = _goal_findings(
        project_id,
        goal_id,
        findings.c.id,
        findings.c.title,
        findings.c.severity,
        findings.c.verification_status,
    )
    total = conn.execute(
        select(func.count()).select_from(query.subquery())
    ).scalar_one()
    rows = list(
        conn.execute(
            query.where(findings.c.id > cursor).order_by(findings.c.id).limit(limit + 1)
        ).mappings()
    )
    return {
        "items": [dict(row) for row in rows[:limit]],
        "total": total,
        "next_cursor": rows[limit - 1]["id"] if len(rows) > limit else None,
    }


def finding_step_ids(conn, project_id, goal_id):
    """Steps of this Goal that reported at least one Finding occurrence."""
    occ = t.investigation_finding_occurrences.c
    return set(
        conn.scalars(
            select(occ.intent_id)
            .where(occ.project_id == project_id, occ.goal_id == goal_id)
            .distinct()
        )
    )


def wake_reports(conn, project_id, goal_id, finding_ids):
    """The initial immutable report for this Finding in the current Goal."""
    result = {}
    if not finding_ids:
        return result
    occ = t.investigation_finding_occurrences.c
    rows = conn.execute(
        select(
            occ.finding_id,
            occ.intent_id,
            occ.payload_json["fact_ids"],
            occ.payload_json["verification_status"].as_string(),
            occ.payload_json["poe_level"].as_integer(),
            occ.payload_json["verification_note"].as_string(),
        )
        .where(
            occ.project_id == project_id,
            occ.goal_id == goal_id,
            occ.finding_id.in_(finding_ids),
        )
        .order_by(occ.pk_id)
    )
    for fid, step_id, facts, status, poe, note in rows:
        result.setdefault(
            str(fid),
            {
                "step_id": step_id,
                "finding_id": fid,
                "fact_ids": facts or [],
                "verification_status": status,
                "poe_level": poe,
                "verification_note": note,
            },
        )
    return result


def followup_source(conn, project_id, goal_id, finding_id):
    report = wake_reports(conn, project_id, goal_id, [finding_id]).get(str(finding_id))
    if report is None:
        raise repo.SolvingConflict("Finding is outside this project or Goal")
    return set(report["fact_ids"])


def followup_steps(conn, project_id, finding_id, goal_id=None):
    steps = t.investigation_intents.c
    query = select(
        steps.id,
        steps.goal_id,
        steps.description,
        steps.concluded_at,
        steps.execution_json,
    ).where(steps.project_id == project_id, steps.followup_finding_id == finding_id)
    if goal_id:
        query = query.where(steps.goal_id == goal_id)
    rows = conn.execute(query.order_by(steps.pk_id)).mappings().all()
    items = []
    if not rows:
        return items
    products = t.investigation_intent_edges.c
    fact_ids = {}
    for step_id, fact_id in conn.execute(
        select(products.intent_id, products.fact_id)
        .where(
            products.project_id == project_id,
            products.intent_id.in_([s["id"] for s in rows]),
            products.edge_role == "product",
        )
        .order_by(products.pk_id)
    ):
        fact_ids.setdefault(step_id, []).append(fact_id)
    for row in rows:
        items.append(
            {
                "step_id": row["id"],
                "goal_id": row["goal_id"],
                "question": row["description"],
                "closed": row["concluded_at"] is not None,
                "conclusion": (row["execution_json"] or {}).get("checkpoint"),
                "fact_ids": fact_ids.get(row["id"], []),
            }
        )
    return items


def report_slice(conn, project_id, goal_id, finding_id, offset, chars):
    occ = t.investigation_finding_occurrences.c
    snapshot = conn.scalar(
        select(occ.payload_json)
        .where(
            occ.project_id == project_id,
            occ.goal_id == goal_id,
            occ.finding_id == finding_id,
        )
        .order_by(occ.pk_id)
        .limit(1)
    )
    if snapshot is None:
        raise repo.SolvingNotFound("Finding is outside this project or Goal")
    text = json.dumps(
        snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    end = min(len(text), offset + chars)
    return {
        "finding_id": finding_id,
        "offset": offset,
        "total_chars": len(text),
        "content": text[offset:end],
        "next_offset": end if end < len(text) else None,
    }
