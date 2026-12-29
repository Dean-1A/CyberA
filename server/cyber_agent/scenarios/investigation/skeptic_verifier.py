"""Independent Adversarial Skeptic Verifier (P3-C4).

Provides zero-history isolated verification briefs, deterministic adversarial
counter-evidence replay probes, and Shadow / Enforce verdict settlement backed
by ``investigation_finding_context`` and ``investigation_review_queue``.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from pydantic import Field, model_validator
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError

from cyber_agent.core.errors import InvalidInput, ResourceMissing
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import DuplicateKeyError, utc_now
from cyber_agent.scenarios.investigation import capability_flags
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.finding_verification import (
    _evaluate_data_exposure_contract,
    _extract_response_text,
    _infer_contract_kind,
    _parse_status_code,
    _resolve_control_exchanges,
    detect_soft_deny,
    has_verified_oob_evidence,
    responses_structurally_equivalent,
)
from cyber_agent.scenarios.investigation.models import StrictModel
from cyber_agent.scenarios.investigation.oob_service import (
    sanitize_headers,
    sanitize_raw_request,
)

HIGH_IMPACT_SEVERITIES = frozenset({"high", "critical"})

# Strict allowlist of claim fields copied into an isolated verification brief.
# Prior Execute conversation logs, chain-of-thought, tool histories, and agent
# scratchpads are NEVER admitted.
_BRIEF_CLAIM_ALLOWLIST = (
    "finding_id",
    "id",
    "title",
    "threat_class",
    "contract_kind",
    "severity",
    "cwe_ids",
    "location",
    "target_revision",
    "mechanism",
    "preconditions",
    "poe_level",
    "verification_status",
    "target_object_id",
    "attacker_object_id",
    "verified_sample_count",
    "reported_total_count",
    "claimed_exported_count",
    "oob_probe_id",
    "offline_only",
)

ReplayRunner = Callable[[dict[str, Any]], dict[str, Any] | None]


@dataclass(frozen=True)
class SkepticVerdict:
    """Outcome of an independent adversarial skeptic verification run."""

    passed: bool
    verdict: Literal["confirmed", "rejected"]
    checks_run: list[dict[str, Any]] = field(default_factory=list)
    counter_evidence: list[dict[str, Any]] = field(default_factory=list)
    rejection_reason: str | None = None
    checked_at: str = field(default_factory=lambda: utc_now().isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SubmitSkepticVerdictArguments(StrictModel):
    """Structured live-tool arguments for settling an independent skeptic verdict."""

    finding_id: int | None = Field(
        default=None,
        ge=1,
        description=(
            "Target Finding ID being independently verified. Defaults to this Step's "
            "followup_finding_id when set."
        ),
    )
    verdict: Literal["confirmed", "rejected"] = Field(
        description=(
            "Independent adversarial verification outcome: 'confirmed' if independently "
            "reproduced with fresh evidence, or 'rejected' if disproved or false positive."
        ),
    )
    rejection_reason: str | None = Field(
        default=None,
        max_length=1500,
        description=(
            "Required when verdict='rejected': concrete counter-evidence reason "
            "explaining why the claim failed independent reproduction."
        ),
    )
    checks_run: list[dict[str, Any]] = Field(
        default_factory=list,
        max_length=32,
        description="Structured summary of adversarial verification probes executed.",
    )
    counter_evidence: list[dict[str, Any]] = Field(
        default_factory=list,
        max_length=32,
        description="Structured counter-evidence items collected during verification.",
    )

    @model_validator(mode="after")
    def require_rejection_reason(self) -> SubmitSkepticVerdictArguments:
        if self.verdict == "rejected" and not (self.rejection_reason or "").strip():
            raise ValueError("rejection_reason is required when verdict='rejected'")
        return self


SKEPTIC_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "submit_skeptic_verdict",
        "description": (
            "Settle the independent adversarial verification verdict ('confirmed' or 'rejected') "
            "for the assigned Finding. Available exclusively to skeptic_verifier Steps; persists "
            "the structured skeptic_verdict and updates enforce-mode verification/review state."
        ),
        "input_schema": SubmitSkepticVerdictArguments.model_json_schema(),
    }
]


def handle_skeptic_tool(conn, project, run, invocation) -> dict[str, Any]:
    """Handle ``submit_skeptic_verdict`` live tool calls from skeptic_verifier runs."""
    from cyber_agent.scenarios.investigation import budgeting, executor_roles

    project.require_capability("findings")
    intent = (
        repo.record(conn, repo.intents, project.id, run.work_ref)
        if getattr(run, "work_ref", None)
        else None
    )
    run_role = (getattr(run, "context", None) or {}).get("executor_role")
    intent_role = (
        executor_roles.classify_role(
            intent.get("description") or "",
            title=intent.get("title"),
            requested_role=intent.get("executor_role"),
        )
        if intent is not None
        else None
    )
    if run_role != "skeptic_verifier" and intent_role != "skeptic_verifier":
        raise repo.SolvingConflict(
            "submit_skeptic_verdict is restricted to skeptic_verifier Steps"
        )

    parsed = SubmitSkepticVerdictArguments.model_validate(invocation.arguments)
    followup_id = intent.get("followup_finding_id") if intent is not None else None
    if followup_id is not None:
        if parsed.finding_id is not None and parsed.finding_id != followup_id:
            raise repo.SolvingConflict(
                f"skeptic_verifier Step is scoped to Finding #{followup_id}, "
                f"cannot settle Finding #{parsed.finding_id}"
            )
        finding_id = int(followup_id)
    elif parsed.finding_id is not None:
        finding_id = int(parsed.finding_id)
    else:
        raise InvalidInput(
            "finding_id is required when the skeptic_verifier Step has no followup_finding_id"
        )

    goal_id = (getattr(run, "context", None) or {}).get("goal_id")
    if goal_id:
        occ_tbl = t.investigation_finding_occurrences
        ctx_tbl = t.investigation_finding_context
        in_goal = (
            conn.scalar(
                select(occ_tbl.c.pk_id)
                .where(
                    occ_tbl.c.project_id == project.id,
                    occ_tbl.c.finding_id == finding_id,
                    occ_tbl.c.goal_id == goal_id,
                )
                .limit(1)
            )
            is not None
            or conn.scalar(
                select(ctx_tbl.c.finding_id)
                .where(
                    ctx_tbl.c.project_id == project.id,
                    ctx_tbl.c.finding_id == finding_id,
                    ctx_tbl.c.goal_id == goal_id,
                )
                .limit(1)
            )
            is not None
        )
        if not in_goal:
            raise repo.SolvingConflict(
                f"Finding #{finding_id} is outside this project or Goal"
            )

    verdict = SkepticVerdict(
        passed=parsed.verdict == "confirmed",
        verdict=parsed.verdict,
        checks_run=list(parsed.checks_run),
        counter_evidence=list(parsed.counter_evidence),
        rejection_reason=(
            parsed.rejection_reason.strip()
            if parsed.verdict == "rejected" and parsed.rejection_reason
            else None
        ),
    )
    settlement = settle_skeptic_verdict(
        conn,
        project.id,
        finding_id,
        verdict,
        project_capabilities=getattr(project, "capabilities", None),
    )
    if intent is not None and getattr(run, "work_ref", None):
        budgeting.set_execution(
            conn,
            project.id,
            run.work_ref,
            skeptic_verdict_settled={
                "finding_id": finding_id,
                "verdict": verdict.verdict,
                "mode": settlement["mode"],
                "action": settlement["action"],
                "checked_at": verdict.checked_at,
            },
        )
    return {"saved": True, **settlement}


def should_trigger_skeptic(
    severity: str | None,
    *,
    flags: Mapping[str, bool | str] | None = None,
    is_primitive_promotion: bool = False,
    project_capabilities: tuple[str, ...] | list[str] | set[str] | None = None,
) -> bool:
    """Trigger the Skeptic Verifier for high/critical findings or primitive promotions."""
    resolved = capability_flags.resolve(
        dict(flags) if flags is not None else None,
        project_capabilities=project_capabilities,
    )
    if not bool(resolved.get("skeptic_verifier")):
        return False
    if is_primitive_promotion:
        return True
    return str(severity or "").strip().lower() in HIGH_IMPACT_SEVERITIES


def _sanitize_traffic_snapshot(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key in ("traffic_id", "id", "role", "method", "url", "status", "http_status"):
        if key in snapshot and snapshot[key] is not None:
            clean[key] = snapshot[key]
    for head_key in ("req_head", "request_head", "resp_head", "response_head"):
        if head_key in snapshot and snapshot[head_key] is not None:
            clean[head_key] = sanitize_raw_request(str(snapshot[head_key]))
    for hdr_key in ("headers", "request_headers", "req_headers", "response_headers"):
        if isinstance(snapshot.get(hdr_key), Mapping):
            clean[hdr_key] = sanitize_headers(snapshot[hdr_key])
    for body_key in ("body", "resp_body", "req_body"):
        raw = snapshot.get(body_key)
        if raw is None:
            continue
        if isinstance(raw, (bytes, bytearray)):
            text = raw.decode("utf-8", errors="replace")
        else:
            text = str(raw)
        clean[body_key] = sanitize_raw_request(text)
    return clean


def build_isolated_verify_brief(
    finding: Mapping[str, Any],
    *,
    poc_steps: Sequence[str],
    baseline_traffic: Sequence[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]],
    scope_summary: Mapping[str, Any] | str,
) -> dict[str, Any]:
    """Build a strictly zero-history isolated brief for the Skeptic Verifier.

    Includes ONLY:
      - allowlisted Finding claim fields (zero Execute conversation/reasoning history)
      - explicit PoC / reproduction steps
      - redacted baseline traffic snapshots
      - authorization scope summary
      - deterministic low-temperature short-cycle verifier configuration
    """
    if not isinstance(finding, Mapping):
        raise InvalidInput("finding must be a mapping")

    finding_claim: dict[str, Any] = {}
    for key in _BRIEF_CLAIM_ALLOWLIST:
        if key in finding and finding[key] is not None:
            val = finding[key]
            if isinstance(val, list):
                finding_claim[key] = list(val)
            else:
                finding_claim[key] = val

    cleaned_steps = [
        str(step).strip()[:2000]
        for step in (poc_steps or ())
        if str(step).strip()
    ]

    sanitized_traffic: list[dict[str, Any]] = []
    if isinstance(baseline_traffic, Mapping):
        for role_or_id, snap in baseline_traffic.items():
            if isinstance(snap, Mapping):
                entry = _sanitize_traffic_snapshot(snap)
                entry.setdefault("role", str(role_or_id))
                sanitized_traffic.append(entry)
    else:
        for snap in baseline_traffic or ():
            if isinstance(snap, Mapping):
                sanitized_traffic.append(_sanitize_traffic_snapshot(snap))

    if isinstance(scope_summary, Mapping):
        cleaned_scope: dict[str, Any] | str = {
            str(k): v
            for k, v in scope_summary.items()
            if str(k).lower()
            not in {
                "conversation_history",
                "messages",
                "execute_history",
                "reasoning",
                "chain_of_thought",
            }
        }
    else:
        cleaned_scope = str(scope_summary or "").strip()[:2000]

    return {
        "finding_claim": finding_claim,
        "poc_steps": cleaned_steps,
        "baseline_traffic": sanitized_traffic,
        "scope_summary": cleaned_scope,
        "verifier_config": {
            "temperature": 0.0,
            "max_turns": 4,
            "short_cycle": True,
            "isolated_context": True,
            "include_execute_history": False,
        },
    }


def _minimal_probe_context(finding: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: finding[key]
        for key in (
            "finding_id",
            "id",
            "title",
            "threat_class",
            "contract_kind",
            "location",
            "target_object_id",
            "attacker_object_id",
            "severity",
            "oob_probe_id",
        )
        if key in finding and finding[key] is not None
    }


def run_adversarial_checks(
    finding: Mapping[str, Any],
    replay_runner: ReplayRunner,
) -> SkepticVerdict:
    """Execute deterministic adversarial counter-evidence probes against a Finding.

    Probes:
      1. Nonexistent / random ID probe: tests whether swapping to a nonexistent
         object ID returns the same response as the claimed proof.
      2. Soft-deny / self-data check: intercepts HTTP 200 soft-deny envelopes
         and ignored-path-ID self-data echoes.
      3. Forged / elevated session protected-endpoint probe: requires real 2xx
         non-soft-deny server acceptance (rejects offline-only forged tokens).
      4. Verified sample vs metadata total check: intercepts reported_total_count
         inflation or conflation when verified_sample_count == 0 or overstated.
    """
    if not callable(replay_runner):
        raise InvalidInput("replay_runner must be callable")

    checks_run: list[dict[str, Any]] = []
    counter_evidence: list[dict[str, Any]] = []

    contract_kind = _infer_contract_kind(finding)
    controls = _resolve_control_exchanges(finding)
    minimal_ref = _minimal_probe_context(finding)
    contract = finding.get("causal_contract")
    contract_map = contract if isinstance(contract, Mapping) else {}

    proof_exchange = controls.get("attacker_proof")
    if proof_exchange is None and isinstance(finding.get("proof_response"), Mapping):
        proof_exchange = finding["proof_response"]

    # If the finding is a verified OOB blind vulnerability, check OOB proof directly.
    if contract_kind == "oob_blind":
        oob_ok = has_verified_oob_evidence(finding)
        checks_run.append({"probe": "oob_callback_proof", "passed": oob_ok})
        if not oob_ok:
            counter_evidence.append(
                {
                    "probe": "oob_callback_proof",
                    "code": "no_verified_oob_callback",
                    "detail": "Blind vulnerability claim lacks verified managed OOB callback (callback_count >= 1).",
                }
            )

    # Probe 1: Nonexistent / random ID probe (applicable to IDOR/access-control or object-ID findings).
    target_id = finding.get("target_object_id") or contract_map.get("target_object_id")
    attacker_id = finding.get("attacker_object_id") or contract_map.get("attacker_object_id")
    if contract_kind == "idor" or target_id is not None:
        random_id = f"nonexistent-{secrets.token_hex(6)}"
        nonexistent_resp = replay_runner(
            {
                "probe_kind": "nonexistent_id",
                "object_id": random_id,
                "finding": minimal_ref,
            }
        )
        if proof_exchange is None:
            replayed_proof = replay_runner(
                {
                    "probe_kind": "replay_proof",
                    "object_id": target_id,
                    "finding": minimal_ref,
                }
            )
            if isinstance(replayed_proof, Mapping):
                proof_exchange = replayed_proof

        if isinstance(nonexistent_resp, Mapping) and isinstance(proof_exchange, Mapping):
            same_response = responses_structurally_equivalent(proof_exchange, nonexistent_resp)
            checks_run.append(
                {
                    "probe": "nonexistent_id_probe",
                    "object_id": random_id,
                    "passed": not same_response,
                    "nonexistent_status": _parse_status_code(nonexistent_resp),
                }
            )
            if same_response:
                counter_evidence.append(
                    {
                        "probe": "nonexistent_id_probe",
                        "code": "nonexistent_id_returns_same_response",
                        "object_id": random_id,
                        "detail": (
                            f"Swapping target ID to nonexistent ID '{random_id}' returned an "
                            "equivalent response to the claimed proof."
                        ),
                    }
                )
        else:
            checks_run.append(
                {
                    "probe": "nonexistent_id_probe",
                    "object_id": random_id,
                    "passed": True,
                    "skipped": True,
                }
            )

    # Probe 2: Soft-deny & self-data check.
    if isinstance(proof_exchange, Mapping):
        proof_status = _parse_status_code(proof_exchange)
        proof_head, proof_body = _extract_response_text(proof_exchange)
        proof_text = f"{proof_head}\n{proof_body}"
        soft_deny = detect_soft_deny(proof_status, proof_body)
        soft_deny_passed = soft_deny is None
        checks_run.append(
            {
                "probe": "soft_deny_check",
                "passed": soft_deny_passed,
                "status": proof_status,
                "soft_deny": soft_deny,
            }
        )
        if not soft_deny_passed:
            counter_evidence.append(
                {
                    "probe": "soft_deny_check",
                    "code": f"http_200_soft_deny:{soft_deny}",
                    "detail": f"Proof response is a soft/hard deny ({soft_deny}), not authorized data.",
                }
            )

        if target_id is not None or attacker_id is not None:
            target_str = str(target_id or "").strip()
            attacker_str = str(attacker_id or "").strip()
            self_data_ok = True
            if not target_str or (attacker_str and target_str == attacker_str):
                self_data_ok = False
                counter_evidence.append(
                    {
                        "probe": "self_data_check",
                        "code": "target_equals_attacker_object_id",
                        "detail": "target_object_id is missing or identical to attacker_object_id.",
                    }
                )
            elif target_str not in proof_text:
                self_data_ok = False
                code = (
                    "self_data_idor:attacker_data_returned"
                    if attacker_str and attacker_str in proof_body
                    else "target_object_id_missing_in_proof"
                )
                counter_evidence.append(
                    {
                        "probe": "self_data_check",
                        "code": code,
                        "detail": (
                            f"Proof response does not contain target_object_id '{target_str}'"
                            + (
                                f" (returned attacker_object_id '{attacker_str}' instead)."
                                if attacker_str and attacker_str in proof_body
                                else "."
                            )
                        ),
                    }
                )
            checks_run.append({"probe": "self_data_check", "passed": self_data_ok})

    # Probe 3: Forged / elevated session real protected-endpoint probe.
    is_forged_claim = (
        contract_kind == "forged_credential"
        or bool(finding.get("offline_only"))
        or bool(contract_map.get("offline_only"))
    )
    if is_forged_claim:
        forged_resp = replay_runner(
            {
                "probe_kind": "forged_credential_protected_endpoint",
                "finding": minimal_ref,
            }
        )
        forged_ok = False
        reason_code = "forged_credential_not_accepted_by_server"
        if bool(finding.get("offline_only") or contract_map.get("offline_only")):
            reason_code = "offline_only_credential_forgery"
        elif isinstance(forged_resp, Mapping):
            f_status = _parse_status_code(forged_resp)
            _, f_body = _extract_response_text(forged_resp)
            f_deny = detect_soft_deny(f_status, f_body)
            if f_status is not None and 200 <= f_status < 300 and f_deny is None and f_body.strip():
                forged_ok = True
            elif f_deny is not None:
                reason_code = f"forged_credential_denied:{f_deny}"
            elif f_status is not None:
                reason_code = f"forged_credential_http_{f_status}"
        checks_run.append({"probe": "forged_session_probe", "passed": forged_ok})
        if not forged_ok:
            counter_evidence.append(
                {
                    "probe": "forged_session_probe",
                    "code": reason_code,
                    "detail": (
                        "Forged/elevated credential was not accepted by a real protected server "
                        f"endpoint ({reason_code})."
                    ),
                }
            )

    # Probe 4: Verified sample vs metadata total check.
    has_volume_fields = any(
        k in finding or k in contract_map
        for k in ("verified_sample_count", "reported_total_count", "claimed_exported_count")
    ) or contract_kind == "data_exposure"
    if has_volume_fields:
        sample_probe = replay_runner(
            {
                "probe_kind": "sample_count_verify",
                "finding": minimal_ref,
            }
        )
        augmented = dict(finding)
        if isinstance(sample_probe, Mapping) and "verified_sample_count" in sample_probe:
            augmented["verified_sample_count"] = sample_probe["verified_sample_count"]
        vol_violations, vol_checks = _evaluate_data_exposure_contract(
            augmented, strict=(contract_kind == "data_exposure")
        )
        vol_ok = len(vol_violations) == 0
        checks_run.append(
            {
                "probe": "data_exposure_volume_check",
                "passed": vol_ok,
                "details": vol_checks,
            }
        )
        for violation in vol_violations:
            counter_evidence.append(
                {
                    "probe": "data_exposure_volume_check",
                    "code": violation,
                    "detail": f"Data exposure volume contract violated: {violation}",
                }
            )

    passed = len(counter_evidence) == 0
    rejection_reason = (
        None
        if passed
        else "; ".join(item["code"] for item in counter_evidence)
    )
    return SkepticVerdict(
        passed=passed,
        verdict="confirmed" if passed else "rejected",
        checks_run=checks_run,
        counter_evidence=counter_evidence,
        rejection_reason=rejection_reason,
    )


def _normalize_verdict(verdict: SkepticVerdict | Mapping[str, Any]) -> SkepticVerdict:
    if isinstance(verdict, SkepticVerdict):
        return verdict
    if isinstance(verdict, Mapping):
        passed = bool(verdict.get("passed"))
        return SkepticVerdict(
            passed=passed,
            verdict="confirmed" if passed else "rejected",
            checks_run=list(verdict.get("checks_run") or []),
            counter_evidence=list(verdict.get("counter_evidence") or []),
            rejection_reason=verdict.get("rejection_reason"),
            checked_at=str(verdict.get("checked_at") or utc_now().isoformat()),
        )
    raise InvalidInput("verdict must be a SkepticVerdict or mapping")


def _enqueue_skeptic_rejection(
    conn,
    project_id: str,
    finding_id: int,
    verdict: SkepticVerdict,
) -> str:
    queue = t.investigation_review_queue
    dedup_key = hashlib.sha256(
        f"skeptic_rejected:{project_id}:{finding_id}".encode("utf-8")
    ).hexdigest()
    now = utc_now()
    reason = verdict.rejection_reason or "Independent adversarial skeptic verification failed"
    resolution_payload = {
        "counter_evidence": verdict.counter_evidence,
        "checks_run": verdict.checks_run,
        "checked_at": verdict.checked_at,
    }

    try:
        repo.scope(conn, project_id, lock=True)
    except (LookupError, ValueError, OperationalError, ProgrammingError):
        pass

    existing = (
        conn.execute(
            select(queue.c.pk_id, queue.c.id)
            .where(
                queue.c.project_id == project_id,
                queue.c.dedup_key == dedup_key,
            )
            .with_for_update()
        )
        .mappings()
        .one_or_none()
    )
    if existing is not None:
        conn.execute(
            update(queue)
            .where(queue.c.pk_id == existing["pk_id"])
            .values(
                reason=reason,
                status="pending",
                resolution_json=resolution_payload,
                updated_at=now,
            )
        )
        return existing["id"]

    review_id = f"rev_{secrets.token_hex(8)}"
    try:
        with conn.begin_nested():
            conn.execute(
                insert(queue).values(
                    id=review_id,
                    project_id=project_id,
                    target_kind="finding",
                    target_id=str(finding_id),
                    trigger_fact_id=None,
                    trigger_kind="skeptic_rejected",
                    reason=reason,
                    status="pending",
                    dedup_key=dedup_key,
                    reviewer=None,
                    resolution_json=resolution_payload,
                    created_at=now,
                    updated_at=now,
                )
            )
        return review_id
    except (IntegrityError, DuplicateKeyError):
        existing = (
            conn.execute(
                select(queue.c.pk_id, queue.c.id)
                .where(
                    queue.c.project_id == project_id,
                    queue.c.dedup_key == dedup_key,
                )
                .with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        if existing is None:
            raise
        conn.execute(
            update(queue)
            .where(queue.c.pk_id == existing["pk_id"])
            .values(
                reason=reason,
                status="pending",
                resolution_json=resolution_payload,
                updated_at=now,
            )
        )
        return existing["id"]


def settle_skeptic_verdict(
    conn,
    project_id: str,
    finding_id: int,
    verdict: SkepticVerdict | Mapping[str, Any],
    *,
    flags: Mapping[str, bool | str] | None = None,
    project_capabilities: tuple[str, ...] | list[str] | set[str] | None = None,
) -> dict[str, Any]:
    """Persist and apply a Skeptic Verifier verdict according to Shadow vs Enforce mode.

    - ``shadow`` mode: records ``skeptic_verdict`` into
      ``investigation_finding_context.details_json`` without blocking delivery
      or altering ``security_findings.verification_status``.
    - ``enforce`` mode:
      - ``verdict.passed`` -> sets ``machine_reproduced=True`` and upgrades
        ``verification_status="verified"``.
      - ``not verdict.passed`` -> blocks high/critical promotion, writes
        concrete ``rejection_reason``, downgrades ``verification_status`` to
        ``"unverified"``, and enqueues a ``skeptic_rejected`` item in
        ``investigation_review_queue``.
    """
    normalized = _normalize_verdict(verdict)

    try:
        repo.scope(conn, project_id, lock=True)
    except (LookupError, ValueError, OperationalError, ProgrammingError):
        pass

    if flags is None:
        raw_flags = conn.execute(
            select(t.investigation_projects.c.capability_flags_json).where(
                t.investigation_projects.c.project_id == project_id
            )
        ).scalar_one_or_none()
        resolved_flags = capability_flags.resolve(
            raw_flags, project_capabilities=project_capabilities
        )
    else:
        resolved_flags = capability_flags.resolve(
            dict(flags), project_capabilities=project_capabilities
        )

    mode = str(resolved_flags.get("skeptic_verifier_mode") or "shadow")

    findings_tbl = t.security_findings
    ctx_tbl = t.investigation_finding_context

    finding_row = (
        conn.execute(
            select(
                findings_tbl.c.id,
                findings_tbl.c.severity,
                findings_tbl.c.verification_status,
            ).where(
                findings_tbl.c.project_id == project_id,
                findings_tbl.c.id == finding_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if finding_row is None:
        raise ResourceMissing(
            f"Finding #{finding_id} not found in project {project_id}"
        )

    ctx_row = (
        conn.execute(
            select(ctx_tbl.c.details_json).where(
                ctx_tbl.c.project_id == project_id,
                ctx_tbl.c.finding_id == finding_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if ctx_row is None:
        raise ResourceMissing(
            f"Finding context for #{finding_id} not found in project {project_id}"
        )

    details = dict(ctx_row["details_json"] or {})
    verdict_record = {
        **normalized.to_dict(),
        "mode": mode,
    }
    details["skeptic_verdict"] = verdict_record
    if isinstance(details.get("skeptic_verification"), dict):
        details["skeptic_verification"] = {
            **details["skeptic_verification"],
            "status": normalized.verdict,
            "mode": mode,
        }

    if mode != "enforce":
        # Pure shadow observation: never block delivery or downgrade status.
        conn.execute(
            update(ctx_tbl)
            .where(
                ctx_tbl.c.project_id == project_id,
                ctx_tbl.c.finding_id == finding_id,
            )
            .values(details_json=details)
        )
        return {
            "mode": "shadow",
            "action": "observed",
            "finding_id": finding_id,
            "passed": normalized.passed,
            "blocked": False,
            "machine_reproduced": bool(details.get("machine_reproduced", False)),
            "verification_status": finding_row["verification_status"],
            "rejection_reason": normalized.rejection_reason,
            "review_queue_id": None,
        }

    # Enforce mode.
    now = utc_now()
    if normalized.passed:
        details["machine_reproduced"] = True
        details["skeptic_blocked"] = False
        details.pop("rejection_reason", None)
        conn.execute(
            update(ctx_tbl)
            .where(
                ctx_tbl.c.project_id == project_id,
                ctx_tbl.c.finding_id == finding_id,
            )
            .values(details_json=details)
        )
        new_status = (
            "verified"
            if finding_row["verification_status"] != "false_positive"
            else finding_row["verification_status"]
        )
        if new_status != finding_row["verification_status"]:
            conn.execute(
                update(findings_tbl)
                .where(
                    findings_tbl.c.project_id == project_id,
                    findings_tbl.c.id == finding_id,
                )
                .values(verification_status=new_status, updated_at=now)
            )
        return {
            "mode": "enforce",
            "action": "verified",
            "finding_id": finding_id,
            "passed": True,
            "blocked": False,
            "machine_reproduced": True,
            "verification_status": new_status,
            "rejection_reason": None,
            "review_queue_id": None,
        }

    # Enforce mode rejection: block high/critical promotion & enqueue review item.
    rejection_reason = (
        normalized.rejection_reason
        or "Independent adversarial skeptic verification failed"
    )
    details["machine_reproduced"] = False
    details["skeptic_blocked"] = True
    details["rejection_reason"] = rejection_reason
    conn.execute(
        update(ctx_tbl)
        .where(
            ctx_tbl.c.project_id == project_id,
            ctx_tbl.c.finding_id == finding_id,
        )
        .values(details_json=details)
    )

    new_status = finding_row["verification_status"]
    if finding_row["verification_status"] in {"verified", "not_assessed"}:
        new_status = "unverified"
        conn.execute(
            update(findings_tbl)
            .where(
                findings_tbl.c.project_id == project_id,
                findings_tbl.c.id == finding_id,
            )
            .values(verification_status=new_status, updated_at=now)
        )

    review_queue_id = _enqueue_skeptic_rejection(conn, project_id, finding_id, normalized)
    return {
        "mode": "enforce",
        "action": "blocked",
        "finding_id": finding_id,
        "passed": False,
        "blocked": True,
        "machine_reproduced": False,
        "verification_status": new_status,
        "rejection_reason": rejection_reason,
        "review_queue_id": review_queue_id,
    }


def unresolved_enforced_findings(
    conn,
    project_id: str,
    goal_id: str | None = None,
    *,
    flags: Mapping[str, bool | str] | None = None,
    project_capabilities: tuple[str, ...] | list[str] | set[str] | None = None,
) -> list[dict[str, Any]]:
    """Return high/critical findings that are still pending or rejected under
    ``skeptic_verifier_mode == 'enforce'``.

    Always returns ``[]`` when ``skeptic_verifier`` is disabled or in default
    ``shadow`` mode so existing shadow/legacy flows remain unaffected.
    """
    if not repo._is_db_conn(conn):
        return []

    if flags is None:
        raw_flags = None
        try:
            raw_flags = conn.execute(
                select(t.investigation_projects.c.capability_flags_json).where(
                    t.investigation_projects.c.project_id == project_id
                )
            ).scalar_one_or_none()
        except (OperationalError, ProgrammingError) as exc:
            if not repo.is_missing_table_error(exc):
                raise
        resolved_flags = capability_flags.resolve(
            raw_flags, project_capabilities=project_capabilities
        )
    else:
        resolved_flags = capability_flags.resolve(
            dict(flags), project_capabilities=project_capabilities
        )

    if (
        not resolved_flags.get("skeptic_verifier")
        or str(resolved_flags.get("skeptic_verifier_mode") or "shadow") != "enforce"
    ):
        return []

    findings_tbl = t.security_findings
    ctx_tbl = t.investigation_finding_context
    occ_tbl = t.investigation_finding_occurrences

    query = (
        select(
            findings_tbl.c.id,
            findings_tbl.c.title,
            findings_tbl.c.severity,
            findings_tbl.c.verification_status,
            ctx_tbl.c.details_json,
        )
        .select_from(findings_tbl)
        .join(
            ctx_tbl,
            (ctx_tbl.c.project_id == findings_tbl.c.project_id)
            & (ctx_tbl.c.finding_id == findings_tbl.c.id),
        )
        .where(
            findings_tbl.c.project_id == project_id,
            findings_tbl.c.severity.in_(sorted(HIGH_IMPACT_SEVERITIES)),
            findings_tbl.c.verification_status != "false_positive",
        )
        .order_by(findings_tbl.c.id)
    )
    if goal_id:
        query = query.where(
            select(occ_tbl.c.pk_id)
            .where(
                occ_tbl.c.project_id == project_id,
                occ_tbl.c.finding_id == findings_tbl.c.id,
                occ_tbl.c.goal_id == goal_id,
            )
            .exists()
        )
    try:
        rows = conn.execute(query).mappings().all()
    except (OperationalError, ProgrammingError) as exc:
        if not repo.is_missing_table_error(exc):
            raise
        return []

    unresolved: list[dict[str, Any]] = []
    for row in rows:
        details = row["details_json"] if isinstance(row["details_json"], Mapping) else {}
        verdict = details.get("skeptic_verdict")
        sv = details.get("skeptic_verification")
        if isinstance(verdict, Mapping) and (
            verdict.get("passed") is True or verdict.get("verdict") == "confirmed"
        ):
            continue
        if (
            (isinstance(verdict, Mapping) and verdict.get("verdict") == "rejected")
            or details.get("skeptic_blocked") is True
        ):
            state = "rejected"
            reason = (
                (verdict.get("rejection_reason") if isinstance(verdict, Mapping) else None)
                or details.get("rejection_reason")
                or "skeptic verification rejected"
            )
        elif (
            row["verification_status"] == "verified"
            and (
                (isinstance(sv, Mapping) and sv.get("status") == "pending")
                or verdict is None
            )
        ):
            state = "pending"
            reason = "awaiting independent skeptic verification"
        else:
            continue
        unresolved.append(
            {
                "finding_id": row["id"],
                "title": str(row["title"] or "")[:80],
                "severity": row["severity"],
                "state": state,
                "reason": str(reason)[:240],
            }
        )
    return unresolved
