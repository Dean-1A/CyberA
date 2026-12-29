
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import (
    coverage_queries,
    history,
    intel,
    queries,
    service,
)
from cyber_agent.scenarios.investigation.assets.models import (
    AssetContext,
    DastFindingContext,
    DeclareScope,
    RecordExclusions,
    RecordObservations,
)
from cyber_agent.scenarios.investigation.fgs.kinds import (
    CONCLUDE_KINDS,
    DECIDE_KINDS,
    EXECUTE_KINDS,
)
from cyber_agent.scenarios.investigation.prompting import tool_description


def context_model(kind):
    return DastFindingContext if kind in DECIDE_KINDS else AssetContext


def specs(kind, *, report_model, intel=False):
    decide = kind in DECIDE_KINDS
    entries = {
        "get_asset_context": (
            context_model(kind),
            tool_description(
                "dast.get_asset_context" if intel and decide else "get_asset_context"
            ),
        ),
    }
    if decide:
        # Planner-owned scope widening with mandatory audit reason.
        entries["declare_scope"] = (
            DeclareScope,
            tool_description("declare_scope"),
        )
    if kind in EXECUTE_KINDS | CONCLUDE_KINDS:
        from cyber_agent.scenarios.investigation.assets.models import (
            RecordRiskCoverage,
        )
        from cyber_agent.scenarios.investigation.findings import WithdrawFinding

        entries.update(
            {
                "record_observations": (
                    RecordObservations,
                    tool_description("record_observations"),
                ),
                "report_finding": (
                    report_model,
                    tool_description("report_finding"),
                ),
                "withdraw_finding": (
                    WithdrawFinding,
                    tool_description("withdraw_finding"),
                ),
                # Coverage-gate retirement.
                "record_exclusions": (
                    RecordExclusions,
                    tool_description("record_exclusions"),
                ),
                # Risk-class coverage, negatives included; never a completion gate.
                "record_risk_coverage": (
                    RecordRiskCoverage,
                    tool_description("record_risk_coverage"),
                ),
            }
        )
    result = []
    for name, (model, description) in entries.items():
        schema = model.model_json_schema()
        if name == "get_asset_context":
            # coverage/intelligence exist only with asset_intel, only for Decide.
            schema["properties"]["view"]["enum"] = (
                ["assets", "findings", "coverage", "intelligence", "history"]
                if intel and decide
                else ["assets", "findings", "history"]
            )
        result.append(
            {"name": name, "description": description, "input_schema": schema}
        )
    return result


def declare_scope(conn, project, run, arguments):
    """Agent scope declaration: write source='agent'
    declaration rows plus a bounded reason audit row, then re-judge existing
    unknown memberships upgrade-only. Authorization edge plus coverage
    denominator; judgment itself stays program-deterministic (design §4.10).
    """
    import ipaddress

    from cyber_agent.persistence.database import utc_now
    from cyber_agent.scenarios.investigation.assets import scope as asset_scope

    if run.task_kind not in DECIDE_KINDS:
        raise repo.SolvingConflict("declare_scope is a Decide tool")
    args = DeclareScope.model_validate(arguments)
    normalized = []
    for entry in args.entries:
        value = entry.value.strip().lower().rstrip(".")
        if entry.kind == "cidr":
            try:
                value = str(ipaddress.ip_network(value, strict=False))
            except ValueError:
                raise repo.SolvingConflict(f"invalid CIDR: {entry.value}") from None
        if not value or len(value) > 253:
            raise repo.SolvingConflict(f"invalid scope value: {entry.value}")
        normalized.append((entry.kind, value))
    added = []
    for kind, value in normalized:
        if asset_scope.record_declaration(conn, project.id, kind, value, "agent"):
            added.append({"kind": kind, "value": value})
        # Bounded audit trail (same pattern as asset_override values).
        asset_scope.record_declaration(
            conn,
            project.id,
            "scope_reason",
            f"{kind}:{value}:{args.reason.strip()[:180]}"[:253],
            "agent",
        )
    upgraded = asset_scope.apply_declarations(conn, project.id)
    service.changed(conn, project.id)
    return {
        "saved": True,
        "added": added,
        "upgraded": upgraded,
        "asset_revision": service.revision(conn, project.id),
        "declared_at": utc_now().isoformat(),
    }


def execute(conn, project, run, invocation, binding):
    name = invocation.tool_name
    if name in {"record_observations", "get_asset_context", "declare_scope"}:
        project.require_capability("asset_inventory")
    # report_finding 只要求 findings 能力（findings.record 内部把关）。
    if name == "declare_scope":
        return declare_scope(conn, project, run, invocation.arguments)
    if name == "record_observations":
        return service.record_observations(
            conn, project, run, invocation.attempt, invocation.arguments
        )
    if name == "record_exclusions":
        return service.record_exclusions(
            conn, project, run, invocation.attempt, invocation.arguments
        )
    if name == "record_risk_coverage":
        return service.record_risk_coverage(
            conn, project, run, invocation.attempt, invocation.arguments
        )
    if name == "withdraw_finding":
        from cyber_agent.scenarios.investigation import findings

        return findings.withdraw(conn, project, run, invocation.arguments)
    if name == "report_finding":
        from cyber_agent.scenarios.investigation import findings

        return findings.record(
            conn,
            project,
            run,
            invocation.attempt,
            invocation.arguments,
            binding=binding,
        )
    if name == "get_asset_context":
        # The same model specs() advertised for this binding.
        model = context_model(run.task_kind)
        args = model.model_validate(invocation.arguments)
        if getattr(args, "finding_id", None) is not None:
            from cyber_agent.scenarios.investigation import findings
            if args.view != "findings":
                raise repo.SolvingConflict("finding_id requires view=findings")
            return findings.report_slice(conn, project.id, run.context["goal_id"],
                                         args.finding_id, args.offset, args.chars)
        if args.view in {"coverage", "intelligence"}:
            project.require_capability("asset_intel")
            if run.task_kind not in DECIDE_KINDS:
                raise repo.SolvingConflict(
                    "coverage/intelligence views are only for Decide; "
                    "Execute reads asset detail"
                )
            if args.view == "coverage":
                return coverage_queries.coverage(conn, project.id, risk=True)
            try:
                return intel.intelligence(
                    conn, project.id, args.asset_id, limit=min(args.limit, 8)
                )
            except ValueError as exc:
                raise repo.SolvingConflict(str(exc)) from None
        if args.view == "findings":
            from cyber_agent.scenarios.investigation import findings

            return findings.summaries(
                conn,
                project.id,
                run.context["goal_id"],
                cursor=args.cursor,
                limit=min(args.limit, 10),
            )
        if args.view == "history":
            if not args.asset_id:
                raise repo.SolvingConflict("history requires asset_id")
            return history.history(
                conn, project.id, run.context["goal_id"], args.asset_id,
                cursor=args.cursor, limit=args.limit, view_version=args.view_version,
                observation_id=args.observation_id, offset=args.offset, chars=args.chars,
            )
        if args.intent_id:
            intent = repo.record(conn, repo.intents, project.id, args.intent_id)
            if intent["goal_id"] != run.context["goal_id"]:
                raise repo.SolvingConflict("asset-context Step is outside this Goal")
        if args.asset_id:
            item = queries.detail(conn, project.id, args.asset_id)
            # No implicit traversal into another Goal's Facts, reports or Run logs.
            return {
                "asset_id": item["id"],
                "identity": item["identity"],
                "scope_status": item["scope_status"],
                "realm_id": item["realm_id"],
                "asset_revision": item["asset_revision"],
            }
        page = queries.page(
            conn,
            project.id,
            kind=args.kind,
            intent_id=args.intent_id,
            cursor=args.cursor,
            limit=args.limit,
        )
        items = []
        for item in page["items"]:
            entry = {
                "id": item["id"],
                "label": item["label"][:240],
                "kind": item["kind"],
                "scope_status": item["scope_status"],
                "cursor": item["cursor"],
            }
            latest = item["latest_observation"]
            if latest:
                descriptor = (latest["attributes_json"] or {}).get("descriptor")
                if descriptor:
                    entry["descriptor"] = descriptor
                entry["observation"] = latest["summary"][:400]
            items.append(entry)
        page["items"] = items
        return page
    return None
