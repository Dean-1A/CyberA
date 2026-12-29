"""Project browser admission and pinned runtime policy, not another scheduler."""

from dispatcher_contracts import ArchiveWorkspaceSpec, RuntimeSpec
from sqlalchemy import select

from cyber_agent.core.runs.models import PENDING_STATUSES
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs.kinds import EXECUTE, EXECUTE_CONCLUDE
from cyber_agent.scenarios.investigation.origin import normalize_origin

BROWSER_MODES = ("shared_project", "isolated_context", "none")


def browser_mode_for(intent, *, isolated_enabled: bool = True) -> str:
    """Resolve the effective browser mode for an intent.

    Respects explicit ``intent["browser_mode"]`` (``shared_project``,
    ``isolated_context``, ``none``) and falls back cleanly to legacy
    ``requires_browser`` (``False`` -> ``none``, ``True``/``None`` ->
    ``shared_project``). When ``isolated_enabled=False`` (feature-flag
    rollback), ``isolated_context`` degrades safely to ``shared_project``.
    """
    if not intent:
        return "none"
    explicit = intent.get("browser_mode")
    if explicit is None:
        execution = intent.get("execution_json") or intent.get("execution") or {}
        if isinstance(execution, dict):
            explicit = execution.get("browser_mode")
    if isinstance(explicit, str):
        normalized = explicit.strip().lower()
        if normalized in BROWSER_MODES:
            if normalized == "isolated_context" and not isolated_enabled:
                return "shared_project"
            return normalized
    if intent.get("requires_browser") is False:
        return "none"
    return "shared_project"


def needs_browser(intent, *, isolated_enabled: bool = True) -> bool:
    """Whether the Step requires the exclusive shared project browser."""
    return browser_mode_for(intent, isolated_enabled=isolated_enabled) == "shared_project"


def access_for(kind, intent, *, isolated_enabled: bool = True) -> str:
    """Dispatcher browser_access policy for a Run.

    ``shared_project`` holds the exclusive project browser (``"project"``).
    ``isolated_context`` and ``none`` run with ``"none"`` (isolated contexts
    receive ``identity_sessions`` snapshots and never lock the master browser).
    """
    if kind != EXECUTE or not intent:
        return "none"
    mode = browser_mode_for(intent, isolated_enabled=isolated_enabled)
    return "project" if mode == "shared_project" else "none"


def project_identity_sites(conn, project_id, entry_site: str, accounts: list[str]) -> list[str]:
    """Authorized HTTP origins for identity reuse, starting with entry_site (max 32)."""
    from cyber_agent.persistence import tables as t
    from cyber_agent.scenarios.investigation.dast import accounts as dast_accounts
    from cyber_agent.scenarios.investigation.dast import identities

    sites = [entry_site]

    def _add(raw):
        if len(sites) >= 32 or not raw:
            return
        try:
            normalized = normalize_origin(raw)
        except ValueError:
            return
        if normalized not in sites:
            sites.append(normalized)

    for item in identities.published_sites(conn, project_id, accounts):
        _add(item)
    for account in accounts:
        for item in dast_accounts.load(conn, project_id, account).get("allowed_sites", ()):
            _add(item)
    rows = conn.scalars(
        # A web_origin asset's label is its normalized origin URL.
        select(t.investigation_assets.c.label)
        .join(
            t.investigation_project_assets,
            t.investigation_project_assets.c.asset_id == t.investigation_assets.c.id,
        )
        .where(
            t.investigation_project_assets.c.project_id == project_id,
            t.investigation_project_assets.c.scope_status == "in_scope",
            t.investigation_assets.c.kind == "web_origin",
        )
        .order_by(t.investigation_project_assets.c.pk_id)
    )
    for item in rows:
        _add(item)
    return sites


def identity_sessions(conn, project_id, intent):
    """Freeze configured identities for a new Execute Run.

    Any Execute Step, with or without the project browser, may use published
    identities through browser_session; only a project with expected accounts
    has one to isolate. Whether the pinned runtime provides the browser service is decided
    separately (browser_service_available). Dry previews (conn=None) have no live state.
    """
    if conn is None or not intent:
        return None
    from cyber_agent.persistence.tables import investigation_dast_entries
    from cyber_agent.scenarios.investigation.login_availability import expected_accounts

    configured = expected_accounts(conn, project_id)
    if not configured:
        return None
    execution = intent.get("execution_json") or intent.get("execution") or {}
    scoped = execution.get("accounts")
    accounts = (
        [acct for acct in configured if acct in scoped]
        if scoped is not None
        else configured
    )
    entry = conn.scalar(select(investigation_dast_entries.c.entry_url).where(
        investigation_dast_entries.c.project_id == project_id))
    if not entry:
        return None
    entry_site = normalize_origin(entry)
    sites = project_identity_sites(conn, project_id, entry_site, accounts)
    if sites == [entry_site]:
        return {"site": entry_site, "accounts": accounts}
    return {"site": entry_site, "sites": sites, "accounts": accounts}


def browser_service_available(runtime, service_profiles):
    """Whether the pinned runtime profile runs the persistent project browser service.

    service_profiles comes from the Dispatcher capabilities
    (browser_service_runtime_profiles); None means the Dispatcher has not
    reported it, so the answer is unknown (None).
    """
    if service_profiles is None:
        return None
    profile = runtime["profile"] if isinstance(runtime, dict) else runtime.profile
    return profile in service_profiles


def require_browser_service(runtime, service_profiles):
    """Fail a browser Step at draft time instead of at Dispatcher admission."""
    if browser_service_available(runtime, service_profiles) is False:
        profile = runtime["profile"] if isinstance(runtime, dict) else runtime.profile
        raise repo.SolvingConflict(
            f"runtime profile {profile!r} does not provide the persistent project browser service"
        )


def run_access(run):
    """A full ProjectRun reads its frozen spec; a RunState carries the column."""
    spec = getattr(run, "spec", None)
    if spec is None:
        return getattr(run, "browser_access", None)
    return getattr(getattr(spec, "execution", None), "browser_access", None)


def _model_id(run):
    spec = getattr(run, "spec", None)
    return getattr(spec if spec is not None else run, "llm_model_id", None)


def release_pending(run):
    # Only a positive runtime acknowledgement releases an explicit reservation.
    return run_access(run) == "project" and (
        run.context.get("browser_release_pending") is not False
    )


def browser_holders(runs, intents, *, active_goal_id, isolated_enabled: bool = True):
    """Physical ownership spans all Goals; logical Conclude holds do not.

    Pending Runs and unacknowledged leases always block. Only the active Goal's
    settled Execute keeps a logical reservation through Conclude: obsolete Goals
    cannot dispatch that Conclude, so their released Runs must not retain a slot.
    Steps running in ``isolated_context`` mode (when ``isolated_enabled=True``)
    do not hold the exclusive project browser.
    """
    by_id = {item["id"]: item for item in intents}
    holders = set()
    for run in runs:
        intent = by_id.get(run.work_ref)
        if release_pending(run):
            holders.add(run.run_id)
            continue
        if run.task_kind not in {EXECUTE, EXECUTE_CONCLUDE}:
            continue
        browser_step = (
            run_access(run) == "project"
            or (
                intent is not None
                and browser_mode_for(intent, isolated_enabled=isolated_enabled)
                == "shared_project"
            )
            or (run_access(run) is None and intent is None)
        )
        if not browser_step:
            continue
        if run.status in PENDING_STATUSES:
            holders.add(run.run_id)
            continue
        execution = (intent or {}).get("execution_json") or (intent or {}).get("execution") or {}
        if (
            active_goal_id is not None
            and run.context.get("goal_id") == active_goal_id
            and intent is not None
            and intent.get("goal_id") in {None, active_goal_id}
            and not intent.get("concluded_at")
            and not execution.get("awaiting_replan")
            and run.context.get("segment", 0) == execution.get("segment", 0)
            and run.task_kind == EXECUTE
            and run.status in {"succeeded", "yielded"}
            and _model_id(run) is not None
        ):
            holders.add(run.run_id)
    return holders


def default_runtime(
    project_id, config, workspace_url=None, *, profile=None,
):
    return RuntimeSpec(
        kind=config.runtime_kind,
        profile=profile or config.runtime_profile,
        environment_key=f"cyber-agent/{project_id}",
        workspace=(
            ArchiveWorkspaceSpec(identity=workspace_url, source_url=workspace_url)
            if workspace_url else None
        ),
    )


def pinned_runtime(project_id, state):
    """The RuntimeSpec frozen at project creation; never silently switch a container."""
    if state.get("runtime_spec_json") is None:
        raise repo.SolvingConflict("project has no runtime pin")
    runtime = RuntimeSpec.model_validate(state["runtime_spec_json"])
    if runtime.environment_key != f"cyber-agent/{project_id}":
        raise repo.SolvingConflict("runtime pin belongs to another project environment")
    return runtime
