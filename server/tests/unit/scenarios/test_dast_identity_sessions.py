"""Identity sessions are frozen for Execute Runs of projects with accounts on a browser service runtime."""

from datetime import datetime
from types import SimpleNamespace

import pytest
from dispatcher_contracts import RuntimeSpec
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert

from cyber_agent.core.model_settings import SettingsView
from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import browser_policy, scenario_drafting
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import scenario as scenario_module
from cyber_agent.scenarios.investigation.dast import adapter
from cyber_agent.scenarios.investigation.origin import InvalidOrigin, normalize_origin

PROJECT = "proj_" + "a" * 32
OWNER_PROFILE = "dast-project-browser"


@pytest.mark.parametrize("url, expected", [
    ("https://Fixture.TEST/login?x=1#f", "https://fixture.test"),
    ("HTTP://fixture.test:80/a", "http://fixture.test"),
    ("https://fixture.test:443", "https://fixture.test"),
    ("https://fixture.test:8443/app", "https://fixture.test:8443"),
    ("http://fixture.test:443", "http://fixture.test:443"),
    ("http://[::1]:8080/x", "http://[::1]:8080"),
    # Browser (WHATWG URL.origin) host forms, which the Dispatcher browser service compares against.
    ("http://bücher.example/", "http://xn--bcher-kva.example"),
    ("https://BÜCHER.example:8443", "https://xn--bcher-kva.example:8443"),
    ("http://b%C3%BCcher.example/", "http://xn--bcher-kva.example"),
    ("http://faß.de/", "http://xn--fa-hia.de"),
    ("http://例子。测试/", "http://xn--fsqu00a.xn--0zwm56d"),
    ("http://ｅｘａｍｐｌｅ.com/", "http://example.com"),
    ("http://my_host.local/", "http://my_host.local"),
    ("http://example.com./", "http://example.com."),
    ("http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]"),
    ("http://[0:0:0:0:0:0:0:1]/", "http://[::1]"),
    ("http://[2001:db8:0:0:1:0:0:1]/", "http://[2001:db8::1:0:0:1]"),
    ("http://[1:0:0:2:0:0:0:3]/", "http://[1:0:0:2::3]"),
    ("http://127.1/", "http://127.0.0.1"),
    ("http://0x7f.0.0.1/", "http://127.0.0.1"),
    ("http://0177.0.0.1/", "http://127.0.0.1"),
    ("http://2130706433/", "http://127.0.0.1"),
    ("http://127.0.0.1./", "http://127.0.0.1"),
    ("http://a.0xg/", "http://a.0xg"),
])
def test_normalize_origin(url, expected):
    assert normalize_origin(url) == expected


@pytest.mark.parametrize("url", [
    "https://user:pass@fixture.test/", "https://user@fixture.test/", "https://:pw@fixture.test/",
    "ftp://fixture.test", "fixture.test", "https:///path", "https://fixture.test:notaport", 123, None,
    "http://1.09/", "http://256.0.0.1/", "http://1.2.3.4.5/", "http://[fe80::1%25eth0]/", "http://exa%20mple.com/",
])
def test_normalize_origin_rejects(url):
    with pytest.raises(InvalidOrigin):
        normalize_origin(url)


def conn_with(entry, accounts, monkeypatch):
    monkeypatch.setattr(
        "cyber_agent.scenarios.investigation.login_availability.expected_accounts",
        lambda conn, project_id: accounts,
    )
    monkeypatch.setattr(
        "cyber_agent.scenarios.investigation.settings.load",
        lambda conn, project: {"operator_attended": False},
    )
    monkeypatch.setattr(
        browser_policy, "project_identity_sites", lambda conn, project_id, site, accounts: [site]
    )
    return SimpleNamespace(scalar=lambda *a, **kw: entry)


@pytest.mark.parametrize("accounts, intent, expected", [
    (["A"], {"requires_browser": True}, {"site": "https://fixture.test", "accounts": ["A"]}),
    (["A", "B"], {"requires_browser": None}, {"site": "https://fixture.test", "accounts": ["A", "B"]}),
    ([], {"requires_browser": True}, None),
    # browser_session is how a Step without the project browser uses identities.
    (["A"], {"requires_browser": False}, {"site": "https://fixture.test", "accounts": ["A"]}),
    ([], {"requires_browser": False}, None),
    (["A"], None, None),
])
def test_identity_sessions_need_accounts_not_a_browser_step(monkeypatch, accounts, intent, expected):
    conn = conn_with("https://Fixture.test:443/login", accounts, monkeypatch)
    assert browser_policy.identity_sessions(conn, PROJECT, intent) == expected


def asset_conn():
    """A real connection over the identity-site tables, so identity sites read the schema."""
    engine = create_engine("sqlite://")
    metadata = MetaData()
    for source in (
        t.investigation_assets, t.investigation_project_assets,
        t.investigation_dast_identities, t.login_profiles,
    ):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(Column(column.name, kind, primary_key=column.primary_key, nullable=True))
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    return engine, engine.connect()


def add_web_asset(conn, asset_id, kind, label, scope_status):
    conn.execute(insert(t.investigation_assets).values(
        id=asset_id, namespace="default", realm_id="realm", kind=kind,
        identity_json={"host": "fixture.test"}, label=label, created_at=datetime(2025, 1, 1),
    ))
    conn.execute(insert(t.investigation_project_assets).values(
        project_id=PROJECT, asset_id=asset_id, role="imported", scope_status=scope_status,
        first_seen_at=datetime(2025, 1, 1), last_seen_at=datetime(2025, 1, 1),
    ))


def test_identity_sessions_lists_in_scope_web_origins_from_the_asset_tables():
    # A project with accounts reads its authorized origins from the asset tables; a
    # column that the schema does not define raised here and stalled every Step.
    engine, conn = asset_conn()
    try:
        add_web_asset(conn, "origin", "web_origin", "https://fixture.test:443", "in_scope")
        add_web_asset(conn, "other", "web_origin", "https://other.test", "in_scope")
        add_web_asset(conn, "endpoint", "endpoint", "GET https://eps.test/x", "in_scope")
        add_web_asset(conn, "excluded", "web_origin", "https://excluded.test", "out_of_scope")
        assert browser_policy.project_identity_sites(conn, PROJECT, "https://entry.test", ["A"]) == [
            "https://entry.test", "https://fixture.test", "https://other.test",
        ]
    finally:
        conn.close()
        engine.dispose()


def test_identity_sessions_is_absent_for_dry_previews():
    assert browser_policy.identity_sessions(None, PROJECT, {"requires_browser": True}) is None


class Admit:
    """Capacity admission stand-in carrying the Dispatcher's browser service profiles."""

    def __init__(self, services):
        self.browser_service_profiles = None if services is None else frozenset(services)

    def __call__(self, spec, selected=()):
        return True


def draft(monkeypatch, *, runtime_profile, accounts, requires_browser=True, services=(OWNER_PROFILE,)):
    config = DispatcherServerConfig(base_url="", token="", callback_token="")
    scenario = adapter.DastScenario(object(), config)
    scenario.binding = adapter.DastBinding(None, browser_runtime_profile=OWNER_PROFILE)
    monkeypatch.setattr(scenario_drafting, "stage_models", lambda *a, **kw: ["m1"])
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario_module, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario, "project_limit", lambda conn: 2)
    monkeypatch.setattr(scenario, "_prompt", lambda *args: "audit")
    conn = conn_with("https://fixture.test/login", accounts, monkeypatch)
    project = SimpleNamespace(
        id=PROJECT, preferred_worker=None, elapsed_execution_seconds=lambda now: 0,
        capabilities=CAPABILITIES[ProjectType.DAST])
    runtime = RuntimeSpec(
        kind=scenario.config.runtime_kind, profile=runtime_profile, environment_key=f"cyber-agent/{PROJECT}")
    state = {
        "active_goal_id": "g001", "frontier_revision": 1, "workspace_url": None,
        "runtime_spec_json": runtime.model_dump(mode="json"),
    }
    intent = {"id": "i1", "requires_browser": requires_browser}
    return scenario.draft_run(conn, project, state, [], "execute", intent, admit=Admit(services))


def test_draft_freezes_identity_sessions_when_browser_service_runtime_and_accounts(monkeypatch):
    run = draft(monkeypatch, runtime_profile=OWNER_PROFILE, accounts=["A"])
    assert run.spec.execution.browser_access == "project"
    assert run.spec.execution.identity_sessions.accounts == ["A"]


def test_draft_without_accounts_has_no_identity_and_no_service_requirement(monkeypatch):
    run = draft(monkeypatch, runtime_profile="plain-runtime", accounts=[])
    assert run.spec.execution.identity_sessions is None


def test_draft_for_non_browser_step_on_browser_service_runtime_freezes_identity(monkeypatch):
    run = draft(monkeypatch, runtime_profile=OWNER_PROFILE, accounts=["A", "B"], requires_browser=False)
    assert run.spec.execution.browser_access == "none"
    assert run.spec.execution.identity_sessions.accounts == ["A", "B"]
    assert "browser_release_pending" not in run.context


@pytest.mark.parametrize("services", [(), None])
def test_draft_for_non_browser_step_without_a_confirmed_service_drops_identity(monkeypatch, services):
    """No browser service (or an unreporting Dispatcher) degrades to no identity, never an admission reject."""
    run = draft(monkeypatch, runtime_profile="plain-runtime", accounts=["A"],
                requires_browser=False, services=services)
    assert run.spec.execution.browser_access == "none"
    assert run.spec.execution.identity_sessions is None


def test_draft_accepts_any_reported_service_profile_not_only_the_default(monkeypatch):
    """A project pinned to a non-default browser service profile, or after the default moved, still dispatches."""
    for requires_browser in (True, False):
        run = draft(monkeypatch, runtime_profile="dast-project-browser-alt", accounts=["A"],
                    requires_browser=requires_browser,
                    services=(OWNER_PROFILE, "dast-project-browser-alt"))
        assert run.spec.execution.identity_sessions.accounts == ["A"]


def test_draft_fails_early_when_runtime_lacks_the_browser_service(monkeypatch):
    with pytest.raises(repo.SolvingConflict, match="persistent project browser service"):
        draft(monkeypatch, runtime_profile="plain-runtime", accounts=["A"])


def test_draft_defers_browser_service_check_to_dispatcher_when_unreported(monkeypatch):
    run = draft(monkeypatch, runtime_profile="plain-runtime", accounts=["A"], services=None)
    assert run.spec.execution.browser_access == "project"
    assert run.spec.execution.identity_sessions.accounts == ["A"]


def test_prompts_heal_the_same_account_first_and_do_not_blame_another_account():
    # A live run (revoked A session) had Decide blame B's login for A's failure, skip the
    # browser recovery Step and mark A unknown. The wording is text-level guidance and
    # was not re-verified against model behaviour; this pins what the prompts say.
    binding = adapter.DastBinding()
    rules, decide = binding.agent_instructions(), binding.prompts()["decide"]
    assert "同一账号先自愈再下结论" in rules
    assert "requires_browser=true 的恢复 Step" in rules and "requires_browser=true 的恢复 Step" in decide
    assert "另一个账号的登录" in rules and "另一个账号的登录" in decide
    # Degrading comes only after recovery really failed, and names the failure.
    assert rules.index("同一账号先自愈再下结论") < rules.index("恢复确实失败后才降级")
    assert "把该账号记为未知而非缺失" in rules
