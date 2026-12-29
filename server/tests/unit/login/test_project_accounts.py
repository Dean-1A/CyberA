"""Real operator HTTP + encrypted SQLite storage; no target accounts are used."""


import pytest
from sqlalchemy import select

from cyber_agent.api.routes.project_accounts import defaults_router, router
from cyber_agent.core.errors import StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation.dast import accounts
from tests.unit.login.test_project_login import (  # noqa: F401
    A,
    B,
    enable_project_browser,
    world,
)


@pytest.fixture
def configured_world(request, monkeypatch, tmp_path):
    instance = request.getfixturevalue("world")
    monkeypatch.setenv("CYBER_AGENT_ACCOUNT_KEY_FILE", str(tmp_path / "private.key"))
    enable_project_browser(instance)
    instance.client.app.include_router(router)
    instance.client.app.include_router(defaults_router)
    return instance


def test_default_contacts_are_masked_encrypted_and_kept_per_namespace(configured_world):
    w = configured_world
    empty = {"configured": False, "phone_masked": "", "email_masked": ""}
    assert w.client.get("/api/account-defaults").json() == {"A": empty, "B": empty}
    assert w.client.put("/api/account-defaults/A", json={}).status_code == 409
    saved = w.client.put("/api/account-defaults/A", json={"phone": "+8613800001234"})
    assert saved.status_code == 200, saved.text
    assert saved.json() == {"configured": True, "phone_masked": "+86****34", "email_masked": ""}
    # An omitted contact keeps its value; the read never returns plaintext.
    w.client.put("/api/account-defaults/A", json={"email": "fixture@example.test"})
    current = w.client.get("/api/account-defaults")
    assert current.json()["A"]["email_masked"] == "f***@example.test"
    assert current.json()["A"]["phone_masked"] == "+86****34" and current.json()["B"] == empty
    assert "13800001234" not in current.text and "fixture@" not in current.text
    with w.engine.connect() as conn:
        row = conn.execute(select(t.login_profiles)).mappings().one()
        assert "13800001234" not in row["secret"] and row["company"] == accounts.DEFAULT_MARKER
        conn.info["cyber_agent_namespace"] = "default"
        assert accounts.load_default(conn, "A")["phone"] == "+8613800001234"
        conn.info["cyber_agent_namespace"] = "other"
        assert accounts.load_default(conn, "A") == {}
    assert w.client.put("/api/account-defaults/C", json={"phone": "1"}).status_code == 422
    assert w.client.delete("/api/account-defaults/A").json() == {"configured": False}
    assert w.client.get("/api/account-defaults").json()["A"] == empty


def test_operator_settings_are_masked_and_encrypted(configured_world):
    w = configured_world
    body = {"phone": "+8613800001234", "email": "fixture@example.test", "automatic_login": True,
            "allowed_sites": ["https://app.test"]}
    response = w.client.put(f"/api/projects/{A}/accounts/A", json=body)
    assert response.status_code == 200, response.text
    assert response.json()["fields"] == ["phone", "email"]
    assert "allow_registration" not in response.json()
    assert body["phone"] not in response.text and body["email"] not in response.text
    assert w.client.get(f"/api/projects/{A}/accounts/A").json() == response.json()
    with w.engine.connect() as conn:
        row = conn.execute(select(t.login_profiles)).mappings().one()
        assert body["phone"] not in row["secret"] and body["email"] not in row["secret"]
        assert accounts.resolve_value(conn, A, "A", "https://app.test", "phone")["value"] == body["phone"]
        assert accounts.load(conn, B, "A") == {} and accounts.load(conn, A, "B") == {}


def plant_generated_password(w, site="https://app.test"):
    """A password an Agent generated when sign-up was still an automated fill."""
    with w.engine.begin() as conn:
        value = accounts.load(conn, A, "A")
        value["allow_registration"] = True
        value.setdefault("passwords", {})[site] = "Aa9!legacy-generated"
        value.setdefault("registrations", {})[site] = {"fields": ["email"]}
        accounts.store(conn, A, "A", value)
    return "Aa9!legacy-generated"


def test_agents_cannot_register_and_the_option_is_gone(configured_world):
    w = configured_world
    assert w.client.put(f"/api/projects/{A}/accounts/A", json={"email": "fixture@example.test", "allow_registration": True}).status_code == 422
    assert w.client.put(f"/api/projects/{A}/accounts/A", json={"email": "fixture@example.test"}).status_code == 200
    with w.engine.begin() as conn:
        with pytest.raises(StateConflict):
            accounts.resolve_value(conn, A, "A", "https://app.test", "registration_password")
        assert "passwords" not in accounts.load(conn, A, "A")
    # A legacy profile's flag is neither exposed nor kept on the next save.
    plant_generated_password(w)
    current = w.client.get(f"/api/projects/{A}/accounts/A").json()
    assert "allow_registration" not in current and "registration_prepared_sites" not in current
    w.client.put(f"/api/projects/{A}/accounts/A", json={})
    with w.engine.begin() as conn:
        assert "allow_registration" not in accounts.load(conn, A, "A")


def test_fill_destination_requires_explicit_permission(configured_world):
    w = configured_world
    w.client.put(f"/api/projects/{A}/accounts/A", json={"phone": "13800001234"})
    with w.engine.begin() as conn:
        with pytest.raises(StateConflict):
            accounts.resolve_value(conn, A, "A", "https://unrelated.test", "phone")
    assert w.client.put(f"/api/projects/{A}/accounts/A", json={"phone": "bad-secret-value"}).status_code == 422
    assert "bad-secret-value" not in w.client.put(f"/api/projects/{A}/accounts/A", json={"email": "bad-secret-value"}).text
    assert w.client.put(f"/api/projects/{A}/accounts/A", json={"phone": "13800001234"}, headers={"Origin": "https://unrelated.test"}).status_code == 403


def test_disabled_accounts_cannot_fill_and_configuration_can_be_cleared(configured_world):
    w = configured_world
    w.client.put(f"/api/projects/{A}/accounts/A", json={"phone": "13800001234"})
    w.client.put(f"/api/projects/{A}/accounts/A", json={"automatic_login": False})
    with w.engine.begin() as conn:
        with pytest.raises(StateConflict):
            accounts.resolve_value(conn, A, "A", "https://app.test", "phone")
    assert w.client.delete(f"/api/projects/{A}/accounts/A").status_code == 200
    assert not w.client.get(f"/api/projects/{A}/accounts/A").json()["configured"]


def test_existing_password_is_site_scoped_encrypted_and_not_exposed(configured_world):
    w = configured_world
    response=w.client.put(f"/api/projects/{A}/accounts/A",json={"email":"fixture@example.test","password":"existing-fixture-secret","password_site":"https://app.test","allowed_sites":["https://app.test","https://other.test"]})
    assert response.status_code==200
    assert "existing-fixture-secret" not in response.text
    with w.engine.begin() as conn:
        assert accounts.resolve_value(conn,A,"A","https://app.test","password")["value"]=="existing-fixture-secret"
        assert "existing-fixture-secret" not in conn.scalar(select(t.login_profiles.c.secret))
        with pytest.raises(StateConflict):
            accounts.resolve_value(conn,A,"A","https://other.test","password")


def test_previously_generated_password_remains_available_for_login(configured_world):
    w=configured_world
    w.client.put(f"/api/projects/{A}/accounts/A",json={"email":"fixture@example.test"})
    generated=plant_generated_password(w)
    with w.engine.begin() as conn:
        assert accounts.resolve_value(conn,A,"A","https://app.test","password")["value"]==generated


def test_reveal_export_require_admin_confirmation_and_no_store(configured_world,monkeypatch):
    w=configured_world
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN","fixture-admin-token")
    w.client.put(f"/api/projects/{A}/accounts/A",json={"email":"fixture@example.test","password":"fixture-private-password"})
    url=f"/api/projects/{A}/accounts/A/passwords"
    headers={"Authorization":"Bearer fixture-admin-token"}
    assert w.client.post(url,json={"confirmed":True}).status_code==401
    assert w.client.post(url,json={"confirmed":True},headers={"Authorization":"Bearer wrong"}).status_code==403
    assert w.client.post(url,json={"confirmed":False},headers=headers).status_code==422
    assert w.client.post(url,json={"confirmed":True},headers={**headers,"Origin":"https://unrelated.test"}).status_code==403
    result=w.client.post(url,json={"confirmed":True},headers=headers)
    assert result.status_code==200 and result.json()["passwords"][0]["password"]=="fixture-private-password"
    assert "no-store" in result.headers["cache-control"]
    exported=w.client.post(url,json={"confirmed":True,"export":True},headers=headers)
    assert "attachment" in exported.headers["content-disposition"]
    assert "fixture-private-password" not in w.client.get(f"/api/projects/{A}/accounts/A").text
    assert w.client.post(f"/api/projects/{B}/accounts/A/passwords",json={"confirmed":True},headers=headers).status_code==409


def test_history_export_retains_old_password_without_reusing_for_new_identity(configured_world, monkeypatch):
    w = configured_world
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN", "fixture-admin-token")
    w.client.put(f"/api/projects/{A}/accounts/A", json={"email": "old@example.test", "password": "old-private-password"})
    w.client.put(f"/api/projects/{A}/accounts/A", json={"email": "new@example.test"})
    with w.engine.begin() as conn:
        with pytest.raises(StateConflict):
            accounts.resolve_value(conn, A, "A", "https://app.test", "password")
    url = f"/api/projects/{A}/accounts/A/passwords"
    headers = {"Authorization": "Bearer fixture-admin-token"}
    assert w.client.post(url, json={"confirmed": True}, headers=headers).json()["passwords"] == []
    records = w.client.post(url, json={"confirmed": True, "include_history": True}, headers=headers).json()["passwords"]
    assert records == [{"site": "https://app.test", "source": "provided", "historical": True,
                        "phone": "", "email": "old@example.test", "password": "old-private-password"}]
    assert accounts.password_records({"history": [{"passwords": None, "registrations": {}}]}, True) == []
    w.client.delete(f"/api/projects/{A}/accounts/A")
    assert w.client.post(url, json={"confirmed": True, "include_history": True}, headers=headers).json()["passwords"] == []


def test_generated_password_export_and_invalid_password_site(configured_world, monkeypatch):
    w = configured_world
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN", "fixture-admin-token")
    bad = w.client.put(f"/api/projects/{A}/accounts/A", json={"email": "fixture@example.test", "password": "private-password", "password_site": "not-a-site"})
    assert bad.status_code == 422 and "private-password" not in bad.text
    w.client.put(f"/api/projects/{A}/accounts/A", json={"email": "fixture@example.test"})
    generated = plant_generated_password(w)
    exported = w.client.post(f"/api/projects/{A}/accounts/A/passwords", json={"confirmed": True, "export": True}, headers={"Authorization": "Bearer fixture-admin-token"})
    assert exported.status_code == 200
    assert exported.json()["passwords"][0]["password"] == generated
    assert exported.json()["passwords"][0]["source"] == "generated"
