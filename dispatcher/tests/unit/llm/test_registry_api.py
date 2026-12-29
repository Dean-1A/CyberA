import base64
import json
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from dispatcher_contracts.registry import LlmConfigChange
from fastapi.testclient import TestClient
from sqlalchemy import select

from agent_dispatcher.api import create_app
from agent_dispatcher.llm.registry import ModelRegistry, RegistryError
from agent_dispatcher.llm.secrets import CredentialCipher
from agent_dispatcher.persistence.tables import llm_keys
from tests.fixtures.llm_pool import (
    SECRET_A,
    claim,
    enqueue,
    initial_change,
    key_change,
    service_for,
)
from tests.fixtures.llm_pool import pool_db as pool_db

ADMIN = {"Authorization": "Bearer dummy-admin-token-only"}
CLIENT = {"Authorization": "Bearer client-secret"}


def wire(change):
    data = change.model_dump(mode="json")
    for item, original in zip(data["keys"], change.keys):
        if original.api_key:
            item["api_key"] = original.api_key.get_secret_value()
    return data


@pytest.mark.parametrize(
    "path,method",
    [
        ("config", "get"),
        ("preview", "post"),
        ("apply", "post"),
        ("status", "get"),
        ("leases", "get"),
    ],
)
def test_admin_401_403_and_validation_never_echo_secret(pool_db, config, path, method):
    with TestClient(create_app(config, database=pool_db)) as client:
        request = getattr(client, method)
        body = (
            {"json": {"api_key": "new-unregistered-secret"}} if method == "post" else {}
        )
        assert request("/v1/admin/llm/" + path, **body).status_code == 401
        assert (
            request("/v1/admin/llm/" + path, headers=CLIENT, **body).status_code == 403
        )
        if method == "post":
            response = request("/v1/admin/llm/" + path, headers=ADMIN, **body)
            assert response.status_code == 422
            assert "new-unregistered-secret" not in response.text
        else:
            assert request("/v1/admin/llm/" + path, headers=ADMIN).status_code == 200


def test_apply_preview_encryption_and_persistence(pool_db, config):
    app = create_app(config, database=pool_db)
    with TestClient(app) as client:
        payload = wire(initial_change())
        preview = client.post("/v1/admin/llm/preview", headers=ADMIN, json=payload)
        assert preview.status_code == 200 and preview.json()["applicable"]
        assert client.get("/v1/admin/llm/config", headers=ADMIN).json()["version"] == 0
        response = client.post("/v1/admin/llm/apply", headers=ADMIN, json=payload)
        assert response.status_code == 200, response.text
        assert response.json()["status"]["ready"]
        response = client.get("/v1/admin/llm/config", headers=ADMIN)
        for hidden in [
            SECRET_A,
            "secret_ciphertext",
            "encryption_key_id",
            "credential_fingerprint",
            "api_key",
        ]:
            assert hidden not in response.text
        with pool_db.connection() as conn:
            key = (
                conn.execute(select(llm_keys).where(llm_keys.c.key_id == "key-a"))
                .mappings()
                .one()
            )
        assert SECRET_A.encode() not in key["secret_ciphertext"]
        restored = ModelRegistry(pool_db, config)
        assert restored.status().ready and restored.snapshot.version == 1
        assert (
            restored.cipher.decrypt(
                "key-a", key["secret_ciphertext"], key["encryption_key_id"]
            )
            == SECRET_A
        )
        response = client.get("/v1/llm/models", headers=CLIENT)
        assert response.status_code == 200
        for hidden in ["key-a", "gateway.test", SECRET_A]:
            assert hidden not in response.text


@pytest.mark.parametrize(
    "url",
    [
        "https://gateway.test/v1?secret=dummy",
        "https://user:dummy@gateway.test/v1",
        "https://gateway.test/v1#x",
        "not-a-url",
    ],
)
def test_invalid_gateway_url_is_rejected(pool_db, config, url):
    with TestClient(create_app(config, database=pool_db)) as client:
        payload = wire(initial_change())
        payload["keys"][0]["base_url"] = url
        response = client.post("/v1/admin/llm/apply", headers=ADMIN, json=payload)
        assert response.status_code == 422
        assert "dummy" not in response.text
        assert client.get("/v1/admin/llm/config", headers=ADMIN).json()["version"] == 0


def test_two_admin_pages_conflict_atomically(pool_db, config):
    registry = ModelRegistry(pool_db, config)

    def apply(_):
        try:
            return registry.apply(initial_change()).version
        except RegistryError as exc:
            return exc.status

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert sorted(workers.map(apply, range(2))) == [1, 409]
    assert registry.view().version == 1


def test_missing_binding_reference_is_atomic(pool_db, config):
    registry = ModelRegistry(pool_db, config)
    data = wire(initial_change())
    data["bindings"][0]["model_id"] = "missing"
    with pytest.raises(RegistryError, match="reference"):
        registry.apply(LlmConfigChange.model_validate(data))
    assert registry.view().keys == []


def test_encryption_nonce_authentication_identity_and_version():
    cipher = CredentialCipher(base64.b64encode(b"0" * 32).decode())
    a, b = cipher.encrypt("A", "dummy-only"), cipher.encrypt("A", "dummy-only")
    assert a != b
    for identity, value, version in [
        ("B", a, "v1"),
        ("A", a[:-1] + bytes([a[-1] ^ 1]), "v1"),
        ("A", a, "v2"),
    ]:
        with pytest.raises(ValueError, match="authentication"):
            cipher.decrypt(identity, value, version)


def test_client_model_runtime_worker_permissions_filter_catalog(
    pool_db, config, run_spec
):
    service = service_for(pool_db, config)
    service.config.clients["cyber-agent"].llm_models = ["model-b"]
    with TestClient(create_app(service.config, database=pool_db)) as client:
        data = client.get("/v1/llm/models", headers=CLIENT).json()
        assert {m["llm_model_id"] for m in data["models"]} == {"model-b"}
        result = client.get("/v1/llm/capacity", headers=CLIENT).json()
        assert result["key_capacity"] == 2
        spec = run_spec.model_copy(update={"llm_model_id": "model-c"})
        response = client.post(
            "/v1/runs", headers=CLIENT, json={"spec": spec.model_dump(mode="json")}
        )
        assert response.status_code == 403
    service.config.clients["cyber-agent"].runtime_profiles = []
    with TestClient(create_app(service.config, database=pool_db)) as client:
        assert client.get("/v1/llm/models", headers=CLIENT).json()["models"] == []


def test_leases_are_filtered_and_redacted(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    for i in range(3):
        enqueue(service, run_spec, str(i))
        current = claim(service)
        service.pool.mark_process(
            current, "env", {"nonce": "never-public", "secret": "never-public"}
        )
    with TestClient(create_app(service.config, database=pool_db)) as client:
        first = client.get("/v1/admin/llm/leases?limit=2", headers=ADMIN)
        assert "never-public" not in first.text and "process_ref" not in first.text
        page = first.json()
        assert len(page["leases"]) == 2 and "next_cursor" not in page
        assert (
            client.get("/v1/admin/llm/leases?limit=201", headers=ADMIN).status_code
            == 422
        )


def test_rotating_key_requires_disable_and_drain(pool_db, config):
    service = service_for(pool_db, config)
    registry = service.pool.registry
    with pytest.raises(RegistryError, match="drained"):
        registry.apply(key_change(service, api_key="dummy-rotated-secret-for-tests"))
    registry.apply(key_change(service, enabled=False))
    registry.apply(key_change(service, api_key="dummy-rotated-secret-for-tests"))
    assert len(registry.view().keys) == 2


GENERATE = {
    "model_id": "model-b",
    "system_prompt": "Write a report",
    "user_message": "Evidence",
}


@pytest.mark.parametrize(
    "api,payload,path",
    [
        (
            "openai-responses",
            {
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": "report"}],
                    }
                ],
            },
            "/v1/responses",
        ),
        (
            "openai-completions",
            {"choices": [{"finish_reason": "stop", "message": {"content": "report"}}]},
            "/v1/chat/completions",
        ),
        (
            "anthropic-messages",
            {
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "report"}],
            },
            "/v1/messages",
        ),
    ],
)
def test_generate_protocols_quota_and_transport_close(
    pool_db, config, monkeypatch, api, payload, path
):
    from agent_dispatcher.llm import generation
    from tests.fixtures.llm_pool import occupancy

    change = wire(initial_change())
    change["models"][1]["api"] = api
    change["bindings"][1]["upstream_model"] = "vendor-alias"
    ModelRegistry(pool_db, config).apply(LlmConfigChange.model_validate(change))

    class Transport(httpx.MockTransport):
        def close(self):
            assert occupancy(pool_db)["key-a"] == 1
            super().close()

    def handler(request):
        assert occupancy(pool_db)["key-a"] == 1
        assert request.url.path == path
        data = json.loads(request.content)
        assert data["model"] == "vendor-alias"
        assert data.get("max_tokens", data.get("max_output_tokens")) == 1000
        assert request.headers.get(
            "x-api-key", request.headers.get("authorization")
        ) in {SECRET_A, f"Bearer {SECRET_A}"}
        return httpx.Response(200, json=payload)

    monkeypatch.setattr(
        generation, "http_client", lambda: httpx.Client(transport=Transport(handler))
    )
    with TestClient(create_app(config, database=pool_db)) as client:
        response = client.post("/v1/llm/generate", headers=CLIENT, json=GENERATE)
        assert response.status_code == 200, response.text
        assert response.json() == {"text": "report", "model_id": "model-b"}
        assert occupancy(pool_db)["key-a"] == 0
        leases = client.get("/v1/admin/llm/leases", headers=ADMIN).json()["leases"]
        assert len(leases) == 1 and leases[0]["state"] == "released"
        assert "direct-http/" in leases[0]["run_id"]


@pytest.mark.parametrize(
    "mode,expected",
    [
        ("timeout", 504),
        ("error", 502),
        ("truncated", 502),
        ("empty", 502),
        ("invalid", 502),
        ("secret", 200),
    ],
)
def test_generate_errors_release_and_do_not_leak(
    pool_db, config, monkeypatch, mode, expected
):
    from agent_dispatcher.llm import generation
    from tests.fixtures.llm_pool import occupancy

    service_for(pool_db, config)

    def handler(request):
        if mode == "timeout":
            raise httpx.ReadTimeout(SECRET_A, request=request)
        if mode == "error":
            return httpx.Response(401, text=SECRET_A)
        if mode == "invalid":
            return httpx.Response(200, text=SECRET_A)
        return httpx.Response(
            200,
            json={
                "status": "incomplete" if mode == "truncated" else "completed",
                "output": [
                    {
                        "type": "message",
                        "content": [
                            {
                                "type": "output_text",
                                "text": SECRET_A if mode == "secret" else "",
                            }
                        ],
                    }
                ],
            },
        )

    monkeypatch.setattr(
        generation,
        "http_client",
        lambda: httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with TestClient(create_app(config, database=pool_db)) as client:
        response = client.post("/v1/llm/generate", headers=CLIENT, json=GENERATE)
        assert response.status_code == expected
        assert SECRET_A not in response.text
        assert sum(occupancy(pool_db).values()) == 0


def test_generate_auth_namespace_permissions_and_capacity(pool_db, config, run_spec):
    service = service_for(pool_db, config)
    for i in range(2):
        enqueue(service, run_spec, str(i), "model-b")
        assert claim(service)
    with TestClient(create_app(config, database=pool_db)) as client:
        assert client.post("/v1/llm/generate", json=GENERATE).status_code == 401
        assert (
            client.post("/v1/llm/generate", headers=ADMIN, json=GENERATE).status_code
            == 401
        )
        assert (
            client.post(
                "/v1/llm/generate",
                headers=CLIENT | {"X-Dispatcher-Namespace": "other"},
                json=GENERATE,
            ).status_code
            == 409
        )
        assert (
            client.post("/v1/llm/generate", headers=CLIENT, json=GENERATE).status_code
            == 429
        )
        assert (
            client.post(
                "/v1/llm/generate",
                headers=CLIENT,
                json=GENERATE | {"base_url": "https://evil.test"},
            ).status_code
            == 422
        )
    config.clients["cyber-agent"].llm_models = ["model-c"]
    with TestClient(create_app(config, database=pool_db)) as client:
        assert (
            client.post("/v1/llm/generate", headers=CLIENT, json=GENERATE).status_code
            == 403
        )
    config.clients["cyber-agent"].llm_models = None
    config.clients["cyber-agent"].runtime_profiles = []
    with TestClient(create_app(config, database=pool_db)) as client:
        assert (
            client.post("/v1/llm/generate", headers=CLIENT, json=GENERATE).status_code
            == 403
        )


@pytest.mark.parametrize("disabled", ["model", "key", "binding", "fault"])
def test_generate_disabled_or_faulted_binding(pool_db, config, disabled):
    from sqlalchemy import insert, update

    from agent_dispatcher.persistence import utcnow
    from agent_dispatcher.persistence.tables import (
        llm_binding_faults,
        llm_key_models,
        llm_models,
    )

    service_for(pool_db, config)
    with pool_db.transaction() as conn:
        if disabled == "model":
            conn.execute(
                update(llm_models)
                .where(llm_models.c.model_id == "model-b")
                .values(enabled=0)
            )
        elif disabled == "key":
            conn.execute(
                update(llm_keys).where(llm_keys.c.key_id == "key-a").values(enabled=0)
            )
        elif disabled == "binding":
            conn.execute(
                update(llm_key_models)
                .where(llm_key_models.c.model_id == "model-b")
                .values(enabled=0)
            )
        else:
            conn.execute(
                insert(llm_binding_faults).values(
                    key_id="key-a",
                    model_id="model-b",
                    binding_revision=1,
                    credential_version=1,
                    state="quota_exhausted",
                    state_revision=1,
                    fault_json="{}",
                    run_id="unrelated",
                    attempt=1,
                    created_at=utcnow(),
                    updated_at=utcnow(),
                )
            )
    with TestClient(create_app(config, database=pool_db)) as client:
        response = client.post("/v1/llm/generate", headers=CLIENT, json=GENERATE)
        assert response.status_code == (503 if disabled == "model" else 429)


@pytest.mark.parametrize(
    "api,payload",
    [
        (
            "openai-completions",
            {
                "choices": [
                    {"finish_reason": "length", "message": {"content": "partial"}}
                ]
            },
        ),
        (
            "anthropic-messages",
            {
                "stop_reason": "max_tokens",
                "content": [{"type": "text", "text": "partial"}],
            },
        ),
        (
            "openai-completions",
            {"choices": [{"finish_reason": "stop", "message": {"content": " "}}]},
        ),
        ("anthropic-messages", {"stop_reason": "end_turn", "content": []}),
    ],
)
def test_generate_provider_truncation_and_empty(api, payload):
    from agent_dispatcher.llm.generation import output_text

    with pytest.raises(ValueError):
        output_text(api, payload)


def test_direct_lease_visibility_is_namespaced(pool_db, config):
    service = service_for(pool_db, config)
    route = service.pool.route("pi-primary", "model-b")
    identity, _, _ = service.pool.reserve_direct(route, "cyber-agent", 300)
    try:
        other = config.model_copy(deep=True, update={"namespace": "other"})
        with TestClient(create_app(other, database=pool_db)) as client:
            assert (
                client.get("/v1/admin/llm/leases", headers=ADMIN).json()["leases"] == []
            )
        with TestClient(create_app(config, database=pool_db)) as client:
            result = client.get(
                "/v1/admin/llm/leases?state=running&model_id=model-b", headers=ADMIN
            )
            assert len(result.json()["leases"]) == 1
            assert "process_ref" not in result.text
    finally:
        service.pool.release_direct(identity)


@pytest.mark.parametrize(
    "base,path",
    [
        ("https://gateway.test", "/v1/chat/completions"),
        (
            "https://gateway.test/api/coding/paas/v4/",
            "/api/coding/paas/v4/chat/completions",
        ),
    ],
)
def test_generate_preserves_configured_base_path(
    pool_db, config, monkeypatch, base, path
):
    from agent_dispatcher.llm import generation

    data = wire(initial_change())
    data["models"][1]["api"] = "openai-completions"
    data["keys"][0]["base_url"] = base
    ModelRegistry(pool_db, config).apply(LlmConfigChange.model_validate(data))

    def handler(request):
        assert request.url.path == path
        payload = json.loads(request.content)
        assert payload["reasoning_effort"] == "none"
        assert "thinking" not in payload
        return httpx.Response(
            200,
            json={
                "choices": [{"finish_reason": "stop", "message": {"content": "report"}}]
            },
        )

    monkeypatch.setattr(
        generation,
        "http_client",
        lambda: httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with TestClient(create_app(config, database=pool_db)) as client:
        assert (
            client.post("/v1/llm/generate", headers=CLIENT, json=GENERATE).status_code
            == 200
        )
        assert (
            client.post(
                "/v1/llm/generate",
                headers=CLIENT,
                json=GENERATE | {"timeout_seconds": 301},
            ).status_code
            == 422
        )


@pytest.mark.parametrize(
    "override,expected",
    [
        ({}, 393216),
        ({"max_tokens": None}, 393216),
        ({"max_tokens": 128}, 128),
        ({"max_tokens": 999999}, 393216),
    ],
)
def test_generate_defaults_to_registry_output_budget(
    pool_db, config, monkeypatch, override, expected
):
    from agent_dispatcher.llm import generation

    data = wire(initial_change())
    data["models"][1].update(context_window=1000000, max_tokens=393216)
    ModelRegistry(pool_db, config).apply(LlmConfigChange.model_validate(data))

    def handler(request):
        assert json.loads(request.content)["max_output_tokens"] == expected
        return httpx.Response(
            200,
            json={
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": "report"}],
                    }
                ],
            },
        )

    monkeypatch.setattr(
        generation,
        "http_client",
        lambda: httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with TestClient(create_app(config, database=pool_db)) as client:
        assert (
            client.post(
                "/v1/llm/generate", headers=CLIENT, json=GENERATE | override
            ).status_code
            == 200
        )


def test_empty_database_has_management_but_no_dispatch(pool_db, config, run_spec):
    with TestClient(create_app(config, database=pool_db)) as client:
        assert client.get("/v1/admin/llm/config", headers=ADMIN).json()["version"] == 0
        assert not client.get("/v1/llm/capacity", headers=CLIENT).json()["ready"]
        response = client.post(
            "/v1/runs",
            headers=CLIENT,
            json={
                "spec": run_spec.model_copy(
                    update={"llm_model_id": "missing"}
                ).model_dump(mode="json")
            },
        )
        assert response.status_code == 422


def test_peer_dispatcher_sees_applied_change_on_refresh(pool_db, config):
    # Several Dispatchers may share one database; each reloads on version change.
    applier, peer = ModelRegistry(pool_db, config), ModelRegistry(pool_db, config)
    assert peer.snapshot.version == 0
    applier.apply(initial_change())
    assert peer.snapshot.version == 0
    assert peer.refresh() is True
    assert peer.snapshot.version == applier.snapshot.version == 1
    assert "model-a" in peer.snapshot.models
    assert peer.refresh() is True and peer.snapshot.version == 1
