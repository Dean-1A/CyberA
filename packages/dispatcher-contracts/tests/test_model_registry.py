from pathlib import Path

import pytest
from dispatcher_contracts import AgentRunSpecV1, canonical_sha256
from dispatcher_contracts.capacity import LlmCapacity, LlmProfileCapacity
from dispatcher_contracts.registry import LlmConfigChange, LlmKeyInput, LlmModelInput
from pydantic import ValidationError

from tests.contract_sync import assert_contract_copies


def spec_payload():
    return dict(
        run_id="p/reason/1",
        worker_profile="pi-primary",
        llm_model_id="X",
        correlation={"project_id": "p", "scenario": "dast-local"},
        runtime={"kind": "docker", "profile": "code", "environment_key": "p/i1"},
        prompt={"text": "test"},
        result_tools=[{"name": "submit", "input_schema": {}}],
    )


def test_model_id_format_and_deterministic_hash_without_driver_inference():
    payload = spec_payload()
    spec = AgentRunSpecV1.model_validate(payload)
    assert canonical_sha256(spec) == canonical_sha256(
        AgentRunSpecV1.model_validate(dict(reversed(list(payload.items()))))
    )
    assert canonical_sha256(spec) == canonical_sha256(
        AgentRunSpecV1.model_validate_json(spec.model_dump_json())
    )
    assert canonical_sha256(spec) != canonical_sha256(
        AgentRunSpecV1.model_validate({**payload, "llm_model_id": "Y"})
    )
    del payload["llm_model_id"]
    for profile in ("pi-primary", "arbitrary-executor"):
        assert (
            AgentRunSpecV1.model_validate(
                {**payload, "worker_profile": profile}
            ).llm_model_id
            is None
        )
    for invalid in ("", "has spaces", "x" * 129):
        with pytest.raises(ValidationError):
            AgentRunSpecV1.model_validate({**payload, "llm_model_id": invalid})


def graph():
    return dict(
        expected_version=0,
        keys=[
            dict(
                key_id=k,
                display_name=k,
                base_url="https://gateway.test/v1",
                concurrency_limit=n,
                api_key="dummy-" + k,
            )
            for k, n in [("A", 2), ("B", 3)]
        ],
        models=[
            dict(
                model_id=m,
                display_name=m,
                api="openai-responses",
                context_window=10000,
                max_tokens=1000,
                thinking="off",
            )
            for m in "XYZ"
        ],
        bindings=[
            dict(key_id=k, model_id=m, upstream_model=m)
            for k, m in [("A", "X"), ("A", "Y"), ("B", "Y"), ("B", "Z")]
        ],
    )


def test_key_model_many_to_many_has_no_binding_quota():
    change = LlmConfigChange.model_validate(graph())
    assert sum(k.concurrency_limit for k in change.keys) == 5
    assert len(change.bindings) == 4
    assert "api_key" not in change.keys[0].model_dump()
    assert "dummy-A" not in repr(change)
    data = graph()
    data["bindings"].append(data["bindings"][0])
    with pytest.raises(ValidationError):
        LlmConfigChange.model_validate(data)
    data = graph()
    data["bindings"][0]["concurrency_limit"] = 2
    with pytest.raises(ValidationError):
        LlmConfigChange.model_validate(data)


def test_max_effort_survives_config_roundtrip():
    data = graph()
    data["models"][0]["thinking"] = "max"
    change = LlmConfigChange.model_validate(data)
    restored = LlmConfigChange.model_validate_json(change.model_dump_json())
    assert restored.models[0].thinking == "max"


@pytest.mark.parametrize(
    "url",
    [
        "https://user:pass@gateway.test",
        "https://gateway.test?key=x",
        "https://gateway.test/#x",
    ],
)
def test_key_url_rejects_embedded_credentials(url):
    with pytest.raises(ValidationError):
        LlmKeyInput.model_validate({**graph()["keys"][0], "base_url": url})


def test_model_parameters_and_exact_capacity_dimensions():
    with pytest.raises(ValidationError):
        LlmModelInput.model_validate({**graph()["models"][0], "max_tokens": 10001})
    assert "mode" not in LlmCapacity.model_fields
    assert "healthy_replicas" not in LlmCapacity.model_fields
    assert {
        "worker_profile",
        "runtime_profile",
        "runtime_kind",
        "llm_model_id",
    } <= LlmProfileCapacity.model_fields.keys()


def test_registry_responses_cannot_include_credential_material():
    from dispatcher_contracts.registry import LlmKeyView, LlmLeaseView

    forbidden = {
        "api_key",
        "secret_ciphertext",
        "credential_fingerprint",
        "encryption_key_id",
    }
    assert not forbidden & LlmKeyView.model_fields.keys()
    assert not forbidden & LlmLeaseView.model_fields.keys()
    assert "process_ref" not in LlmLeaseView.model_fields
    data = graph()
    data["keys"].append(data["keys"][0])
    with pytest.raises(ValidationError) as error:
        LlmConfigChange.model_validate(data)
    assert "dummy-A" not in str(error.value)
    assert "dummy-A" not in LlmConfigChange.model_validate(graph()).model_dump_json()


def test_imports_are_from_this_worktree():
    import sys

    import dispatcher_contracts

    repo_root = Path(__file__).resolve().parents[3]
    assert Path(dispatcher_contracts.__file__).resolve().is_relative_to(repo_root)
    venv_dir = Path(sys.executable).parent.parent
    assert venv_dir.name == ".venv" and venv_dir.is_relative_to(repo_root)


def test_contract_copies_are_byte_identical():
    repo_root = Path(__file__).resolve().parents[3]
    service_root = (
        Path.cwd()
        if Path.cwd() != repo_root and Path.cwd().is_relative_to(repo_root)
        else repo_root / "server"
    )
    assert_contract_copies(service_root)
