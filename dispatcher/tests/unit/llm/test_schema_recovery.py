from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError

from agent_dispatcher.llm.pool import LlmPool, PoolConfigError
from agent_dispatcher.persistence import Database, agent_runs, utcnow
from agent_dispatcher.persistence.tables import (
    llm_config_state,
    llm_key_leases,
    llm_key_models,
    llm_keys,
    llm_models,
    metadata,
)


@pytest.fixture
def graph_db(tmp_path, config):
    database = Database(f"sqlite:///{tmp_path / 'registry.sqlite'}")
    from agent_dispatcher.llm.secrets import CredentialCipher

    cipher = CredentialCipher(config.llm_registry.master_key.get_secret_value())
    now = utcnow()
    with database.transaction() as conn:
        conn.execute(insert(llm_config_state).values(id=1, version=0, updated_at=now))
        for key, limit in [("A", 2), ("B", 3)]:
            conn.execute(
                insert(llm_keys).values(
                    key_id=key,
                    display_name=key,
                    base_url="https://gateway.test/v1",
                    secret_ciphertext=cipher.encrypt(key, "dummy-credential-" + key),
                    encryption_key_id="v1",
                    credential_fingerprint=cipher.fingerprint(
                        "dummy-credential-" + key
                    ),
                    concurrency_limit=limit,
                    created_at=now,
                    updated_at=now,
                )
            )
        for model in "XYZ":
            conn.execute(
                insert(llm_models).values(
                    model_id=model,
                    display_name=model,
                    api="openai-responses",
                    context_window=10000,
                    max_tokens=1000,
                    thinking="off",
                    created_at=now,
                    updated_at=now,
                )
            )
        conn.execute(
            insert(llm_key_models),
            [
                dict(
                    key_id=k,
                    model_id=m,
                    upstream_model=m,
                    created_at=now,
                    updated_at=now,
                )
                for k, m in [("A", "X"), ("A", "Y"), ("B", "Y"), ("B", "Z")]
            ],
        )
    yield database
    database.close()


def seed_run(conn, run_id="run-1", *, session=None):
    import json

    now = utcnow()
    conn.execute(
        insert(agent_runs).values(
            id=run_id,
            client_id="test",
            status="running",
            spec_json="{}",
            spec_sha256="0" * 64,
            runtime_kind="docker",
            max_attempts=1,
            created_at=now,
            updated_at=now,
            llm_session_origin=run_id,
            llm_session_json=json.dumps(session) if session else None,
        )
    )


def seed_lease(database, *, state="running", process_ref=None):
    from sqlalchemy import update

    with database.transaction() as conn:
        seed_run(conn)
        conn.execute(update(llm_keys).where(llm_keys.c.key_id == "A").values(in_use=1))
        conn.execute(
            insert(llm_key_leases).values(
                run_id="run-1",
                attempt=1,
                key_id="A",
                model_id="X",
                upstream_model="X",
                binding_revision=1,
                credential_version=1,
                state=state,
                lease_expires_at=utcnow() - timedelta(seconds=1),
                process_ref=process_ref,
                created_at=utcnow(),
            )
        )


def test_registry_tables_many_to_many_and_structured_json(graph_db):
    assert {n for n in metadata.tables if n.startswith("llm_")} == {
        "llm_keys",
        "llm_models",
        "llm_key_models",
        "llm_key_leases",
        "llm_config_state",
        "llm_binding_faults",
    }
    with graph_db.connection() as conn:
        rows = conn.execute(
            select(llm_key_models.c.key_id, llm_key_models.c.model_id)
        ).all()
        assert set(rows) == {("A", "X"), ("A", "Y"), ("B", "Y"), ("B", "Z")}
        assert sum(conn.execute(select(llm_keys.c.concurrency_limit)).scalars()) == 5
        assert conn.execute(select(llm_config_state.c.version)).scalar_one() == 0
    with pytest.raises(IntegrityError), graph_db.transaction() as conn:
        conn.execute(
            insert(llm_key_models).values(
                key_id="A",
                model_id="X",
                upstream_model="X",
                created_at=utcnow(),
                updated_at=utcnow(),
            )
        )
    assert "concurrency_limit" not in llm_key_models.c
    assert "owner_replica" not in llm_key_leases.c
    assert "worker_replica" in metadata.tables["agent_run_attempts"].c


def test_expiry_is_not_stop_proof_and_restart_retains_occupancy(graph_db, config):
    seed_lease(graph_db, process_ref={"nonce": "test-nonce", "pid": 123})
    pool = LlmPool(graph_db, config)
    assert pool.close_launches("run-1", 1, recovery=True)
    assert not pool.stopped("run-1", 1, confirmed=False)
    restarted_db = Database(graph_db.url)
    try:
        restarted = LlmPool(restarted_db, config)
        assert restarted.lease("run-1", 1)["state"] == "uncertain"
        assert restarted.lease("run-1", 1)["process_ref"] == {
            "nonce": "test-nonce",
            "pid": 123,
        }
        with restarted_db.connection() as conn:
            assert (
                conn.execute(
                    select(llm_keys.c.in_use).where(llm_keys.c.key_id == "A")
                ).scalar_one()
                == 1
            )
        assert not restarted.mark_process(
            SimpleNamespace(run_id="run-1", attempt=1), "env", {"nonce": "late"}
        )
    finally:
        restarted_db.close()


def test_concurrent_release_is_idempotent_and_records_receipt(graph_db, config):
    seed_lease(graph_db, state="releasing", process_ref={"nonce": "same-execution"})
    pool = LlmPool(graph_db, config)
    with ThreadPoolExecutor(max_workers=8) as executor:
        outcomes = list(
            executor.map(
                lambda _: pool.stopped(
                    "run-1",
                    1,
                    confirmed=True,
                    receipt={"nonce": "same-execution", "stopped": True},
                ),
                range(24),
            )
        )
    assert sum(outcomes) == 1
    assert pool.lease("run-1", 1)["process_ref"]["receipt"]["stopped"]
    with graph_db.connection() as conn:
        assert (
            conn.execute(
                select(llm_keys.c.in_use).where(llm_keys.c.key_id == "A")
            ).scalar_one()
            == 0
        )


def test_stop_confirmation_runs_outside_transaction_and_fences_launch(
    graph_db, config, monkeypatch
):
    from agent_dispatcher.runs.executor import RunExecutor

    seed_lease(graph_db, process_ref={"nonce": "expected"})
    pool = LlmPool(graph_db, config)
    executor = object.__new__(RunExecutor)
    executor.service = SimpleNamespace(pool=pool)
    executor.runtime = SimpleNamespace(handle=lambda _: "test-environment")

    def confirm(environment, ref):
        assert environment == "test-environment"
        assert ref["nonce"] == "expected"
        # 用另一个连接证明网络/运行时确认阶段不持数据库写锁。
        with ThreadPoolExecutor(max_workers=1) as threads:

            def check_fence():
                with graph_db.transaction() as conn:
                    return conn.execute(select(llm_key_leases.c.state)).scalar_one()

            assert threads.submit(check_fence).result(timeout=2) == "releasing"
        assert not pool.mark_process(
            SimpleNamespace(run_id="run-1", attempt=1), "env", {"nonce": "late"}
        )
        return None

    monkeypatch.setattr(
        "agent_dispatcher.runs.executor.PoolProcessController",
        lambda _: SimpleNamespace(confirm_stop=confirm),
    )
    assert not executor.confirm_lease_stop("run-1", 1, recovery=True)
    assert pool.lease("run-1", 1)["state"] == "uncertain"


def test_session_environment_and_initialization_identity_preserved(graph_db, config):
    pool = LlmPool(graph_db, config)
    session = pool.new_session("run-1")
    with graph_db.transaction() as conn:
        seed_run(conn, session=session)
    environment = SimpleNamespace(id="env-1", external_id="sandbox-1")
    bound = pool.bind_session_environment("run-1", environment)
    pool.session_initialized("run-1", bound)
    assert pool.session_origin("run-1") == "run-1"
    with pytest.raises(PoolConfigError, match="identity changed"):
        pool.session_initialized("run-1", {**bound, "id": "different"})
    with pytest.raises(PoolConfigError, match="environment changed"):
        pool.bind_session_environment(
            "run-1", SimpleNamespace(id="env-2", external_id="sandbox-2")
        )


def test_uncertain_lease_still_occupies_shared_key_quota(graph_db, config):
    from agent_dispatcher.llm.capacity import capacity

    seed_lease(graph_db, state="uncertain")
    current = capacity(LlmPool(graph_db, config), "cyber-agent")
    assert current.key_in_use == 1
    assert current.effective_available == current.key_capacity - 1


@pytest.mark.parametrize("profile_name", ["custom-executor", "pi-primary"])
def test_model_requirement_does_not_depend_on_profile_name(graph_db, config, profile_name):
    from dispatcher_contracts import AgentRunSpecV1

    from agent_dispatcher.runs.admission import validate_execution_profiles
    from agent_dispatcher.runs.rows import DispatcherStateError
    from agent_dispatcher.runs.service import RunService

    worker = config.worker_profiles["pi-primary"]
    service = RunService(
        graph_db, config.model_copy(update={"worker_profiles": {profile_name: worker}})
    )
    spec = AgentRunSpecV1.model_validate(
        dict(
            run_id="driver-validation",
            worker_profile=profile_name,
            correlation={"project_id": "p", "scenario": "test"},
            runtime={
                "kind": "docker",
                "profile": "dast-local",
                "environment_key": "p/i1",
            },
            prompt={"text": "offline"},
            result_tools=[{"name": "submit", "input_schema": {}}],
        )
    )
    with pytest.raises(DispatcherStateError, match="Pi requires llm_model_id"):
        validate_execution_profiles(service.config, spec)


def test_same_run_id_replay_rejects_changed_logical_model(graph_db, config):
    from dispatcher_contracts import AgentRunSpecV1, canonical_json, canonical_sha256
    from sqlalchemy import update

    from agent_dispatcher.runs.rows import DispatcherConflict
    from agent_dispatcher.runs.service import RunService

    spec = AgentRunSpecV1.model_validate(
        dict(
            run_id="run-1",
            worker_profile="pi-primary",
            llm_model_id="X",
            correlation={"project_id": "p", "scenario": "dast-local"},
            runtime={
                "kind": "docker",
                "profile": "dast-local",
                "environment_key": "p/i1",
            },
            prompt={"text": "offline"},
            result_tools=[{"name": "submit", "input_schema": {}}],
        )
    )
    with graph_db.transaction() as conn:
        seed_run(conn)
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == "run-1")
            .values(
                client_id="cyber-agent",
                spec_json=canonical_json(spec),
                spec_sha256=canonical_sha256(spec),
            )
        )
    service = RunService(graph_db, config)
    restored, created = service.create(spec, client_id="cyber-agent")
    assert not created
    assert restored.llm_model_id == "X"
    changed = AgentRunSpecV1.model_validate({**spec.model_dump(), "llm_model_id": "Y"})
    with pytest.raises(DispatcherConflict, match="different spec"):
        service.create(changed, client_id="cyber-agent")
