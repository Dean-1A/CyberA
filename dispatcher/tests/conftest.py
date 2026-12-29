from __future__ import annotations

import os
import tempfile

import pytest
from dispatcher_contracts import (
    AgentRunSpecV1,
    CorrelationMetadata,
    PromptSpec,
    ResultToolSpec,
    RuntimeKind,
    RuntimeSpec,
)
from pydantic import SecretStr

from agent_dispatcher.config import (
    ApprovalProfileConfig,
    CallbackConfig,
    ClientConfig,
    DispatcherConfig,
    DockerBackendConfig,
    LlmRegistryConfig,
    RuntimeProfileConfig,
    WorkerProfileConfig,
)
from agent_dispatcher.persistence import Database
from tests.fixtures.llm_pool import pool_db as pool_db

# Two Windows-specific temp problems push pytest's numbered scratch dirs into
# the repository root. First, Git-Bash exports TMP=/tmp, which Windows resolves
# to a nonexistent C:\tmp, so Python's tempfile falls back to the working
# directory. Second, sandboxed shells may deny writes outside the workspace, so
# even a healthy TMP loses tempfile's write probe with the same result. Fix the
# env first, then redirect basetemp to the first writable location OUTSIDE the
# repository; an explicit basetemp is wiped by pytest before every run, so
# scratch never accumulates.
if os.name == "nt":
    from pathlib import Path

    _temp_fallback = os.path.join(
        os.environ.get("LOCALAPPDATA")
        or os.path.join(os.path.expanduser("~"), "AppData", "Local"),
        "Temp",
    )
    if not os.path.isdir(_temp_fallback):
        _temp_fallback = os.path.join(os.path.expanduser("~"), ".pytest-tmp")
        os.makedirs(_temp_fallback, exist_ok=True)
    for _name in ("TMP", "TEMP"):
        if not os.environ.get(_name) or not os.path.isdir(os.environ[_name]):
            os.environ[_name] = _temp_fallback
            tempfile.tempdir = None  # re-resolve the cached tempdir

    def _basetemp_outside_repo():
        repo = Path(__file__).resolve().parents[1]
        default = Path(tempfile.gettempdir()).resolve()
        if default != repo and repo not in default.parents:
            return None  # system temp resolves outside the repo already
        candidates = []
        if os.environ.get("LOCALAPPDATA"):
            candidates.append(Path(os.environ["LOCALAPPDATA"]) / "Temp")
        candidates += [
            Path.home() / "AppData" / "Local" / "Temp",
            Path.home() / ".pytest-tmp",
            repo.parent / ".pytest-scratch",
        ]
        for candidate in candidates:
            if candidate == repo or repo in candidate.parents or candidate in repo.parents:
                continue
            try:
                candidate.mkdir(parents=True, exist_ok=True)
                probe = candidate / ".write-probe"
                probe.write_text("")
                probe.unlink()
            except OSError:
                continue
            return candidate / f"pytest-of-{repo.name}"
        return None

    def pytest_configure(config):
        if config.getoption("basetemp") is None:
            override = _basetemp_outside_repo()
            if override is not None:
                config.option.basetemp = str(override)


@pytest.fixture
def config() -> DispatcherConfig:
    return DispatcherConfig(
        database_url="sqlite:///:memory:", deployment_id="test-docker",
        llm_registry=LlmRegistryConfig(admin_token=SecretStr("dummy-admin-token-only"), master_key=SecretStr("MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")),
        docker=DockerBackendConfig(),
        clients={"cyber-agent": ClientConfig(token=SecretStr("client-secret"), callbacks={"local": CallbackConfig(base_url="http://business.test/internal/dispatcher", token=SecretStr("callback-secret"))})},
        runtime_profiles={"dast-local": RuntimeProfileConfig(backend=RuntimeKind.DOCKER, image="worker:test", egress_policy="target", network_mode="bridge")},
        worker_profiles={"pi-primary": WorkerProfileConfig(driver="pi", runtime_profiles=["dast-local"], approval_supported=True, env={})},
        approval_profiles={"dast-egress": ApprovalProfileConfig()},
        runtime_public_url="http://dispatcher.test",
    )


@pytest.fixture
def database(config, request) -> Database:
    from agent_dispatcher.llm.registry import ModelRegistry
    from tests.fixtures.llm_pool import initial_change

    mysql = bool(os.environ.get("LLM_POOL_TEST_MYSQL"))
    database = request.getfixturevalue("pool_db") if mysql else Database("sqlite:///:memory:")
    ModelRegistry(database, config).apply(initial_change())
    yield database
    if not mysql:
        database.close()


@pytest.fixture
def run_spec() -> AgentRunSpecV1:
    prompt = "Find one reproducible PoC and submit the structured result."
    return AgentRunSpecV1(
        run_id="proj_001/explore/i001",
        correlation=CorrelationMetadata(
            project_id="proj_001",
            scenario="dast",
            work_item_id="i001",
            task_kind="explore",
        ),
        worker_profile="pi-primary",
        llm_model_id="model-a",
        runtime=RuntimeSpec(
            kind=RuntimeKind.DOCKER,
            profile="dast-local",
            environment_key="cyber-agent/proj_001",
        ),
        prompt=PromptSpec(text=prompt),
        result_tools=[
            ResultToolSpec(
                name="submit_result",
                input_schema={
                    "type": "object",
                    "properties": {
                        "fact": {"type": "string", "minLength": 1},
                        "poc_id": {"type": "string", "minLength": 1},
                    },
                    "required": ["fact"],
                    "additionalProperties": False,
                },
            )
        ],
        approval_profile="dast-egress",
    )
