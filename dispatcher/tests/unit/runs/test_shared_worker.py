from pathlib import Path

import yaml

from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.runs.service import RunService


def test_dast_runs_on_the_deployed_pi_worker(database, config, run_spec):
    path = Path(__file__).resolve().parents[3] / "deploy/dispatcher.dast.yaml"
    deployment = yaml.safe_load(path.read_text(encoding="utf-8"))
    payload = config.model_dump()
    for key in ("worker_profiles", "runtime_profiles", "docker"):
        payload[key] = deployment[key]
    config = DispatcherConfig.model_validate(payload)

    assert set(config.worker_profiles) == {"pi-primary", "pi-browser"}
    service = RunService(database, config)
    run_spec = run_spec.model_copy(
        update={
            "approval_profile": None,
            "runtime": run_spec.runtime.model_copy(
                update={"profile": "dast-local"}
            ),
        }
    )
    assert service.create(run_spec, client_id="cyber-agent")[1]
