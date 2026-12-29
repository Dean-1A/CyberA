"""Model-settings scenario registry: single source of truth contracts."""

import tomllib
from pathlib import Path

import pytest
from pydantic import ValidationError

from cyber_agent.core.model_settings import SCENARIO_STAGES, Admission
from cyber_agent.core.projects.models import ProjectType

ROOT = Path(__file__).resolve().parents[3]


def test_scenario_registry_covers_every_project_type():
    assert set(SCENARIO_STAGES) == {p.value for p in ProjectType}


def test_scenario_registry_matches_backend_package_data():
    package_data = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"][
        "setuptools"
    ]["package-data"]
    for scenario in SCENARIO_STAGES:
        package = f"cyber_agent.scenarios.investigation.{scenario.replace('-', '_')}"
        assert package_data.get(package), (
            f"scenario {scenario} has no prompts registered in package-data"
        )


def test_admission_rejects_unknown_scenario():
    with pytest.raises(ValidationError):
        Admission.model_validate(
            {"scenarios": {"nonexistent": {"max_active_runs": 1}}}
        )


def test_admission_accepts_every_registered_scenario():
    admission = Admission.model_validate(
        {
            "scenarios": {
                name: {"max_active_runs": 1, "project_run_limit": 1}
                for name in SCENARIO_STAGES
            }
        }
    )
    assert set(admission.scenarios) == set(SCENARIO_STAGES)
