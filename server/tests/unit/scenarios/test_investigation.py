"""Non-DB contracts for the investigation domain and its benchmark bindings."""

import ast
import importlib
import tomllib
from importlib.util import resolve_name
from pathlib import Path

from cyber_agent.core.projects.models import ProjectType
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.core.scenarios import ScenarioRegistry
from cyber_agent.scenarios.investigation.dast.adapter import DastScenario
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

ROOT = Path(__file__).resolve().parents[3]
PACKAGE = "cyber_agent.scenarios.investigation"
PHASE_TOOLS = {
    "decide": ["finish_decide"],
    "execute": ["finish_intent", "save_checkpoint"],
    "execute_conclude": ["conclude_intent", "save_checkpoint", "finish_intent"],
}


def test_investigation_package_modules_import_without_database():
    package_root = ROOT / "cyber_agent/scenarios/investigation"
    for path in package_root.rglob("*.py"):
        module = ".".join(path.relative_to(ROOT).with_suffix("").parts)
        if path.name == "__init__.py":
            module = module.removesuffix(".__init__")
        assert importlib.import_module(module).__name__ == module


def test_app_composes_shared_investigation_routes_and_errors_without_startup():
    from cyber_agent.app import create_app
    from cyber_agent.scenarios.investigation.repository import (
        SolvingConflict,
        SolvingNotFound,
    )

    app = create_app(
        database=object(),
        dispatcher_config=DispatcherServerConfig(
            base_url="", token="unit", callback_token="unit-callback"
        ),
    )
    assert SolvingConflict in app.exception_handlers
    assert SolvingNotFound in app.exception_handlers
    assert SolvingConflict.code == "solving_conflict"
    assert SolvingNotFound.code == "solving_resource_not_found"
    paths = app.openapi()["paths"]
    for resource in ("goals", "facts", "intents", "hints"):
        assert f"/api/projects/{{project_id}}/{resource}" in paths


def test_benchmark_factories_register_the_shared_investigation_scenario(monkeypatch):
    monkeypatch.delenv("CYBER_AGENT_FEISHU_WEBHOOK_URL", raising=False)
    config = DispatcherServerConfig(base_url="", token="", callback_token="")
    # A sentinel database makes construction independent of DB.
    database = object()
    dast = DastScenario(database, config)
    registry = ScenarioRegistry([dast])
    assert isinstance(dast, InvestigationScenario)
    assert registry.get(ProjectType.DAST) is dast
    assert dast.database is database
    dast.close()


def test_prompt_packages_are_registered_for_wheel():
    """Every package shipping prompts/*.md must appear in package-data.

    A missed entry builds fine locally (source tree) but breaks only the
    installed wheel, which is how a scenario once reached production without its prompts.
    """
    package_data = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"][
        "setuptools"
    ]["package-data"]
    root = ROOT / "cyber_agent"
    prompt_packages = {
        str(path.parent.parent.relative_to(ROOT)).replace("/", ".")
        for path in root.rglob("prompts/*.md")
    }
    assert prompt_packages, "expected scenario prompt packages to exist"
    for package in sorted(prompt_packages):
        patterns = package_data.get(package)
        assert patterns and "prompts/*.md" in patterns, (
            f"{package} ships prompts but is missing from package-data; "
            "the wheel would break at first load_prompt"
        )


def test_core_must_not_import_scenarios():
    for path in (ROOT / "cyber_agent/core").rglob("*.py"):
        package = ".".join(path.relative_to(ROOT).parts[:-1])
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            if isinstance(node, ast.Import):
                imports = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if node.level:
                    module = resolve_name("." * node.level + module, package)
                imports = [module, *(f"{module}.{alias.name}" for alias in node.names)]
            else:
                continue
            assert not any(
                name == "cyber_agent.scenarios"
                or name.startswith("cyber_agent.scenarios.")
                for name in imports
            ), f"{path.relative_to(ROOT)}:{node.lineno}: core imports scenarios"
