"""Release artifact checks; not part of any check script. Run explicitly after
scripts/local/build-wheels.sh: pytest tests/packaging/check_artifacts.py."""

import tomllib
from email.parser import Parser
from pathlib import Path
from zipfile import ZipFile

import dispatcher_contracts

ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = ROOT.parent


def test_contracts_resolve_inside_repository():
    package_root = REPO_ROOT / "packages" / "dispatcher-contracts"
    assert Path(dispatcher_contracts.__file__).resolve().is_relative_to(package_root)
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    source = project["tool"]["uv"]["sources"]["agent-dispatcher-contracts"]
    assert source["path"] == "../packages/dispatcher-contracts"
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    contracts = next(
        item for item in lock["package"] if item["name"] == "agent-dispatcher-contracts"
    )
    assert contracts["source"] == {"editable": source["path"]}


def test_server_wheel_contains_built_frontend_and_contracts_dependency():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    wheel = ROOT / "dist" / f"cyber_agent-{project['version']}-py3-none-any.whl"
    web_dist = REPO_ROOT / "web" / "dist"
    with ZipFile(wheel) as archive:
        for source in web_dist.rglob("*"):
            if source.is_file():
                target = (
                    "cyber_agent/_frontend/"
                    + source.relative_to(web_dist).as_posix()
                )
                assert archive.read(target) == source.read_bytes()
        assert archive.read("cyber_agent/_frontend/index.html")
        assert archive.read("cyber_agent/_frontend/licenses/THIRD_PARTY_LICENSES.txt")
        metadata_name = next(
            name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
        )
        metadata = Parser().parsestr(archive.read(metadata_name).decode())
        assert "agent-dispatcher-contracts==0.1.0" in metadata.get_all("Requires-Dist")
        assert not any(
            name.startswith("agent_dispatcher/") for name in archive.namelist()
        )


def test_server_wheel_contains_prompt_resources():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    wheel = ROOT / "dist" / f"cyber_agent-{project['version']}-py3-none-any.whl"
    resources = [
        ROOT / "cyber_agent/prompt_resources.py",
        ROOT / "cyber_agent/prompts/tool-descriptions.json",
        *list((ROOT / "cyber_agent/reports").glob("*.md")),
        *list((ROOT / "cyber_agent/reports/profiles").glob("*.json")),
        *[
            path
            for path in (ROOT / "cyber_agent").rglob("*.md")
            if "/prompts/" in path.as_posix()
        ],
    ]
    with ZipFile(wheel) as archive:
        assert not any("/sast_graph/" in name for name in archive.namelist())
        for retired in ("generation.py", "src-report-agent.md", "src-final-instruction.md", "pi-src-report-agent.md", "pi-project-report-agent.md"):
            assert "cyber_agent/reports/" + retired not in archive.namelist()
        for source in resources:
            assert (
                archive.read(source.relative_to(ROOT).as_posix()) == source.read_bytes()
            )
        assert (
            "cyber_agent/scenarios/investigation/prompts/asset-context.md"
            not in archive.namelist()
        )
        assert (
            "cyber_agent/scenarios/investigation/prompts/legacy-graph-read.md"
            not in archive.namelist()
        )
        # Retired one-off SAST upgrade tools stay out of the wheel.
        for module in ("sast_lifecycle_migration.py", "sast_settings_migration.py"):
            assert "cyber_agent/core/" + module not in archive.namelist()
        for module in (
            "cyber_agent/scenarios/investigation/history.py",
        ):
            assert archive.read(module) == (ROOT / module).read_bytes()




def test_contracts_wheel_contains_vendored_source():
    package_root = REPO_ROOT / "packages" / "dispatcher-contracts"
    project = tomllib.loads((package_root / "pyproject.toml").read_text())["project"]
    wheel = (
        ROOT
        / "dist"
        / f"agent_dispatcher_contracts-{project['version']}-py3-none-any.whl"
    )
    with ZipFile(wheel) as archive:
        for source in (package_root / "src" / "dispatcher_contracts").glob("*.py"):
            assert (
                archive.read(f"dispatcher_contracts/{source.name}")
                == source.read_bytes()
            )


def test_export_has_only_external_runtime_dependencies():
    requirements = (ROOT / "dist" / "runtime-requirements.txt").read_text()
    lines = [
        line.strip() for line in requirements.splitlines() if not line.startswith("#")
    ]
    assert any(line.startswith("fastapi==") for line in lines)
    assert not any(
        line.startswith(
            (
                "-e ",
                "file:",
                "../",
                "./",
                "agent-dispatcher-contracts",
                "cyber-agent",
                "pytest==",
                "ruff==",
            )
        )
        for line in lines
    )


def test_server_wheel_contains_shared_binding_and_asset_seed():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    wheel = ROOT / "dist" / f"cyber_agent-{project['version']}-py3-none-any.whl"
    with ZipFile(wheel) as archive:
        for relative in (
            "cyber_agent/scenarios/investigation/binding.py",
            "cyber_agent/scenarios/investigation/assets/seed.py",
        ):
            assert archive.read(relative) == (ROOT / relative).read_bytes()


def test_server_wheel_contains_current_composition_and_domain_tables():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    wheel = ROOT / "dist" / f"cyber_agent-{project['version']}-py3-none-any.whl"
    with ZipFile(wheel) as archive:
        assert "cyber_agent/persistence/tables.py" not in archive.namelist()
        sources = [
            ROOT / "cyber_agent/app.py",
            ROOT / "cyber_agent/scenarios/investigation/dast/adapter.py",
            ROOT / "cyber_agent/core/errors.py",
            ROOT / "cyber_agent/api/errors.py",
            ROOT / "cyber_agent/api/routes/dispatcher_callbacks.py",
            ROOT / "cyber_agent/reports/pi_report.py",
            ROOT / "cyber_agent/reports/artifacts.py",
            ROOT / "cyber_agent/reports/storage.py",
            ROOT / "cyber_agent/core/runs/client.py",
            ROOT / "cyber_agent/core/projects/read_views.py",
            ROOT / "cyber_agent/scenarios/investigation/assets/ledger.py",
            *(ROOT / "cyber_agent/persistence/tables").glob("*.py"),
        ]
        for source in sources:
            assert archive.read(source.relative_to(ROOT).as_posix()) == source.read_bytes()
        assert not any("/src_validation/" in name for name in archive.namelist())
        base = "cyber_agent/scenarios/sast_graph/services/"
        for retired in ("gerrit_auth.py", "component_catalog.py"):
            assert base + retired not in archive.namelist()
