import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from agent_dispatcher.runs.skills import skill_files

ROOT = Path(__file__).resolve().parents[3]
REPO_ROOT = ROOT.parent
# Skills live in the top-level container/*/skills directory.
SKILLS_REPO = Path(os.environ.get("CYBER_AGENT_ROOT") or REPO_ROOT)


def skill_sources(kind):
    path = SKILLS_REPO / "container" / kind / "skills"
    if not path.is_dir():
        pytest.skip(f"needs the repository checkout ({path}); set CYBER_AGENT_ROOT")
    return path


def shipped(source):
    return [
        path
        for path in source.rglob("*")
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.name != ".DS_Store"
    ]


def make_skill(root):
    root.mkdir()
    (root / "SKILL.md").write_text(
        "---\nname: source-lookup\ndescription: Inspect dependency source\n---\nRead available source.\n"
    )
    (root / "lookup.py").write_text("print('lookup')\n")
    return root


def test_skill_files_use_isolated_worker_home(tmp_path):
    root = make_skill(tmp_path / "source-lookup")
    files = skill_files([str(root)], "/run/home")
    assert set(files) == {
        "/run/home/.pi/agent/skills/source-lookup/SKILL.md",
        "/run/home/.pi/agent/skills/source-lookup/lookup.py",
    }
    assert skill_files([], "/run/home") == {}


def test_skill_files_skip_pycache_and_ds_store(tmp_path):
    root = make_skill(tmp_path / "source-lookup")
    pycache = root / "__pycache__"
    pycache.mkdir()
    (pycache / "lookup.cpython-314.pyc").write_bytes(b"\x00\x00\x00\x00\xea\xff\xfe")
    (root / ".DS_Store").write_bytes(b"\x80\x81\x82")
    files = skill_files([str(root)], "/run/home")
    assert set(files) == {
        "/run/home/.pi/agent/skills/source-lookup/SKILL.md",
        "/run/home/.pi/agent/skills/source-lookup/lookup.py",
    }


def test_missing_and_invalid_skill_manifest_fail_explicitly(tmp_path):
    root = tmp_path / "skill"
    root.mkdir()
    with pytest.raises(ValueError, match="requires SKILL.md"):
        skill_files([str(root)], "/home")
    (root / "SKILL.md").write_text("not a skill")
    with pytest.raises(ValueError, match="frontmatter"):
        skill_files([str(root)], "/home")


def test_symlinks_and_duplicate_names_are_rejected(tmp_path):
    root = make_skill(tmp_path / "source-lookup")
    other = make_skill(tmp_path / "other")
    with pytest.raises(ValueError, match="duplicate skill name"):
        skill_files([str(root), str(other)], "/home")
    (root / "secret").symlink_to(other / "SKILL.md")
    with pytest.raises(ValueError, match="symlink"):
        skill_files([str(root)], "/home")


def test_dast_profile_materializes_knowledge_and_lazy_references(tmp_path):
    skills = skill_sources("dast")
    config = yaml.safe_load((ROOT / "deploy/dispatcher.dast.yaml").read_text())
    selected = config["runtime_profiles"]["dast-project-browser"]["skills"]
    sources = [skills / Path(path).name for path in selected]
    files = skill_files([str(path) for path in sources], str(tmp_path))
    manifests = {Path(path).parent.name for path in files if path.endswith("/SKILL.md")}
    assert manifests == {path.name for path in sources}
    assert manifests == {p.name for p in skills.iterdir() if p.is_dir()}
    assert {"dast-recon-api-mapping", "dast-recon-artifact-reverse", "dast-surface-api-abuse", "dast-ops-finding-gate"} <= manifests
    for source in sources:
        for path in shipped(source):
            destination = f"{tmp_path}/.pi/agent/skills/{source.name}/{path.relative_to(source).as_posix()}"
            assert files[destination] == path.read_text()
    prefix = tmp_path / ".pi/agent/skills"
    assert str(prefix / "dast-recon-api-mapping/references/cyberagent.md") in files
    assert str(prefix / "dast-surface-api-abuse/references/cyberagent.md") in files
    assert str(prefix / "dast-surface-api-abuse/references/state-and-entitlements.md") in files
    assert not config["runtime_profiles"]["dast-local"].get("skills")

    # Run the route extractor as shipped in the Worker HOME, with a tiny JS bundle.
    extractor = prefix / "dast-recon-api-mapping/scripts/extract_route_map.py"
    extractor.parent.mkdir(parents=True)
    extractor.write_text(files[str(extractor)])
    bundle = tmp_path / "js"
    bundle.mkdir()
    (bundle / "app.js").write_text('const routes={EXPORT:{name:"Export",link:"/reports/export"}};')
    subprocess.run([sys.executable, str(extractor), str(bundle), str(tmp_path)], check=True)
    assert json.loads((tmp_path / "route_map.json").read_text())["EXPORT"]["link"] == "/reports/export"
