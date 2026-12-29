"""DAST knowledge resources are discoverable through the selected runtime."""

import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from cyber_agent.scenarios.investigation.dast.adapter import DastBinding

SERVER_ROOT = Path(__file__).resolve().parents[3]
ROOT = SERVER_ROOT.parent
SKILLS = ROOT / "container/dast/skills"
NAMES = {
    "dast-recon-api-mapping",
    "dast-recon-frontend-audit",
    "dast-recon-artifact-reverse",
    "dast-recon-scanner-cli",
    "dast-surface-api-abuse",
    "dast-surface-http-boundary",
    "dast-surface-component-exposure",
    "dast-inject-sql-query",
    "dast-inject-expression-eval",
    "dast-inject-template-ssti",
    "dast-app-browser-context",
    "dast-app-file-storage",
    "dast-ops-intel-public",
    "dast-ops-mail-inbox",
    "dast-ops-finding-gate",
}


def test_catalog_has_distinct_names_and_resolvable_references():
    assert {p.name for p in SKILLS.iterdir() if p.is_dir()} == NAMES
    for name in NAMES:
        manifest = SKILLS / name / "SKILL.md"
        metadata = yaml.safe_load(manifest.read_text().split("---", 2)[1])
        assert metadata["name"] == name and metadata["description"]
        for source in manifest.parent.rglob("*.md"):
            for target in re.findall(r"\[[^\]]*\]\(([^)]+)\)", source.read_text()):
                if "://" in target or target.startswith("#"):
                    continue
                path = (source.parent / target.split("#")[0]).resolve()
                assert path.is_relative_to(SKILLS) and path.is_file(), (source, target)


def _expand_env_defaults(value: str) -> str:
    return re.sub(r"\$\{[A-Z0-9_]+:-([^}]*)\}", r"\1", value)


@pytest.mark.parametrize("phase", ["decide", "execute", "execute_conclude"])
def test_pinned_dast_runtime_selects_all_knowledge_for_each_phase(phase):
    state = {"runtime_spec_json": {
        "kind": "docker", "profile": "dast-project-browser",
        "environment_key": "cyber-agent/proj_skills",
    }}
    runtime = DastBinding().run_options(
        None, SimpleNamespace(id="proj_skills"), state, phase, None
    )["runtime"]
    config = yaml.safe_load((ROOT / "deploy/local/dispatcher.yaml").read_text())
    selected = [
        _expand_env_defaults(path)
        for path in config["runtime_profiles"][runtime.profile]["skills"]
    ]
    assert {Path(path).name for path in selected} == NAMES
    assert all(path.startswith("/etc/agent-dispatcher/dast-skills/") for path in selected)
    for name, profile in config["runtime_profiles"].items():
        if profile == config["runtime_profiles"][runtime.profile]:
            continue  # The profile itself or a legacy name for it.
        assert not any("/dast-skills/" in path for path in profile.get("skills", []))
    compose = yaml.safe_load((ROOT / "deploy/local/compose.yaml").read_text())
    assert "../../container/dast/skills:/etc/agent-dispatcher/dast-skills:ro" in (
        compose["services"]["dispatcher"]["volumes"]
    )


def _markdown_trees():
    return {name: {p: p.read_text() for p in (SKILLS / name).rglob("*.md")} for name in NAMES}


def _headings(tree):
    return {
        line.lstrip("#").strip()
        for text in tree.values()
        for line in text.splitlines()
        if line.startswith("#")
    }


PROSE_ANCHOR = re.compile(
    r"(?:见|使用)\s+(dast-[a-z-]+)\s*(?:的)?\s*"
    r"([\u4e00-\u9fff][\u4e00-\u9fffA-Za-z/·]{0,23}?)(?=[，。；）、：]|$)"
)


def test_prose_cross_skill_anchors_resolve_to_real_headings():
    """散文式交叉引用（见/使用 dast-x 的某节）必须命中目标技能的实际标题。"""
    trees = _markdown_trees()
    for source in sorted(SKILLS.rglob("*.md")):
        for line_no, line in enumerate(source.read_text().splitlines(), 1):
            for target, anchor in PROSE_ANCHOR.findall(line):
                assert target in NAMES, (source, line_no, target)
                assert anchor in _headings(trees[target]), (source, line_no, target, anchor)


PROMPTS = SERVER_ROOT / "cyber_agent/scenarios/investigation/dast/prompts"
GATE_PHASES = ("AGENTS.md", "execute.md", "execute_conclude.md")


def test_prompt_skill_mentions_resolve():
    for prompt in sorted(PROMPTS.glob("*.md")):
        for name in re.findall(r"dast-([a-z-]+)", prompt.read_text()):
            assert f"dast-{name}" in NAMES, (prompt, name)


def test_finding_quality_gate_contract_with_prompts():
    """Prompts 引用的判定义务必须在 dast-ops-finding-gate 技能树中真实存在。"""
    tree = _markdown_trees()["dast-ops-finding-gate"]
    headings = _headings(tree)
    body = "\n".join(tree.values())
    for phase in GATE_PHASES:
        text = (PROMPTS / phase).read_text()
        # 交付门在所有阶段都是强制的，不允许回到“按需读取”。
        assert "按需读取 dast-ops-finding-gate" not in text, phase
        assert "dast-ops-finding-gate" not in text or "必读" in text, phase
    execute = (PROMPTS / "execute.md").read_text()
    # execute 要求的量级口径必须是技能树里的真实标题与方法。
    assert "数据泄露量级与证据口径" in execute
    assert "数据泄露量级与证据口径" in headings
    for term in ("去重", "上限", "未验证"):
        assert term in body, term
    # API 验证补充中的匿名判定指向这一节。
    assert "结论门槛" in headings


def test_skill_bodies_have_no_external_upstream_links():
    """上游出处统一记录在 NOTICE.md；SKILL.md 正文不再携带外链。"""
    notice = (SKILLS / "NOTICE.md").read_text()
    for name in NAMES:
        text = (SKILLS / name / "SKILL.md").read_text()
        assert "方法参考" not in text, name
        for link in re.findall(r"\]\((https?://[^)]+)\)", text):
            assert link in notice, (name, link)
