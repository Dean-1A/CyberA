"""Submission profiles survive read/write phases and durable snapshots."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from cyber_agent.api.routes import reports
from cyber_agent.reports import agent_report
from cyber_agent.reports.profile_sync import import_asset_catalog, import_type_catalog
from cyber_agent.reports.profile_sync import main as sync_profile
from cyber_agent.reports.profiles import (
    AssetSource,
    ReportProfile,
    TypeSource,
    list_profiles,
    load_profile,
    validate_submission,
)

FIXTURES_DIR = Path(__file__).parents[1] / "fixtures/src"


def example_src_profile():
    base = ReportProfile(
        id="example-src",
        name="示例 SRC",
        version="2026-11-03-v1",
        require_poc=True,
        format="src",
        submission_url="https://src.example.test/submitBug",
        reviewed_on="2026-11-02",
        sources=[
            "https://src.example.test/submitBug",
            "https://src.example.test/reward",
        ],
        fields=load_profile("src-generic").fields,
        rules=["规则是人工核对的快照，范围及等级以提交时官方公告为准。"],
        attachment_formats=["zip", "doc", "docx"],
        attachment_max_mb=30,
        asset_source=AssetSource(
            url="https://src.example.test/reward",
            start_marker="SRC漏洞（常规漏洞提交）测试范围",
            end_marker="提交漏洞",
            tiers=["一般资产", "重要资产", "核心资产"],
        ),
        type_source=TypeSource(
            url="https://src.example.test/submitBug",
            field_label="漏洞类型",
        ),
    )
    scope_text = (FIXTURES_DIR / "example-src-scope.txt").read_text(encoding="utf-8")
    types_text = (FIXTURES_DIR / "example-src-types.json").read_text(encoding="utf-8")
    with_assets = import_asset_catalog(
        base, scope_text, source_url=base.asset_source.url, captured_on="2026-11-02"
    )
    return import_type_catalog(
        with_assets,
        types_text,
        source_url=base.type_source.url,
        captured_on="2026-11-02",
    )


def submission(profile, number=1):
    body = f"## 提交报告 {number}：地址接口身份仿冒\n"
    for field in profile.fields:
        body += f"### {field.label}\n已存请求与响应证实本接口可在无凭证时读取测试账户地址；仅覆盖已测账户与接口。\n"
    return body + "### 证据与提交状态\nf005 已读，来源为客户端生产配置。截图未归档，提交人人工复现尚无记录，须补齐后提交。\n"


def test_builtin_profiles_and_packaged_resources(monkeypatch):
    monkeypatch.delenv("CYBER_AGENT_REPORT_PROFILES_DIR", raising=False)
    assert {p.id for p in list_profiles()} == {"src-generic", "project-summary"}
    profile = load_profile("src-generic")
    assert profile.require_poc is True
    assert agent_report.validate_report("# SRC 漏洞提交材料\n" + submission(profile), profile)


def test_scope_import_keeps_every_candidate_and_its_official_tier():
    profile = example_src_profile()
    text = (FIXTURES_DIR / "example-src-scope.txt").read_text(encoding="utf-8")
    updated = import_asset_catalog(profile, text, source_url=profile.asset_source.url, captured_on="2026-11-02")
    assets = {a.label: a.tier for a in updated.asset_catalog.assets}
    assert len(assets) == 15
    assert assets["示例核心APP"] == "核心资产"
    assert assets["示例云小程序"] == "一般资产"
    assert assets["Example Portal 商城小程序"] == "重要资产"
    assert assets["https://chat.example.test"] == "重要资产"
    assert assets == {a.label: a.tier for a in profile.asset_catalog.assets}
    for broken in [text.replace("核心资产：", "其他资产："), text.replace("提交漏洞", ""), "访问验证"]:
        with pytest.raises(ValueError):
            import_asset_catalog(profile, broken, source_url=profile.asset_source.url, captured_on="2026-11-02")


def test_type_import_preserves_complete_paths_and_duplicate_labels():
    profile = example_src_profile()
    text = (FIXTURES_DIR / "example-src-types.json").read_text(encoding="utf-8")
    updated = import_type_catalog(profile, text, source_url=profile.type_source.url, captured_on="2026-11-02")
    options = updated.type_catalog.options
    assert len(options) == 16
    assert {option.path[0] for option in options} == {"Web漏洞", "APP类", "IoT及云端"}
    assert ["Web漏洞", "权限控制缺失", "其他权限控制缺失"] in [o.path for o in options]
    duplicates = [o for o in options if o.path == ["IoT及云端", "通过其他非预期方式实现设备控制或影响"]]
    assert [o.occurrence for o in duplicates] == [1, 2]
    assert all(o.platform_id is None for o in duplicates)
    assert options == profile.type_catalog.options


def test_incomplete_or_invalid_type_extraction_does_not_replace_catalog():
    profile = example_src_profile()
    samples = [
        {"complete": False, "options": [{"path": ["Web漏洞"]}]},
        {"complete": True, "options": []},
        {"complete": True, "options": [{"path": [""]}]},
        {"complete": True, "options": [{"path": ["APP类"]}, {"path": ["APP类"]}]},
    ]
    for sample in samples:
        with pytest.raises(ValueError):
            import_type_catalog(profile, json.dumps(sample), source_url=profile.type_source.url, captured_on="2026-11-02")
    with pytest.raises(ValueError, match="source"):
        import_type_catalog(profile, "{}", source_url="https://other.example.test/", captured_on="2026-11-02")
    assert len(profile.type_catalog.options) == 16


def test_each_submission_must_have_its_own_required_fields():
    profile = load_profile("src-generic")
    second = submission(profile, 2).replace("### 复现步骤", "### 未知字段")
    with pytest.raises(ValueError, match="required fields"):
        validate_submission("# SRC 漏洞提交材料\n" + submission(profile) + second, profile)
    # A fabricated heading in an evidence code block cannot fill the gap.
    with pytest.raises(ValueError):
        validate_submission(second + "```http\n### 复现步骤\n```\n", profile)
    agent_report.validate_report("# SRC 漏洞提交材料\n## 待补材料\n" + "仅有理论风险，尚无实际请求响应与复现截图。\n" * 12, profile)


def test_empty_fields_and_shorter_nested_fences_cannot_fake_headings():
    profile = load_profile("src-generic")
    text = submission(profile)
    empty = text.replace("### 复现步骤\n已存请求与响应证实本接口可在无凭证时读取测试账户地址；仅覆盖已测账户与接口。", "### 复现步骤\n")
    with pytest.raises(ValueError, match="empty required"):
        validate_submission(empty, profile)
    missing = text.replace("### 复现步骤", "### 未知字段")
    with pytest.raises(ValueError, match="required fields"):
        validate_submission(missing + "````markdown\n```\n### 复现步骤\n伪造正文\n````\n", profile)
    coded = empty.replace("### 复现步骤\n", "### 复现步骤\n```http\nGET / HTTP/1.1\n```\n")
    validate_submission(coded, profile)


def test_sequential_cli_imports_preserve_operator_changes_and_other_catalog(tmp_path):
    profile = example_src_profile()
    data = profile.model_dump(mode="json")
    data["name"] = "本地维护的SRC规范"
    data["asset_catalog"]["assets"][0]["label"] = "本地新增资产"
    data["asset_catalog"]["assets"][0]["source_text"] = "本地新增资产"
    output = tmp_path / "example-src.json"
    output.write_text(json.dumps(data), encoding="utf-8")
    types = FIXTURES_DIR / "example-src-types.json"
    sync_profile(["--profile", "example-src", "--kind", "types", "--text", str(types),
                  "--source-url", profile.type_source.url, "--captured-on", "2026-11-02", "--output", str(output)])
    updated = json.loads(output.read_text(encoding="utf-8"))
    assert updated["name"] == "本地维护的SRC规范"
    assert updated["asset_catalog"]["assets"][0]["label"] == "本地新增资产"
    assert len(updated["type_catalog"]["options"]) == 16
    before = output.read_bytes()
    types = tmp_path / "incomplete.json"
    types.write_text('{"complete":false,"options":[]}', encoding="utf-8")
    with pytest.raises(ValueError):
        sync_profile(["--profile", "example-src", "--kind", "types", "--text", str(types),
                      "--source-url", profile.type_source.url, "--captured-on", "2026-11-02", "--output", str(output)])
    assert output.read_bytes() == before
    assert not list(tmp_path.glob("*.tmp"))


def test_custom_profile_override_is_validated_and_snapshot_is_stable(monkeypatch, tmp_path):
    monkeypatch.setenv("CYBER_AGENT_REPORT_PROFILES_DIR", str(tmp_path))
    path = tmp_path / "src-generic.json"
    data = load_profile("src-generic").model_dump()
    data["name"] = "本地自定义规范"
    path.write_text(json.dumps(data), encoding="utf-8")
    snapshot = load_profile("src-generic")
    data["fields"].append(data["fields"][0])
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_profile("src-generic")
    assert snapshot.name == "本地自定义规范"
    with pytest.raises(ValueError):
        load_profile("../src-generic")


def test_unknown_profile_rejected_before_generation(monkeypatch):
    monkeypatch.setattr(reports, "authorize", lambda *_, **__: "default")
    calls = []
    monkeypatch.setattr(reports.pi_report, "start_report", lambda *a, **kw: calls.append(kw))
    container = SimpleNamespace(coordinator=SimpleNamespace(client=None))
    with pytest.raises(HTTPException) as error:
        reports.create_report_run("p", reports.ReportRequest(model_id="m", profile_id="missing"), container)
    assert error.value.status_code == 422
    assert not calls
