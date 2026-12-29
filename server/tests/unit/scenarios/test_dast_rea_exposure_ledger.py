"""Tests for DAST REA static material exposure surfaces, ledger gates, and scripts."""

from __future__ import annotations

import importlib.util
import io
import json
import struct
import tarfile
import zipfile
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    UniqueConstraint,
    create_engine,
    insert,
)

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import (
    coverage_queries,
    history,
    identity,
    queries,
    risk_coverage,
    seed,
    service,
)
from cyber_agent.scenarios.investigation.assets.models import (
    RecordObservations,
    RecordRiskCoverage,
)
from cyber_agent.scenarios.investigation.dast import adapter
from cyber_agent.scenarios.investigation.fgs.context import products_slice

ROOT = Path(__file__).resolve().parents[4]
REA_SCRIPTS = ROOT / "container/dast/skills/dast-recon-artifact-reverse/scripts"


def _load_script(name: str):
    path = REA_SCRIPTS / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"rea_{name}", path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


inventory_mod = _load_script("inventory_materials")
ingest_mod = _load_script("ingest_rea_surfaces")


def _make_run(project_id: str = "p1", step_id: str = "i001"):
    return SimpleNamespace(
        run_id=f"run-{step_id}",
        work_ref=step_id,
        spec=SimpleNamespace(runtime=SimpleNamespace(environment_key=f"env-{project_id}")),
    )


def _make_project(project_id: str = "p1"):
    return SimpleNamespace(
        id=project_id,
        project_type="dast",
        require_capability=lambda name: None,
    )


@pytest.fixture
def dast_store(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.projects,
        t.investigation_projects,
        t.investigation_dast_entries,
        t.investigation_project_scopes,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_asset_relations,
        t.investigation_intent_assets,
        t.investigation_intent_edges,
        t.investigation_intents,
        t.investigation_facts,
        t.investigation_fact_assets,
        t.investigation_fact_observations,
        t.investigation_goals,
        t.investigation_subgoals,
        t.security_findings,
        t.investigation_finding_assets,
        t.investigation_intercept_rules,
    ):
        cols, constraints = [], []
        for col in source.c:
            kind = Integer() if col.name == "pk_id" else col.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            cols.append(Column(col.name, kind, primary_key=col.primary_key, nullable=True))
        for constraint in source.constraints:
            if isinstance(constraint, UniqueConstraint):
                constraints.append(
                    UniqueConstraint(
                        *[c.name for c in constraint.columns], name=constraint.name
                    )
                )
        Table(source.name, metadata, *cols, *constraints)
    metadata.create_all(engine)
    monkeypatch.setattr(repo, "scope", lambda conn, pid, lock=False: (_make_project(pid), {"active_goal_id": "g001"}))
    now = datetime(2026, 11, 30, 12, 0, 0)
    with engine.begin() as conn:
        for pid, entry_host in (("p1", "app.target.test"), ("p2", "app.target.test")):
            conn.execute(
                insert(t.projects).values(
                    id=pid, namespace="default", project_type="dast", title=pid, status="active",
                    created_at=now, updated_at=now,
                )
            )
            conn.execute(
                insert(t.investigation_projects).values(
                    project_id=pid, phase="solving", active_goal_id="g001",
                    asset_realm="dast-shared", asset_revision=0, frontier_revision=0,
                )
            )
            conn.execute(
                insert(t.investigation_dast_entries).values(
                    project_id=pid, entry_url=f"https://{entry_host}", entry_host=entry_host,
                )
            )
            conn.execute(
                insert(t.investigation_goals).values(
                    project_id=pid, id="g001", description="goal", status="active", created_at=now,
                )
            )
            conn.execute(
                insert(t.investigation_intents).values(
                    project_id=pid, id="i001", goal_id="g001", description="step", created_at=now,
                )
            )
        yield conn
    engine.dispose()


def test_static_material_rejects_live_response_and_identity_fields():
    for forbidden in (
        {"status_code": 200},
        {"page_title": "Admin"},
        {"content_length": 128},
        {"resolved_ip": "10.0.0.2"},
        {"actor": "admin"},
        {"account_slot": "A"},
    ):
        with pytest.raises(ValidationError, match="static_material"):
            RecordObservations.model_validate(
                {
                    "observations": [
                        {
                            "client_ref": "m1",
                            "kind": "endpoint",
                            "basis": "static_material",
                            "target": "https://app.target.test/internal/exec",
                            "method": "POST",
                            "summary": "REA static route",
                            **forbidden,
                        }
                    ]
                }
            )


def test_static_material_lifecycle_gates_exclusions_until_live_probe(dast_store):
    project = _make_project("p1")
    run = _make_run("p1", "i001")
    receipt = service.record_observations(
        dast_store,
        project,
        run,
        1,
        {
            "observations": [
                {
                    "client_ref": "m01",
                    "kind": "endpoint",
                    "basis": "static_material",
                    "target": "https://app.target.test/api/v1/devices/{id}/exec",
                    "method": "POST",
                    "route_kind": "declared_template",
                    "parameters": [{"name": "id", "location": "path"}, {"name": "cmd", "location": "body"}],
                    "descriptor": "设备远程命令执行接口",
                    "material_ref": {
                        "path": "/home/user/materials/bin/deviced",
                        "symbol": "main.handleDeviceExec",
                        "evidence_id": "rea_ev_001",
                    },
                    "summary": "REA 从 deviced 路由表恢复的内部命令端点",
                },
                {
                    "client_ref": "m02",
                    "kind": "service",
                    "basis": "static_material",
                    "target": "app.target.test",
                    "port": 50051,
                    "transport": "tcp",
                    "descriptor": "设备控制 gRPC 服务端口",
                    "material_ref": {"path": "/home/user/materials/image.tar", "symbol": "ExposedPorts:50051/tcp"},
                    "summary": "容器镜像声明暴露 gRPC 端口 50051/tcp",
                },
            ]
        },
    )
    ep_id = receipt["items"][0]["asset_id"]
    svc_id = receipt["items"][1]["asset_id"]

    # Both the template endpoint and standalone gRPC service enter the denominator,
    # while the derived 443/tcp service backing web_origin does NOT double-count.
    untested = adapter.untested_target_assets(dast_store, "p1")
    assert any(ep_id in row for row in untested)
    assert any(svc_id in row for row in untested)
    assert not any("443/tcp" in row for row in untested)

    cov = coverage_queries.coverage(dast_store, "p1", risk=True)
    assert cov["material_unprobed_total"] == 2
    slice_view = products_slice(dast_store, "p1", "g001", {"asset_inventory", "asset_intel"})
    assert slice_view["assets"]["material_unprobed_total"] == 2

    material_page = queries.page(dast_store, "p1", coverage_status="material", with_summary=False)
    assert {item["id"] for item in material_page["items"]} == {ep_id, svc_id}
    ep_row = next(item for item in material_page["items"] if item["id"] == ep_id)
    assert ep_row["coverage_basis"]["material"]["material_ref"]["symbol"] == "main.handleDeviceExec"

    # Premature exclusion without a live probe MUST be rejected.
    with pytest.raises(repo.SolvingConflict, match="no probe observation"):
        service.record_exclusions(
            dast_store,
            project,
            run,
            1,
            {
                "exclusions": [
                    {
                        "asset_id": ep_id,
                        "reason_code": "no_attack_surface",
                        "rationale": "仅凭静态猜测排除",
                        "retest_when": "线上开放时",
                    }
                ]
            },
        )

    # History distinguishes material_surface from direct live observations.
    hist = history.history(dast_store, "p1", "g001", ep_id)
    assert hist["evidence_status"]["direct_step_observations"] == 0
    assert hist["evidence_status"]["material_observations"] == 1
    assert hist["items"][0]["source_kind"] == "material_surface"

    # Unprobed static material in p1 does not leak into peer p2 via shared bucket.
    entry_p2 = {"entry_host": "app.target.test"}
    seeded_count, _ = seed.seed_from_shared_bucket(dast_store, "p2", entry_p2)
    p2_page = queries.page(dast_store, "p2")
    assert ep_id not in {item["id"] for item in p2_page["items"]}
    assert svc_id not in {item["id"] for item in p2_page["items"]}
    assert seeded_count >= 0

    # Once live-probed, role upgrades to observed, descriptor & material_ref carry
    # forward, and probe-backed exclusion is permitted.
    service.record_observations(
        dast_store,
        project,
        run,
        1,
        {
            "observations": [
                {
                    "client_ref": "live01",
                    "kind": "endpoint",
                    "basis": "live_probe",
                    "target": "https://app.target.test/api/v1/devices/{id}/exec",
                    "method": "POST",
                    "route_kind": "declared_template",
                    "status_code": 404,
                    "content_length": 19,
                    "summary": "线上网关返回统一 404，内部路由未挂载至公网入口",
                }
            ]
        },
    )
    # Subsequent static_material write never downgrades an observed asset back to material.
    service.record_observations(
        dast_store,
        project,
        run,
        1,
        {
            "observations": [
                {
                    "client_ref": "m01b",
                    "kind": "endpoint",
                    "basis": "static_material",
                    "target": "https://app.target.test/api/v1/devices/{id}/exec",
                    "method": "POST",
                    "route_kind": "declared_template",
                    "summary": "补充参数线索",
                }
            ]
        },
    )
    detail = queries.detail(dast_store, "p1", ep_id)
    assert detail["role"] == "observed"
    latest_attrs = detail["observations"][0]["attributes"]
    assert latest_attrs["descriptor"] == "设备远程命令执行接口"
    assert latest_attrs["material_ref"]["evidence_id"] == "rea_ev_001"
    assert coverage_queries.coverage(dast_store, "p1")["material_unprobed_total"] == 1

    excl = service.record_exclusions(
        dast_store,
        project,
        run,
        1,
        {
            "exclusions": [
                {
                    "asset_id": ep_id,
                    "reason_code": "no_attack_surface",
                    "rationale": "线上实测网关对 /api/v1/devices/* 及 ..; 变体均返回 404",
                    "retest_when": "发现直连后端服务端口或新反代入口时",
                }
            ]
        },
    )
    assert excl["exclusions"][0]["asset_id"] == ep_id
    assert not any(ep_id in row for row in adapter.untested_target_assets(dast_store, "p1"))


def test_new_risk_areas_and_needs_followup_reason_rendering(dast_store):
    project = _make_project("p1")
    run = _make_run("p1", "i001")
    res = service.record_observations(
        dast_store,
        project,
        run,
        1,
        {
            "observations": [
                {
                    "client_ref": "m1",
                    "kind": "endpoint",
                    "basis": "static_material",
                    "target": "https://app.target.test/cgi-bin/ota",
                    "method": "POST",
                    "summary": "OTA 固件校验接口",
                }
            ]
        },
    )
    aid = res["items"][0]["asset_id"]
    service.record_risk_coverage(
        dast_store,
        project,
        run,
        1,
        {
            "entries": [
                {
                    "asset_id": aid,
                    "risk_area": "crypto_weakness",
                    "outcome": "needs_followup",
                    "reason": "REA 发现 verify_sig 使用硬编码 HMAC 密钥，可本地复算签名 (rea_ev_09)",
                },
                {
                    "asset_id": aid,
                    "risk_area": "memory_corruption",
                    "outcome": "needs_followup",
                    "reason": "parse_header 对 version 字段调用 strcpy 未检查长度 (rea_ev_10)",
                },
            ]
        },
    )
    summary = risk_coverage.decide_summary(dast_store, "p1")
    assert "硬编码 HMAC 密钥" in summary
    assert "strcpy" in summary
    report = risk_coverage.report_section(risk_coverage.current(dast_store, "p1"), "complete")
    assert "crypto_weakness：needs_followup 1" in report
    assert "memory_corruption：needs_followup 1" in report


def _tar_bytes(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, content, kind in entries:
            info = tarfile.TarInfo(name)
            if kind == 1:  # symlink
                info.type = tarfile.SYMTYPE
                info.linkname = content.decode()
                tf.addfile(info)
            else:
                info.size = len(content)
                tf.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def test_inventory_materials_unpacks_docker_layers_with_whiteouts_and_fatjar(tmp_path):
    mat = tmp_path / "materials"
    mat.mkdir()
    elf_bytes = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 62) + b"\x00" * 32
    layer1 = _tar_bytes([
        ("etc/nginx/old.conf", b"legacy", 0),
        ("usr/bin/deviced", elf_bytes, 0),
        ("../escape.txt", b"bad", 0),
        ("etc/passwd_link", b"/etc/passwd", 1),
    ])
    layer2 = _tar_bytes([
        ("etc/nginx/.wh.old.conf", b"", 0),
        ("etc/nginx/nginx.conf", b"location /gw/ { proxy_pass http://127.0.0.1:8080/; }", 0),
    ])
    config_json = json.dumps({
        "config": {
            "ExposedPorts": {"8080/tcp": {}, "50051/tcp": {}},
            "Entrypoint": ["/usr/bin/deviced"],
            "Cmd": ["--port=8080"],
            "WorkingDir": "/app",
            "Env": ["APP_ENV=prod", "JWT_SECRET=dont_leak_value"],
        }
    }).encode()
    manifest_json = json.dumps([{
        "Config": "config.json",
        "Layers": ["layer1/layer.tar", "layer2/layer.tar"],
    }]).encode()
    image_tar = mat / "device-image.tar"
    image_tar.write_bytes(_tar_bytes([
        ("manifest.json", manifest_json, 0),
        ("config.json", config_json, 0),
        ("layer1/layer.tar", layer1, 0),
        ("layer2/layer.tar", layer2, 0),
    ]))

    fatjar = mat / "gateway.jar"
    with zipfile.ZipFile(fatjar, "w") as zf:
        zf.writestr("BOOT-INF/classes/application.yml", "server:\n  port: 8080\n")
        zf.writestr("BOOT-INF/classes/com/example/AdminController.class", b"\xca\xfe\xba\xbe")

    extract_dir = tmp_path / "unpacked"
    report = inventory_mod.scan_materials(mat, extract_dir)
    assert report["summary_counts"]["images"] == 1
    assert report["summary_counts"]["binaries"] == 1
    assert report["summary_counts"]["packages"] == 1

    img = report["images"][0]
    assert img["exposed_ports"] == ["50051/tcp", "8080/tcp"]
    assert img["env_keys"] == ["APP_ENV", "JWT_SECRET"]
    assert "dont_leak_value" not in json.dumps(report)

    rootfs = Path(img["extracted_rootfs"])
    assert not (rootfs / "etc/nginx/old.conf").exists()
    assert (rootfs / "etc/nginx/nginx.conf").is_file()
    assert not (rootfs / "etc/passwd_link").exists()
    assert not (tmp_path / "escape.txt").exists()
    assert report["binaries"][0]["arch"] == "x86_64"
    assert any("application.yml" in c for c in report["configs"])


def test_ingest_rea_surfaces_emits_schema_valid_observation_and_risk_batches():
    surfaces = [
        {
            "kind": "endpoint",
            "path": "/v1/devices/:device_id/exec",
            "methods": ["POST", "DELETE"],
            "parameters": [{"name": "cmd", "location": "body"}],
            "descriptor": "设备命令下发与清理接口",
            "material_ref": {
                "path": "/home/user/materials/usr/bin/deviced",
                "symbol": "router.registerDeviceRoutes",
                "evidence_id": "rea_01",
            },
            "risk_leads": [
                {"risk_area": "injection", "reason": "cmd 参数直传 popen 执行"},
                {"risk_area": "crypto_weakness", "reason": "请求签名使用固定密钥 dev_2024"},
            ],
        },
        {
            "kind": "service",
            "port": 50051,
            "transport": "tcp",
            "descriptor": "内部 gRPC 控制面",
            "material_ref": {"path": "/home/user/materials/device-image.tar"},
            "risk_leads": [{"risk_area": "authn", "reason": "gRPC 拦截器默认放行健康与管理方法"}],
        },
        {
            "kind": "endpoint",
            "url": "https://other.corp.example/api/ping",
            "method": "GET",
        },
        {
            "kind": "ipc",
            "path": "/var/run/deviced.sock",
        },
    ]
    out = ingest_mod.ingest_surfaces(
        surfaces,
        scope_hosts=["*.target.test"],
        base_url="https://app.target.test",
        gateway_prefix="/gw",
    )
    assert out["total_in_scope"] == 3  # POST + DELETE template endpoints + 1 service
    assert out["out_of_scope_hosts"] == ["other.corp.example"]
    assert out["unmapped_count"] == 1

    # Every batch must validate against RecordObservations AND normalize cleanly.
    fake_receipts = {"items": []}
    for idx, batch in enumerate(out["batches"]):
        parsed = RecordObservations.model_validate(batch)
        for obs in parsed.observations:
            assert obs.basis == "static_material"
            topo = identity.normalize(obs)
            assert topo.identities
            fake_receipts["items"].append({"client_ref": obs.client_ref, "asset_id": f"a_{obs.client_ref}_{idx}"})

    post_ep = out["batches"][0]["observations"][0]
    assert post_ep["target"] == "https://app.target.test/gw/v1/devices/{device_id}/exec"
    assert post_ep["route_kind"] == "declared_template"
    assert {"name": "device_id", "location": "path"} in post_ep["parameters"]
    assert {"name": "cmd", "location": "body"} in post_ep["parameters"]

    # Supplying receipts generates schema-valid RecordRiskCoverage batches.
    with_risk = ingest_mod.ingest_surfaces(
        surfaces,
        scope_hosts=["*.target.test"],
        base_url="https://app.target.test",
        gateway_prefix="/gw",
        receipts=fake_receipts,
    )
    assert len(with_risk["risk_coverage_batches"]) == 1
    validated_risk = RecordRiskCoverage.model_validate(with_risk["risk_coverage_batches"][0])
    assert len(validated_risk.entries) == 5  # 2 risk areas * 2 methods + 1 on service
    assert {e.risk_area for e in validated_risk.entries} == {"injection", "crypto_weakness", "authn"}


def test_ingest_script_accepts_exactly_the_server_risk_areas():
    # The script runs in the worker and cannot import the server's models, so it
    # keeps its own list; it must match what record_risk_coverage accepts.
    from cyber_agent.scenarios.investigation.assets.models import RISK_AREAS

    assert set(ingest_mod.VALID_RISK_AREAS) == set(RISK_AREAS)
