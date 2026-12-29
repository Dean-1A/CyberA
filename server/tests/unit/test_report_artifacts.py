import hashlib
import io
import json
import zipfile
from unittest.mock import Mock

import pytest

from cyber_agent.reports import artifacts, storage

PROJECT = "proj_artifact"
RUN = PROJECT + "/report/" + "a" * 32


def test_exact_attachment_bytes_survive_retry_and_are_downloaded_in_zip(tmp_path):
    body = b'Authorization: original-token\r\npassword=original-password\r\n'
    item = artifacts.save_artifact(PROJECT, RUN, "repro.py", body, source="original workspace", data_dir=tmp_path)
    assert artifacts.save_artifact(PROJECT, RUN, "repro.py", body, data_dir=tmp_path) == item
    assert item["sha256"] == hashlib.sha256(body).hexdigest()
    saved = storage.save_report(PROJECT, "# Report\n## Finding\nOriginal evidence\n", "m", generation_id="a" * 32, data_dir=tmp_path)
    with zipfile.ZipFile(io.BytesIO(artifacts.report_bundle(PROJECT, saved, data_dir=tmp_path))) as archive:
        assert archive.testzip() is None
        assert archive.read("poc/repro.py") == body
        assert archive.read("report.md").decode() == saved["markdown"]
        assert json.loads(archive.read("manifest.json"))["artifacts"][0]["source"] == "original workspace"
    with pytest.raises(ValueError, match="different content"):
        artifacts.save_artifact(PROJECT, RUN, "repro.py", b"changed", data_dir=tmp_path)


@pytest.mark.parametrize("name", ["../poc.py", "/etc/passwd", "a/b", "a\\b", ".", "..", "", "a\x00b", "C:proof.py"])
def test_attachment_name_cannot_escape_project(tmp_path, name):
    with pytest.raises(ValueError):
        artifacts.save_artifact(PROJECT, RUN, name, b"x", data_dir=tmp_path)


def test_attachment_namespace_run_scope_and_corruption_are_enforced(tmp_path):
    artifacts.save_artifact(PROJECT, RUN, "proof.txt", b"original", data_dir=tmp_path)
    assert artifacts.list_artifacts(PROJECT, RUN, namespace="foreign", data_dir=tmp_path) == []
    with pytest.raises(ValueError):
        artifacts.read_artifact("proj_other", RUN, "proof.txt", data_dir=tmp_path)
    _, path = artifacts._directory(PROJECT, RUN, "default", tmp_path)
    (path / artifacts._name("proof.txt") / "content").write_bytes(b"tampered")
    with pytest.raises(storage.CorruptReport):
        artifacts.read_artifact(PROJECT, RUN, "proof.txt", data_dir=tmp_path)


def test_partial_attachment_publication_is_not_exposed(tmp_path, monkeypatch):
    rename = artifacts.os.rename
    monkeypatch.setattr(artifacts.os, "rename", Mock(side_effect=OSError("interrupted")))
    with pytest.raises(OSError):
        artifacts.save_artifact(PROJECT, RUN, "proof.txt", b"original", data_dir=tmp_path)
    assert artifacts.list_artifacts(PROJECT, RUN, data_dir=tmp_path) == []
    _, path = artifacts._directory(PROJECT, RUN, "default", tmp_path)
    assert not list(path.glob(".pending-*"))
    monkeypatch.setattr(artifacts.os, "rename", rename)
    artifacts.save_artifact(PROJECT, RUN, "proof.txt", b"original", data_dir=tmp_path)
    assert artifacts.read_artifact(PROJECT, RUN, "proof.txt", data_dir=tmp_path)[1] == b"original"


def test_src_bundle_keeps_each_poc_with_its_report_and_excludes_gaps(tmp_path):
    markdown = "# SRC 漏洞提交材料\nShared context\n\n## 提交报告 1：First\nOne\n```http\n## 提交报告 9：response body\n```\n## 提交报告 2：Second\nTwo\n\n## 待补材料\nPending evidence\n"
    artifacts.save_artifact(PROJECT, RUN, "first.py", b"first", submissions=[1], data_dir=tmp_path)
    artifacts.save_artifact(PROJECT, RUN, "second.py", b"second", submissions=[2], data_dir=tmp_path)
    artifacts.save_artifact(PROJECT, RUN, "helper.py", b"shared dependency", submissions=[1, 2], data_dir=tmp_path)
    saved = storage.save_report(PROJECT, markdown, "m", profile={"format": "src"}, generation_id="a" * 32, data_dir=tmp_path)
    with zipfile.ZipFile(io.BytesIO(artifacts.report_bundle(PROJECT, saved, data_dir=tmp_path))) as archive:
        first = archive.read("reports/01/report.md").decode()
        second = archive.read("reports/02/report.md").decode()
        assert "First" in first and "Second" not in first
        assert "Shared context" in second and "Pending evidence" not in second
        assert "Pending evidence" in archive.read("report.md").decode()
        assert archive.read("reports/01/poc/first.py") == b"first"
        assert archive.read("reports/02/poc/second.py") == b"second"
        assert archive.read("reports/01/poc/helper.py") == archive.read("reports/02/poc/helper.py")
        assert "reports/01/poc/second.py" not in archive.namelist()
        assert "reports/09/report.md" not in archive.namelist()


def test_bundle_without_poc_explains_the_gap(tmp_path):
    saved = storage.save_report(PROJECT, "# Report\n## 待补材料\nMissing evidence\n", "m", data_dir=tmp_path)
    with zipfile.ZipFile(io.BytesIO(artifacts.report_bundle(PROJECT, saved, data_dir=tmp_path))) as archive:
        assert "尚未归档" in archive.read("README.md").decode()


def test_project_bundle_preserves_saved_markdown_without_new_src_validation(tmp_path):
    markdown = "# Project report\n## Evidence\nHistorical content\n```python\nprint('unfinished fence')\n"
    saved = storage.save_report(PROJECT, markdown, "m", profile={"format": "project"}, data_dir=tmp_path)
    with zipfile.ZipFile(io.BytesIO(artifacts.report_bundle(PROJECT, saved, data_dir=tmp_path))) as archive:
        assert archive.read("report.md").decode() == markdown


def test_historical_v1_download_is_byte_identical_after_live_traffic_mutates_and_v2_publishes(tmp_path):
    # Live traffic directory simulating mutable live traffic storage
    live_traffic_dir = tmp_path / "traffic-evidence" / PROJECT
    live_traffic_dir.mkdir(parents=True)
    live_req_path = live_traffic_dir / "req.http"
    live_req_path.write_bytes(b"GET /api/v1/orders/1 HTTP/1.1\r\nHost: target.local\r\n\r\n")

    # Publish & freeze V1
    v1 = storage.save_report(
        PROJECT,
        "# Report V1\n## Finding 1\nV1 confirmed unauthorized order access.\n",
        "model-v1",
        outcome_version=1,
        root=tmp_path,
    )
    artifacts.freeze_report_manifest(
        PROJECT,
        v1["revision"],
        outcome_version=1,
        artifact_files=[("poc/v1_repro.py", b"print('v1 repro')\n")],
        traffic_files=[("evidence/1/1/request.http", live_req_path.read_bytes())],
        root=tmp_path,
    )

    first_v1_internal = artifacts.export_frozen_bundle(
        PROJECT,
        revision=v1["revision"],
        delivery_mode="internal_audit",
        root=tmp_path,
    )
    first_v1_external = artifacts.export_frozen_bundle(
        PROJECT,
        revision=v1["revision"],
        root=tmp_path,
    )

    # Mutate live traffic and publish & freeze V2
    live_req_path.write_bytes(b"GET /api/v2/admin/users HTTP/1.1\r\nHost: target.local\r\n\r\n")
    v2 = storage.save_report(
        PROJECT,
        "# Report V2\n## Finding 2\nV2 new admin exposure.\n",
        "model-v2",
        outcome_version=2,
        root=tmp_path,
    )
    artifacts.freeze_report_manifest(
        PROJECT,
        v2["revision"],
        outcome_version=2,
        artifact_files=[("poc/v2_repro.py", b"print('v2 repro')\n")],
        traffic_files=[("evidence/2/1/request.http", live_req_path.read_bytes())],
        root=tmp_path,
    )

    # Re-download V1 after live traffic changed and V2 became latest
    second_v1_internal = artifacts.export_frozen_bundle(
        PROJECT,
        revision=v1["revision"],
        delivery_mode="internal_audit",
        root=tmp_path,
    )
    second_v1_external = artifacts.export_frozen_bundle(
        PROJECT,
        revision=v1["revision"],
        root=tmp_path,
    )

    # Byte-for-byte identical ZIP bytes and SHA-256 manifests!
    assert second_v1_internal == first_v1_internal
    assert second_v1_external == first_v1_external
    assert hashlib.sha256(second_v1_internal).hexdigest() == hashlib.sha256(first_v1_internal).hexdigest()

    with zipfile.ZipFile(io.BytesIO(second_v1_internal)) as z1:
        assert z1.read("evidence/1/1/request.http") == b"GET /api/v1/orders/1 HTTP/1.1\r\nHost: target.local\r\n\r\n"
        assert "evidence/2/1/request.http" not in z1.namelist()
        manifest = json.loads(z1.read("manifest.json"))
        assert manifest["report_revision"] == v1["revision"]
        assert manifest["outcome_version"] == 1

    # Default (revision=None) downloads latest V2
    v2_zip = artifacts.export_frozen_bundle(PROJECT, delivery_mode="internal_audit", root=tmp_path)
    with zipfile.ZipFile(io.BytesIO(v2_zip)) as z2:
        assert z2.read("evidence/2/1/request.http") == b"GET /api/v2/admin/users HTTP/1.1\r\nHost: target.local\r\n\r\n"
        assert json.loads(z2.read("manifest.json"))["outcome_version"] == 2


def test_tampered_or_missing_frozen_files_raise_manifest_integrity_error_without_fallback(tmp_path):
    # Case 1: Saved report without frozen manifest raises ManifestIntegrityError (no live fallback!)
    unfrozen = storage.save_report(PROJECT, "# Unfrozen\nBody", "m", root=tmp_path)
    with pytest.raises(artifacts.ManifestIntegrityError, match="manifest is missing"):
        artifacts.export_frozen_bundle(PROJECT, revision=unfrozen["revision"], root=tmp_path)

    # Case 2: Tampered frozen traffic file
    saved = storage.save_report(PROJECT, "# Frozen\nFinding 1", "m", outcome_version=1, root=tmp_path)
    artifacts.freeze_report_manifest(
        PROJECT,
        saved["revision"],
        outcome_version=1,
        artifact_files=[("poc/repro.py", b"print('ok')\n")],
        traffic_files=[("evidence/1/1/request.http", b"GET /ok HTTP/1.1\r\n\r\n")],
        root=tmp_path,
    )
    rev_dir = storage._directory(PROJECT, "default", tmp_path) / saved["revision"]
    target_file = rev_dir / "frozen_bundle" / "evidence/1/1/request.http"
    target_file.write_bytes(b"GET /tampered HTTP/1.1\r\n\r\n")
    with pytest.raises(artifacts.ManifestIntegrityError) as exc_info:
        artifacts.export_frozen_bundle(PROJECT, revision=saved["revision"], root=tmp_path)
    assert isinstance(exc_info.value, storage.CorruptReport)
    assert isinstance(exc_info.value, RuntimeError)

    # Restore file, then test injected extra unlisted file detection
    target_file.write_bytes(b"GET /ok HTTP/1.1\r\n\r\n")
    injected = rev_dir / "frozen_bundle" / "evidence/1/1/injected.http"
    injected.write_bytes(b"injected")
    with pytest.raises(artifacts.ManifestIntegrityError, match="do not match manifest"):
        artifacts.export_frozen_bundle(PROJECT, revision=saved["revision"], root=tmp_path)
    injected.unlink()

    # Delete frozen file -> raises ManifestIntegrityError
    target_file.unlink()
    with pytest.raises(artifacts.ManifestIntegrityError, match="missing"):
        artifacts.export_frozen_bundle(PROJECT, revision=saved["revision"], root=tmp_path)


def test_external_delivery_default_redacts_all_sensitive_markers_vs_internal_audit(tmp_path):
    jwt_sample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhY2NvdW50X2EiLCJyb2xlIjoiYWRtaW4ifQ.sig123456789"
    report_md = (
        "# Vulnerability Report\n"
        "## Repro Command\n"
        f'curl -H "Authorization: Bearer super-secret-bearer-token" '
        f'-H "Cookie: session=abc987; csrftoken=xyz" '
        f'-H "X-Api-Key: sk-live-999999" '
        f'-H "X-CyberAgent-Identity: acct-a-v4" '
        f'"https://target.example/api?password=MySecretPass123&secret=topsecretval"\n'
        f"Observed JWT: {jwt_sample}\n"
        "Internal account marker: cyberagent_acct_a_tok_98765\n"
        "Standalone Bearer token_standalone_777\n"
    )
    raw_http = (
        b"POST /api/login HTTP/1.1\r\n"
        b"Host: target.example\r\n"
        b"Authorization: Bearer raw-http-bearer-999\r\n"
        b"Cookie: sid=live_cookie_value_123\r\n"
        b"X-Api-Key: raw-api-key-555\r\n"
        b"X-CyberAgent-Identity: account_a:version_2\r\n"
        b"\r\n"
        b'{"username": "alice", "password": "plain_json_password", "client_secret": "s3cr3t_val", "test_account_token": "acct_tok_55"}\n'
    )
    png_stub = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\x00"

    saved = storage.save_report(PROJECT, report_md, "m1", outcome_version=1, root=tmp_path)
    artifacts.freeze_report_manifest(
        PROJECT,
        saved["revision"],
        outcome_version=1,
        artifact_files=[("poc/screenshot.png", png_stub)],
        traffic_files=[("evidence/1/1/request.http", raw_http)],
        root=tmp_path,
    )

    # Default delivery_mode MUST be external_delivery
    ext_bytes = artifacts.export_frozen_bundle(PROJECT, revision=saved["revision"], root=tmp_path)
    with zipfile.ZipFile(io.BytesIO(ext_bytes)) as ext_zip:
        ext_manifest = json.loads(ext_zip.read("manifest.json"))
        assert ext_manifest["delivery_mode"] == "external_delivery"
        assert ext_manifest["redacted"] is True
        assert "bundle_manifest.json" not in ext_zip.namelist()

        ext_report = ext_zip.read("report.md").decode("utf-8")
        ext_http = ext_zip.read("evidence/1/1/request.http").decode("utf-8")
        combined = ext_report + "\n" + ext_http

        # Zero leakage of any sensitive token/header/secret/internal marker
        for forbidden in (
            "super-secret-bearer-token",
            "session=abc987",
            "sk-live-999999",
            "X-CyberAgent-Identity",
            "x-cyberagent-identity",
            "acct-a-v4",
            "MySecretPass123",
            "topsecretval",
            jwt_sample,
            "cyberagent_acct_a_tok_98765",
            "token_standalone_777",
            "raw-http-bearer-999",
            "live_cookie_value_123",
            "raw-api-key-555",
            "account_a:version_2",
            "plain_json_password",
            "s3cr3t_val",
            "acct_tok_55",
        ):
            assert forbidden not in combined, f"leaked sensitive marker: {forbidden}"

        # Non-sensitive content & binary PNG preserved
        assert "# Vulnerability Report" in ext_report
        assert "POST /api/login HTTP/1.1" in ext_http
        assert ext_zip.read("poc/screenshot.png") == png_stub
        # JSON payload in body remains valid JSON after redaction
        body_json = json.loads(ext_http.split("\r\n\r\n", 1)[1])
        assert body_json["username"] == "alice"
        assert body_json["password"] == "[REDACTED]"
        assert body_json["client_secret"] == "[REDACTED]"
        assert body_json["test_account_token"] == "[REDACTED]"

    # internal_audit preserves verbatim verified evidence and bundle_manifest.json
    int_bytes = artifacts.export_frozen_bundle(
        PROJECT,
        revision=saved["revision"],
        delivery_mode="internal_audit",
        root=tmp_path,
    )
    with zipfile.ZipFile(io.BytesIO(int_bytes)) as int_zip:
        int_manifest = json.loads(int_zip.read("manifest.json"))
        assert int_manifest["delivery_mode"] == "internal_audit"
        assert int_manifest["redacted"] is False
        assert int_zip.read("report.md").decode("utf-8") == report_md
        assert int_zip.read("evidence/1/1/request.http") == raw_http
        assert "bundle_manifest.json" in int_zip.namelist()


def test_post_redaction_assertion_rejects_residual_sensitive_markers(tmp_path):
    for leaky_sample in (
        "Authorization: [REDACTED] extra-leaked-token",
        "X-CyberAgent-Identity: acct-a",
        "Bearer unredacted_token_123",
        "password=still_plain",
        "password=[REDACTED]leaked",
        "-----BEGIN RSA PRIVATE KEY-----",
    ):
        with pytest.raises(artifacts.RedactionLeakageError):
            artifacts.assert_no_sensitive_leakage(leaky_sample, context="unit-test")

    # Binary blob with embedded internal header raises RedactionLeakageError on external_delivery
    saved = storage.save_report(PROJECT, "# Binary Test\nBody", "m1", outcome_version=1, root=tmp_path)
    artifacts.freeze_report_manifest(
        PROJECT,
        saved["revision"],
        outcome_version=1,
        artifact_files=[("poc/dump.bin", b"\xff\xfeX-CyberAgent-Identity: secret\x00")],
        traffic_files=[],
        root=tmp_path,
    )
    with pytest.raises(artifacts.RedactionLeakageError):
        artifacts.export_frozen_bundle(PROJECT, revision=saved["revision"], root=tmp_path)

    with pytest.raises(ValueError, match="unsupported delivery_mode"):
        artifacts.export_frozen_bundle(PROJECT, revision=saved["revision"], delivery_mode="invalid", root=tmp_path)


def test_external_delivery_allows_chinese_and_english_prose_and_placeholders(tmp_path):
    prose_report = (
        "# 安全评估报告\n"
        "## 认证与会话分析\n"
        "接口要求客户端携带 Bearer 令牌访问订单详情，但未校验资源归属。\n"
        "系统采用 Bearer 认证机制，文档示例使用 Authorization: Bearer <token>、"
        "Bearer {jwt} 与 Bearer (JWT) 占位符。\n"
        "Missing Authorization: any user can read orders across tenants.\n"
        "Cookie: HttpOnly 属性缺失\n"
        "Set-Cookie: 缺少 Secure 和 HttpOnly 属性\n"
        "重置用户 password: 攻击者可直接覆盖任意账号密码。\n"
        "## 实测请求\n"
        "```http\n"
        "GET /api/orders/1 HTTP/1.1\n"
        "Host: target.example\n"
        "Cookie: sid=abc\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456\n"
        "X-Api-Key: sk-live-987654\n"
        "```\n"
        "测试参数：password=secret123\n"
    )
    saved = storage.save_report(
        PROJECT,
        prose_report,
        "m1",
        outcome_version=1,
        artifact_files=[],
        traffic_files=[],
        root=tmp_path,
    )
    bundle = artifacts.export_frozen_bundle(
        PROJECT,
        revision=saved["revision"],
        delivery_mode="external_delivery",
        root=tmp_path,
    )
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        exported = archive.read("report.md").decode("utf-8")

    # Normal Chinese/English prose and placeholders are preserved intact
    for expected in (
        "携带 Bearer 令牌访问订单详情",
        "Bearer 认证机制",
        "Authorization: Bearer <token>",
        "Bearer {jwt}",
        "Bearer (JWT)",
        "Missing Authorization: any user can read orders across tenants.",
        "Cookie: HttpOnly 属性缺失",
        "Set-Cookie: 缺少 Secure 和 HttpOnly 属性",
        "重置用户 password: 攻击者可直接覆盖任意账号密码。",
    ):
        assert expected in exported

    # Real secrets in the same report are strictly redacted
    for forbidden in (
        "sid=abc",
        "eyJhbGciOiJIUzI1NiJ9",
        "sk-live-987654",
        "secret123",
    ):
        assert forbidden not in exported
    assert "Cookie: [REDACTED]" in exported
    assert "Authorization: [REDACTED]" in exported
    assert "X-Api-Key: [REDACTED]" in exported
    assert "password=[REDACTED]" in exported


def test_external_delivery_handles_binary_http_responses_and_requests_without_crashing(tmp_path):
    png_body = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\x00\x80binary-png-payload"
    gzip_body = b"\x1f\x8b\x08\x00\xff\xfe\x00\x99gzip-binary-body"
    binary_request_http = (
        b"POST /api/upload HTTP/1.1\r\n"
        b"Host: target.example\r\n"
        b"Authorization: Bearer secret-binary-req-token-123\r\n"
        b"Cookie: sid=binary_req_cookie\r\n"
        b"X-CyberAgent-Identity: acct-a-v1\r\n"
        b"\r\n"
        + png_body
    )
    # Match traffic_evidence.raw_http format (head + "\n" + binary body -> \r\n\n separator)
    binary_response_http = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/gzip\r\n"
        b"Set-Cookie: session=binary_resp_secret; Path=/; HttpOnly\r\n"
        b"\r\n\n"
        + gzip_body
    )
    saved = storage.save_report(
        PROJECT,
        "# Binary HTTP Evidence\n## Summary\nArchived binary HTTP traffic with Bearer 令牌 prose.\n",
        "m1",
        outcome_version=1,
        artifact_files=[("poc/image.png", png_body)],
        traffic_files=[
            ("evidence/1/1/request.http", binary_request_http),
            ("evidence/1/1/response.http", binary_response_http),
        ],
        root=tmp_path,
    )

    bundle = artifacts.export_frozen_bundle(
        PROJECT,
        revision=saved["revision"],
        delivery_mode="external_delivery",
        root=tmp_path,
    )
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        exported_req = archive.read("evidence/1/1/request.http")
        exported_resp = archive.read("evidence/1/1/response.http")
        assert archive.read("poc/image.png") == png_body

    assert b"secret-binary-req-token-123" not in exported_req
    assert b"binary_req_cookie" not in exported_req
    assert b"X-CyberAgent-Identity" not in exported_req
    assert b"Authorization: [REDACTED]" in exported_req
    assert b"Cookie: [REDACTED]" in exported_req
    assert exported_req.endswith(png_body)

    assert b"binary_resp_secret" not in exported_resp
    assert b"Set-Cookie: [REDACTED]" in exported_resp
    assert exported_resp.endswith(gzip_body)


@pytest.mark.parametrize("mode", ["external_delivery", "internal_audit"])
def test_frozen_src_sections_use_archived_text_and_document_assignments(tmp_path, mode):
    markdown = (
        "# 月度交付\n共享说明\n"
        "## 提交报告 1：第一部分\n第一份材料\n"
        "~~~text\n## 提交报告 9：排版示例\n~~~\n"
        "## 提交报告 2：第二部分\n第二份材料\n"
        "## 待补材料\n未定稿\n"
    )
    notes = "附录\npassword=文档示例值\n".encode("gb18030")
    saved = storage.save_report(
        PROJECT, markdown, "m", profile={"format": "src"}, generation_id="a" * 32, root=tmp_path,
        artifact_files=[
            ({"name": "附录.txt", "submissions": [1, 2]}, notes),
            ({"name": "目录.md", "submissions": [1]}, b"section 1"),
            ({"name": "表格.csv", "submissions": [2]}, b"section 2"),
            ({"name": "总表.csv"}, b"main"),
        ],
    )
    kwargs = {"root": tmp_path, "revision": saved["revision"], "delivery_mode": mode}
    initial = artifacts.export_frozen_bundle(PROJECT, **kwargs)
    artifacts.save_artifact(PROJECT, RUN, "附录.txt", b"later", data_dir=tmp_path)
    storage.save_report(PROJECT, "# Other report", "m", artifact_files=[], root=tmp_path)
    assert artifacts.export_frozen_bundle(PROJECT, **kwargs) == initial
    with zipfile.ZipFile(io.BytesIO(initial)) as z:
        assert z.testzip() is None
        assert z.read("report.md").decode() == markdown
        first, second = (z.read(f"reports/{n:02d}/report.md").decode() for n in (1, 2))
        assert "共享说明" in first and "共享说明" in second
        assert "第一份材料" in first and "第二份材料" not in first
        assert "第二份材料" in second and "第一份材料" not in second
        assert "未定稿" not in first + second
        assert "reports/09/report.md" not in z.namelist()
        assert "reports/01/poc/表格.csv" not in z.namelist()
        assert "reports/02/poc/目录.md" not in z.namelist()
        assert "reports/01/poc/总表.csv" not in z.namelist()
        assert z.read("reports/02/poc/表格.csv") == b"section 2"
        assert z.read("reports/01/poc/目录.md") == b"section 1"
        assert z.read("reports/01/poc/附录.txt") == z.read("reports/02/poc/附录.txt") == z.read("poc/附录.txt")
        if mode == "external_delivery":
            assert z.read("poc/附录.txt").decode("gb18030") == "附录\npassword=[REDACTED]\n"
        else:
            assert z.read("poc/附录.txt") == notes
            assert len(json.loads(z.read("bundle_manifest.json"))["files"]) == 4
        entries = json.loads(z.read("manifest.json"))["files"]
        assert {entry["path"] for entry in entries} == set(z.namelist()) - {
            "manifest.json", "bundle_manifest.json", "report.md", "README.md"
        }
        for entry in entries:
            content = z.read(entry["path"])
            assert entry["bytes"] == len(content)
            assert entry["sha256"] == hashlib.sha256(content).hexdigest()


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-32", "gb18030", "cp1252"])
def test_delivery_redacts_text_documents_in_original_encoding(tmp_path, encoding):
    note = "Café" if encoding == "cp1252" else "附录说明"
    document = f"{note}\r\nAuthorization: Bearer sample-doc-field-123\r\n{note}\n"
    saved = storage.save_report(
        PROJECT, "# 项目摘要", "m", root=tmp_path,
        artifact_files=[("docs/交付.txt", document.encode(encoding)), ("docs/摘要.md", note.encode(encoding))],
    )
    with zipfile.ZipFile(io.BytesIO(artifacts.export_saved_bundle(PROJECT, saved, data_dir=tmp_path))) as z:
        assert z.read("docs/交付.txt").decode(encoding) == f"{note}\r\nAuthorization: [REDACTED]\r\n{note}\n"
        assert z.read("docs/摘要.md") == note.encode(encoding)
    with zipfile.ZipFile(io.BytesIO(artifacts.export_frozen_bundle(
        PROJECT, root=tmp_path, delivery_mode="internal_audit"
    ))) as z:
        assert z.read("docs/交付.txt") == document.encode(encoding)


def test_ambiguous_example_text_is_fully_redacted_without_relaxing_final_check(tmp_path):
    text = (
        "# 教程\nExample Authorization: Bearer example-doc-value is shown here.\n"
        "示例 Cookie: name=placeholder and details.\n保留说明。\n"
    )
    saved = storage.save_report(PROJECT, text, "m", root=tmp_path, artifact_files=[])
    with zipfile.ZipFile(io.BytesIO(artifacts.export_saved_bundle(PROJECT, saved, data_dir=tmp_path))) as archive:
        output = archive.read("report.md").decode()
        assert "example-doc-value" not in output and "name=placeholder" not in output
        assert "保留说明。" in output and output.count("[REDACTED]") == 2
        artifacts.assert_no_sensitive_leakage(output)
    with pytest.raises(artifacts.RedactionLeakageError):
        artifacts.assert_no_sensitive_leakage("Authorization: [REDACTED] extra-leaked-token")


def test_pre_manifest_bundle_limits_documents_to_revision_publication_time(tmp_path):
    artifacts.save_artifact(PROJECT, RUN, "早期.txt", b"first", data_dir=tmp_path)
    saved = storage.save_report(PROJECT, "# 月度文档", "m", generation_id="a" * 32, root=tmp_path)
    before = artifacts.export_saved_bundle(PROJECT, saved, data_dir=tmp_path)
    artifacts.save_artifact(PROJECT, RUN, "后续.txt", b"later", data_dir=tmp_path)
    assert artifacts.export_saved_bundle(PROJECT, saved, data_dir=tmp_path) == before
    with zipfile.ZipFile(io.BytesIO(before)) as z:
        assert z.read("poc/早期.txt") == b"first"
        assert "poc/后续.txt" not in z.namelist()


@pytest.mark.parametrize("mode", ["external_delivery", "internal_audit"])
def test_large_submission_index_retains_all_reports_and_shared_attachments(tmp_path, mode):
    markdown = "# 季度汇总\n" + "".join(f"## 提交报告 {n}：第{n}部分\n材料\n" for n in range(1, 5))
    files = [
        ({"name": f"文档{n}.txt", "submissions": [1, 2, 3, 4]}, f"notes {n}".encode())
        for n in range(64)
    ]
    storage.save_report(PROJECT, markdown, "m", root=tmp_path, profile={"format": "src"}, artifact_files=files)
    data = artifacts.export_frozen_bundle(PROJECT, root=tmp_path, delivery_mode=mode)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        manifest = json.loads(z.read("manifest.json"))
        assert manifest["submission_layout"] == "shared_attachments"
        assert "submissions" in z.read("README.md").decode()
        assert len(manifest["files"]) == 68
        assert z.read("report.md").decode() == markdown
        assert sorted(name for name in z.namelist() if name.startswith("reports/")) == [
            f"reports/{n:02d}/report.md" for n in range(1, 5)
        ]
        for entry in manifest["files"]:
            if entry["category"] == "artifact":
                assert entry["submissions"] == [1, 2, 3, 4]
                assert hashlib.sha256(z.read(entry["path"])).hexdigest() == entry["sha256"]


def test_oversized_repeated_preamble_keeps_original_report_and_index(tmp_path, monkeypatch):
    markdown = "# 总览\n" + "说明" * 30 + "\n## 提交报告 1：第一部分\n正文\n## 提交报告 2：第二部分\n正文\n"
    storage.save_report(
        PROJECT, markdown, "m", root=tmp_path, profile={"format": "src"},
        artifact_files=[({"name": "材料.txt", "submissions": [1, 2]}, b"doc")],
    )
    monkeypatch.setattr(storage, "MAX_FROZEN_TOTAL_BYTES", 300)
    with zipfile.ZipFile(io.BytesIO(artifacts.export_frozen_bundle(PROJECT, root=tmp_path))) as z:
        assert z.read("report.md").decode() == markdown
        assert z.read("poc/材料.txt") == b"doc"
        assert json.loads(z.read("manifest.json"))["submission_layout"] == "full_report"
        assert not any(p.startswith("reports/") for p in z.namelist())
        assert "分卷副本超出归档上限" in z.read("README.md").decode()
