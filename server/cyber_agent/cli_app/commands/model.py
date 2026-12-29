"""Model directory, admin LLM registry config, leases, faults, and stage routing commands."""

from __future__ import annotations

from cyber_agent.cli_app.client import ApiClient, load_structured_file
from cyber_agent.cli_app.errors import UsageError
from cyber_agent.cli_app.output import OutputRenderer


def cmd_model_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    if args.admin:
        data = client.get("/api/admin/models", admin=True)
    else:
        data = client.get("/api/llm/models")
    models = data.get("models", []) if isinstance(data, dict) else []
    renderer.emit(
        data,
        headers=["MODEL_ID", "DISPLAY_NAME", "AVAILABLE"],
        rows=[
            (
                m.get("llm_model_id", ""),
                m.get("display_name", ""),
                m.get("available", True),
            )
            for m in models
        ],
        empty_message="No models configured.",
    )
    return 0


def cmd_model_status(args, client: ApiClient, renderer: OutputRenderer) -> int:
    data = client.get("/api/admin/llm/status", admin=True)
    if isinstance(data, dict):
        kv = [
            ("Ready", data.get("ready")),
            ("Admission Paused", data.get("admission_paused")),
            ("Version", data.get("version")),
            ("Loaded Version", data.get("loaded_version")),
            ("Reason", data.get("reason") or "-"),
        ]
        renderer.emit(data, kv=kv)
        return 0
    renderer.emit(data)
    return 0


def cmd_model_leases(args, client: ApiClient, renderer: OutputRenderer) -> int:
    data = client.get(
        "/api/admin/llm/leases",
        params={
            "key_id": args.key_id,
            "model_id": args.model_id,
            "state": args.state,
            "limit": args.limit,
        },
        admin=True,
    )
    leases = data.get("leases", []) if isinstance(data, dict) else []
    renderer.emit(
        data,
        headers=["RUN_ID", "ATTEMPT", "STATE", "KEY_ID", "MODEL_ID", "EXPIRES_AT"],
        rows=[
            (
                item.get("run_id") or "-",
                item.get("attempt", ""),
                item.get("state", ""),
                item.get("key_id", ""),
                item.get("model_id", ""),
                item.get("lease_expires_at") or "-",
            )
            for item in leases
            if isinstance(item, dict)
        ],
        empty_message="No active leases.",
    )
    return 0


def cmd_model_config_get(args, client: ApiClient, renderer: OutputRenderer) -> int:
    data = client.get("/api/admin/llm/config", admin=True)
    renderer.emit(data)
    return 0


def cmd_model_config_preview(args, client: ApiClient, renderer: OutputRenderer) -> int:
    body = load_structured_file(args.file)
    if not isinstance(body, dict):
        raise UsageError("Config change file must contain a JSON/YAML object")
    data = client.post("/api/admin/llm/preview", json_body=body, admin=True)
    renderer.emit(data)
    return 0


def cmd_model_config_apply(args, client: ApiClient, renderer: OutputRenderer) -> int:
    body = load_structured_file(args.file)
    if not isinstance(body, dict):
        raise UsageError("Config change file must contain a JSON/YAML object")
    data = client.post("/api/admin/llm/apply", json_body=body, admin=True)
    renderer.emit(data)
    return 0


def cmd_model_faults_list(args, client: ApiClient, renderer: OutputRenderer) -> int:
    data = client.get("/api/admin/llm/binding-faults", admin=True)
    raw_faults = (
        data.get("bindings", data.get("faults", []))
        if isinstance(data, dict)
        else []
    )
    faults = raw_faults if isinstance(raw_faults, list) else []
    rows = []
    for item in faults:
        if not isinstance(item, dict):
            continue
        nested = item.get("fault") if isinstance(item.get("fault"), dict) else {}
        revision = (
            item.get("state_revision")
            if item.get("state_revision") is not None
            else item.get("revision", "")
        )
        kind = nested.get("kind") or ""
        detail_parts = [
            str(part)
            for part in (nested.get("upstream_code"), nested.get("message"))
            if part
        ]
        detail = (
            ": ".join(detail_parts)
            if detail_parts
            else str(item.get("reason") or item.get("error_code") or "")
        )
        rows.append(
            (
                item.get("key_id", ""),
                item.get("model_id", ""),
                item.get("state", ""),
                revision,
                kind,
                detail,
                item.get("updated_at") or item.get("created_at") or "",
            )
        )
    renderer.emit(
        data,
        headers=["KEY_ID", "MODEL_ID", "STATE", "REVISION", "KIND", "DETAIL", "UPDATED_AT"],
        rows=rows,
        empty_message="No active binding faults.",
    )
    return 0


def cmd_model_faults_clear(args, client: ApiClient, renderer: OutputRenderer) -> int:
    data = client.post(
        "/api/admin/llm/binding-faults/clear",
        json_body={
            "key_id": args.key_id,
            "model_id": args.model_id,
            "expected_revision": args.expected_revision,
        },
        admin=True,
    )
    renderer.emit(data)
    return 0


def cmd_model_stages_get(args, client: ApiClient, renderer: OutputRenderer) -> int:
    data = client.get("/api/admin/model-settings", admin=True)
    routes = data.get("stage_routes", {}) if isinstance(data, dict) else {}
    rows = []
    for scenario, stages in sorted(routes.items()):
        if isinstance(stages, dict):
            for stage, pool in sorted(stages.items()):
                rows.append((scenario, stage, ", ".join(pool) if isinstance(pool, list) else str(pool)))
    renderer.emit(
        data,
        headers=["SCENARIO", "STAGE", "MODELS"],
        rows=rows,
        empty_message="No stage routes configured.",
    )
    return 0


def cmd_model_stages_apply(args, client: ApiClient, renderer: OutputRenderer) -> int:
    body = load_structured_file(args.file)
    if not isinstance(body, dict):
        raise UsageError("Stage settings file must contain a JSON/YAML object")
    data = client.post("/api/admin/model-settings/apply", json_body=body, admin=True)
    renderer.emit(data)
    return 0
