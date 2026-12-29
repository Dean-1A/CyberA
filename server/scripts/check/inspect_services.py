"""只读查询 Dispatcher 未结束 Run 与待发送回调。在 Dispatcher 容器内执行。"""

from __future__ import annotations

import json
import os
import sys

from sqlalchemy import create_engine, text

PENDING_SQL = """
SELECT r.id, r.status, r.attempt_count, r.max_attempts,
       a.session_id, a.environment_id, a.lease_expires_at
FROM agent_runs r
LEFT JOIN agent_run_attempts a ON a.run_id = r.id AND a.attempt = r.attempt_count
WHERE r.status NOT IN ('succeeded', 'failed', 'cancelled', 'yielded')
ORDER BY r.created_at
"""


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "inspect"
    engine = create_engine(os.environ["DISPATCHER_DATABASE_URL"])
    try:
        with engine.connect() as conn:
            runs = [dict(row) for row in conn.execute(text(PENDING_SQL)).mappings()]
            callbacks = conn.execute(
                text("SELECT COUNT(*) FROM callback_outbox WHERE status = 'pending'")
            ).scalar_one()
        summary = {"pending_runs": runs, "pending_callbacks": callbacks}
        if mode == "model-config":
            from pathlib import Path

            import yaml

            with engine.connect() as conn:
                summary["schema_columns"] = [
                    list(row)
                    for row in conn.execute(
                        text(
                            "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS "
                            "WHERE TABLE_SCHEMA IN ('cyber_agent', 'agent_dispatcher') "
                            "AND (TABLE_NAME IN ('projects', 'investigation_projects', 'investigation_intents', 'model_settings', 'agent_runs', 'agent_run_attempts') OR TABLE_NAME LIKE 'llm_%') "
                            "ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION"
                        )
                    )
                ]
                summary["project_counts"] = [
                    dict(row)
                    for row in conn.execute(
                        text(
                            "SELECT project_type, status, COUNT(*) AS count FROM cyber_agent.projects GROUP BY project_type, status"
                        )
                    ).mappings()
                ]
            argv = Path("/proc/1/cmdline").read_text().split("\0")
            candidates = [
                Path("/config/dispatcher.yaml"),
                Path("/app/config/dispatcher.yaml"),
            ]
            if "--config" in argv:
                candidates.insert(0, Path(argv[argv.index("--config") + 1]))
            path = next((p for p in candidates if p.is_file()), None)
            config = yaml.safe_load(path.read_text()) if path else {}
            summary["config_path"] = str(path) if path else None
            summary["worker_profiles"] = {
                name: {
                    "driver": item.get("driver"),
                    "runtime_profiles": item.get("runtime_profiles"),
                }
                for name, item in config.get("worker_profiles", {}).items()
            }
            summary["runtime_profiles"] = list(config.get("runtime_profiles", {}))
            summary["registry_configured"] = bool(config.get("llm_registry"))
        print(
            json.dumps(
                summary,
                ensure_ascii=False,
                default=str,
            )
        )
    except Exception as exc:
        print(f"只读任务检查失败：{type(exc).__name__}", file=sys.stderr)
        sys.exit(1)
    finally:
        engine.dispose()
    if mode == "idle" and (runs or callbacks):
        sys.exit("Dispatcher 尚有待处理任务，停止发布")


if __name__ == "__main__":
    main()
