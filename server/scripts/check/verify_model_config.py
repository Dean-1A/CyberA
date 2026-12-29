"""在新版 Server 容器内只读核验部署、历史项目、模型目录与共享额度。"""

import json
import os

import httpx
from sqlalchemy import create_engine, text


def main():
    with httpx.Client(timeout=30, trust_env=False) as http:
        admin = {"Authorization": "Bearer " + os.environ["CYBER_AGENT_ADMIN_TOKEN"]}
        base = "http://127.0.0.1:8080"
        settings = http.get(base + "/api/admin/model-settings", headers=admin)
        settings.raise_for_status()
        settings = settings.json()
        expected = {
            "dast": {"reason", "explore"},
        }
        for scenario, stages in expected.items():
            assert stages <= settings["stage_routes"][scenario].keys()
        registry = http.get(base + "/api/admin/llm/status", headers=admin)
        registry.raise_for_status()
        assert registry.json()["ready"]
        namespace = os.getenv("CYBER_AGENT_NAMESPACE", "default")
        business = {
            "Authorization": "Bearer " + os.environ["CYBER_AGENT_DISPATCHER_TOKEN"],
            "X-Dispatcher-Namespace": namespace,
        }
        dispatcher = os.environ["CYBER_AGENT_DISPATCHER_URL"]
        capabilities = http.get(dispatcher + "/v1/capabilities", headers=business)
        capabilities.raise_for_status()
        capabilities = capabilities.json()
        capacity = http.get(dispatcher + "/v1/llm/capacity", headers=business)
        capacity.raise_for_status()
        capacity = capacity.json()
        assert {p["runtime_kind"] for p in capacity["profiles"]} == {"docker"}
        resources = http.get(base + "/api/admin/llm/config", headers=admin)
        resources.raise_for_status()
        assert capacity["key_capacity"] == sum(
            key["concurrency_limit"]
            for key in resources.json()["keys"]
            if key["enabled"]
        )
        assert any(m["api"] == "openai-completions" for m in capacity["models"])
        unauthorized = http.get(base + "/api/admin/model-settings")
        assert unauthorized.status_code == 401
        engine = create_engine(
            os.environ["CYBER_AGENT_DATABASE_URL"], hide_parameters=True
        )
        try:
            with engine.connect() as conn:
                counts = [
                    dict(row)
                    for row in conn.execute(
                        text(
                            "SELECT namespace,project_type,status,COUNT(*) AS count FROM projects "
                            "GROUP BY namespace,project_type,status"
                        )
                    ).mappings()
                ]
            total = sum(row["count"] for row in counts)
            visible = []
            for offset in range(0, total, 500):
                response = http.get(
                    base + "/api/projects", params={"limit": 500, "offset": offset}
                )
                response.raise_for_status()
                visible.extend(response.json())
            assert len(visible) == total
        finally:
            engine.dispose()
        print(
            json.dumps(
                {
                    "history_projects": counts,
                    "stage_models": settings["stage_routes"],
                    "runtime_profiles": capabilities["runtime_profiles"],
                    "key_capacity": capacity["key_capacity"],
                    "key_in_use": capacity["key_in_use"],
                    "management_auth": "passed",
                    "registry_ready": True,
                },
                ensure_ascii=False,
            )
        )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        raise SystemExit(
            f"model-center verification failed ({type(exc).__name__}); secret details withheld"
        ) from None
