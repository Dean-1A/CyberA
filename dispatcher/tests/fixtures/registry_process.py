"""仅由本机进程测试启动，不读任何环境或部署文件。"""

import sys

import uvicorn

from agent_dispatcher.api import create_app
from agent_dispatcher.config import DispatcherConfig


def main():
    database_url, port = sys.argv[1:]
    config = DispatcherConfig.model_validate(
        dict(
            database_url=database_url,
            deployment_id="local-process-test",
            docker={},
            llm_registry=dict(
                admin_token="dummy-admin-token-only",
                master_key="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
            ),
            clients={
                "local": dict(
                    token="dummy-client-token",
                    callbacks={
                        "local": dict(
                            base_url="http://127.0.0.1:1", token="dummy-callback"
                        )
                    },
                )
            },
            runtime_profiles={
                "local": dict(backend="docker", image="unused-local-image")
            },
            worker_profiles={
                "any-pi-name": dict(driver="pi", runtime_profiles=["local"])
            },
        )
    )
    uvicorn.run(create_app(config), host="127.0.0.1", port=int(port), log_level="error")


if __name__ == "__main__":
    main()
