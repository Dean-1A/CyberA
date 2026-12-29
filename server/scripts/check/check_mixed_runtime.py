"""维护窗口内的真实后端/网关探测：独立临时沙箱，结束后回收，不执行业务任务。"""

import argparse
import json
from uuid import uuid4

from agent_dispatcher.agents.pi.driver import PiDriver
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.llm.pool import LlmPool
from agent_dispatcher.llm.registry import ModelRegistry
from agent_dispatcher.persistence import Database
from agent_dispatcher.runtimes.docker import DockerRuntime
from agent_dispatcher.runtimes.pool_process import PoolProcessController
from agent_dispatcher.runtimes.router import RuntimeRouter
from dispatcher_contracts import RuntimeSpec


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server-url")
    args = parser.parse_args()
    config = DispatcherConfig.load("/etc/agent-dispatcher/dispatcher.yaml")
    db = Database(config.database_url)
    registry = ModelRegistry(db, config)
    backend = DockerRuntime(db, config)
    results = []
    try:
        runtime = RuntimeRouter(db, backend, namespace=config.namespace)
        binding = next(
            b
            for b in registry.snapshot.bindings.values()
            if b["enabled"]
            and registry.snapshot.keys[b["key_id"]]["enabled"]
            and registry.snapshot.models[b["model_id"]]["enabled"]
        )
        key = registry.snapshot.keys[binding["key_id"]]
        model = registry.snapshot.models[binding["model_id"]]
        env = {
            "PI_API": model["api"],
            "PI_MODEL": binding["upstream_model"],
            "PI_BASE_URL": key["base_url"],
            "PI_API_KEY": registry.cipher.decrypt(
                key["key_id"], key["secret_ciphertext"], key["encryption_key_id"]
            ),
        }
        for name, profile in config.runtime_profiles.items():
            print(
                json.dumps(
                    {"checking_profile": name, "backend": profile.backend.value}
                ),
                flush=True,
            )
            environment = None
            try:
                environment = runtime.ensure(
                    "cyber-agent",
                    RuntimeSpec(
                        kind=profile.backend,
                        profile=name,
                        environment_key=f"deployment-check/{uuid4().hex}/{name}",
                    ),
                )
                session = LlmPool.new_session("deployment-check/" + uuid4().hex)
                PoolProcessController(runtime).prepare_session(environment, session)
                marker = "/tmp/model-config-deployment-check.txt"
                runtime.write_text(environment, marker, "model-config-ready")
                if (
                    runtime.read_text(environment, marker).strip()
                    != "model-config-ready"
                ):
                    raise RuntimeError("runtime file round-trip failed")
                if args.server_url:
                    connectivity = runtime.start_process(
                        environment,
                        command=[
                            "python3",
                            "-c",
                            "import sys,urllib.request; [urllib.request.urlopen(url.rstrip('/')+'/health',timeout=15).close() for url in sys.argv[1:]]",
                            args.server_url,
                            config.runtime_public_url,
                        ],
                        env={},
                        cwd="/",
                        timeout_seconds=45,
                        idle_timeout_seconds=45,
                    )
                    connectivity.start()
                    if connectivity.finish(timeout=60).returncode != 0:
                        raise RuntimeError(
                            "sandbox cannot reach Server or Dispatcher callbacks"
                        )
                command = "pi --version"
                for command_args, process_env in [
                    (["sh", "-lc", command], {}),
                    (PiDriver().healthcheck(None), env),
                ]:
                    process = runtime.start_process(
                        environment,
                        command=command_args,
                        env=process_env,
                        cwd="/",
                        timeout_seconds=45,
                        idle_timeout_seconds=45,
                    )
                    process.start()
                    result = process.finish(timeout=60)
                    if result.returncode != 0 or result.timed_out:
                        raise RuntimeError(
                            "runtime toolchain or model gateway probe failed"
                        )
                results.append(
                    {
                        "profile": name,
                        "backend": profile.backend.value,
                        "files_and_model_probe": "passed",
                    }
                )
            finally:
                if environment is not None:
                    runtime.destroy(environment)
        print(json.dumps(results))
    finally:
        backend.close()
        db.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        raise SystemExit(
            f"runtime probe failed ({type(exc).__name__}); credentials and raw tool output withheld"
        ) from None
