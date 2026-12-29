from __future__ import annotations

from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.persistence import Database
from agent_dispatcher.runtimes.base import ExecutionRuntime
from agent_dispatcher.runtimes.router import RuntimeRouter


def create_runtime(database: Database, config: DispatcherConfig) -> ExecutionRuntime:
    from agent_dispatcher.runtimes.docker import DockerRuntime

    runtime = DockerRuntime(database, config)
    try:
        runtime.cleanup_orphans(destroy=True)
        return RuntimeRouter(database, runtime, namespace=config.namespace)
    except Exception:
        runtime.close()
        raise
