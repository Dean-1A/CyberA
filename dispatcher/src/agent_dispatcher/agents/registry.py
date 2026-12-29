from agent_dispatcher.agents.base import AgentDriver, PreparedWorker
from agent_dispatcher.agents.pi.driver import PiDriver

DRIVERS: dict[str, AgentDriver] = {
    "pi": PiDriver(),
}


def driver_for(name: str) -> AgentDriver:
    try:
        return DRIVERS[name]
    except KeyError:
        raise ValueError(f"unknown agent driver: {name}") from None


__all__ = ["AgentDriver", "PreparedWorker", "driver_for"]
