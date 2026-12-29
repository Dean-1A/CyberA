"""Tell the recording egress gateway which project owns each Worker IP.

All Runs of a project execute in its one ``cyber-agent/<project_id>``
environment, so the container's source IP identifies the project. The control
file also names the LLM hosts, which the gateway tunnels without recording.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import select

from agent_dispatcher.persistence.tables import llm_keys

PROJECT_PREFIX = "cyber-agent/"
PROJECT_LABEL = "io.cyberagent.agent-dispatcher.project-id"
_lock = threading.Lock()


def _valid_project(project) -> bool:
    return isinstance(project, str) and bool(project) and "/" not in project


def project_of(environment_key: str) -> str | None:
    project = environment_key.removeprefix(PROJECT_PREFIX)
    return project if project != environment_key and _valid_project(project) else None


def addresses(container) -> list[str]:
    attrs = container.attrs
    if (attrs.get("State") or {}).get("Status") != "running":
        return []
    networks = (attrs.get("NetworkSettings") or {}).get("Networks") or {}
    return sorted({n["IPAddress"] for n in networks.values() if n and n.get("IPAddress")})


def llm_hosts(database) -> list[str]:
    with database.connection() as conn:
        urls = conn.execute(select(llm_keys.c.base_url)).scalars().all()
    return sorted({host.lower() for url in urls if (host := urlsplit(url).hostname)})


def publish(path, database, containers) -> None:
    """Enumerate current containers under the publication lock and rebuild the
    file from their project labels."""
    path = Path(path)
    ignore_hosts = llm_hosts(database)  # A DB read; keep it out of the lock.
    with _lock:
        sources = [(container, addresses(container)) for container in containers()]
        mapping = {}
        for container, ips in sources:
            labels = (container.attrs.get("Config") or {}).get("Labels") or {}
            project = labels.get(PROJECT_LABEL)
            if _valid_project(project):
                mapping.update(dict.fromkeys(ips, project))
        payload = {
            "ip_to_project": dict(sorted(mapping.items())),
            "ignore_hosts": ignore_hosts,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        staged = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        staged.write_text(json.dumps(payload, indent=1) + "\n")
        os.replace(staged, path)  # The gateway never reads a partial file.
