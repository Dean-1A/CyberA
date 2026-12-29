"""Per-project egress pacing published to the recording gateway.

The gateway always backs off a host that answers 429, 503 with Retry-After or
an explicit WAF block; ``quiet`` and ``balanced`` add active pacing for a
project whose operator asked for it (the ``egress_pacing`` setting, offered to
projects with the ``recorded_egress`` capability). The server owns the choice and writes
``<CYBER_AGENT_TRAFFIC_DIR>/_noise.json``; the gateway re-reads it within
seconds, so a change applies to running work without touching RunSpecs.
"""

import logging
from typing import Literal

from sqlalchemy import select

LOG = logging.getLogger(__name__)
NOISE_FILE = "_noise.json"
EgressPacing = Literal["off", "quiet", "balanced"]


def publish(conn):
    """Rewrite the gateway's pacing map from the database: every project
    with pacing on. A missing traffic directory means no gateway to inform."""
    from cyber_agent.persistence import tables as t
    from cyber_agent.scenarios.investigation.traffic import publish_json, root

    directory = root()
    if directory is None:
        return None
    projects = t.investigation_projects
    rows = conn.execute(
        select(projects.c.project_id, projects.c.egress_pacing)
        .where(projects.c.egress_pacing != "off")
        .order_by(projects.c.project_id)
    ).all()
    payload = {"project_pacing": {project: pacing for project, pacing in rows}}
    return payload if publish_json(directory / NOISE_FILE, payload) else None


def republish(database):
    """Rewrite the map from committed rows on a fresh connection: at startup,
    after a settings change commits, and after a project is created. Never
    from inside a transaction, which could still roll back what it wrote."""
    from cyber_agent.scenarios.investigation.traffic import root

    if root() is None:
        return
    try:
        with database.connection() as conn:
            publish(conn)
    except Exception as exc:  # a stale map must never stop the server or a request
        LOG.warning("could not publish egress pacing: %s", exc)
