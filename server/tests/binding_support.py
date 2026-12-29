"""Explicit default binding contract for isolated boundary tests."""

from cyber_agent.core.projects.models import Project
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation.binding import InvestigationBinding


def binding_stub(**attributes):
    binding = InvestigationBinding()
    binding.__dict__.update(attributes)
    return binding


def project_stub(**attributes):
    now = utc_now()
    return Project(**{
        "id": "proj_" + "a" * 32, "project_type": "dast", "title": "test",
        "status": "active", "created_at": now, "updated_at": now, **attributes,
    })


def unfenced(text):
    """The payload of a fenced working graph (DataEnvelope.wrap); each call
    draws a new nonce, so compare payloads, not fenced text."""
    lines = text.split("\n")
    if lines[0].startswith("[[UNTRUSTED_DATA ") and lines[-1].startswith("[[/UNTRUSTED_DATA "):
        return "\n".join(lines[1:-1])
    return text
