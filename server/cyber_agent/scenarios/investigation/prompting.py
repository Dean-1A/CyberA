from __future__ import annotations

import re
from importlib import resources

from cyber_agent.prompt_resources import tool_description as tool_description


def load_prompt(name: str, package: str) -> str:
    return (
        resources.files(package)
        .joinpath("prompts")
        .joinpath(name)
        .read_text(encoding="utf-8")
    )


def stage_templates(stored, live):
    """Respect the project's frozen templates; live text is only an initial fallback."""
    return dict(stored or live or {})


def render_prompt(template: str, replacements: dict[str, str]) -> str:
    # Replace template tokens once; placeholder-like text inside task data stays data.
    return re.sub(
        r"\{([A-Za-z_][A-Za-z0-9_]*)\}",
        lambda match: replacements.get(match[1], match[0]),
        template,
    )
