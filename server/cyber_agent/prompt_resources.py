"""Model-visible tool text, loaded from the packaged tool-description catalog."""

import json
import re
from functools import cache
from importlib import resources


@cache
def _tool_descriptions() -> dict[str, str]:
    return json.loads(
        resources.files("cyber_agent")
        .joinpath("prompts", "tool-descriptions.json")
        .read_text(encoding="utf-8")
    )


# Catalog composition: a description may inline another entry via {{key}}.
# Single level, resolved against the same catalog; unknown keys stay literal.
_COMPOSED = re.compile(r"\{\{([a-z0-9_.]+)\}\}")


def tool_description(name: str) -> str:
    descriptions = _tool_descriptions()
    text = descriptions[name]
    return _COMPOSED.sub(
        lambda m: descriptions.get(m.group(1), m.group(0)),
        text,
    )
