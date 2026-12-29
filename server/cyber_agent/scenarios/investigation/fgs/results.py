from cyber_agent.scenarios.investigation.fgs.kinds import (
    DECIDE,
    EXECUTE,
    EXECUTE_CONCLUDE,
)
from cyber_agent.scenarios.investigation.models import CLAIM_CHARS
from cyber_agent.scenarios.investigation.prompting import tool_description
from cyber_agent.scenarios.investigation.results import RESULT_MODELS as COMMON_MODELS

RESULT_MODELS = COMMON_MODELS


def tool_specs(kind, models=None, *, browser=False):
    """Result tool specs; conclude_intent's Fact claim is capped at CLAIM_CHARS
    in the model-facing schema only. `browser` exposes save_checkpoint's
    needs_browser where the scene has a project browser to hand back."""
    models = models or RESULT_MODELS
    if kind == EXECUTE:
        names = ["finish_intent", "save_checkpoint"]
    elif kind == EXECUTE_CONCLUDE:
        names = ["conclude_intent", "save_checkpoint", "finish_intent"]
    elif kind == DECIDE:
        names = ["finish_decide"]
    else:
        names = []
    specs = []
    for name in names:
        if name not in models:
            continue
        schema = models[name].model_json_schema()
        fact = schema.get("$defs", {}).get("FactInput")
        if name == "conclude_intent" and fact:
            fact["properties"]["claim"] = {
                **fact["properties"]["claim"],
                "maxLength": CLAIM_CHARS,
                "description": tool_description("schema.fact_claim"),
            }
        if name == "save_checkpoint":
            if browser:
                schema["properties"]["needs_browser"] = {
                    **schema["properties"]["needs_browser"],
                    "description": tool_description("schema.needs_browser"),
                }
            else:
                schema["properties"].pop("needs_browser", None)
        specs.append(
            {"name": name, "description": tool_description(name), "input_schema": schema}
        )
    return specs
