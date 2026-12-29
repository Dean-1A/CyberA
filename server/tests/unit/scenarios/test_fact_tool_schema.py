import jsonschema
import pytest

from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.fgs.tools import specs
from cyber_agent.scenarios.investigation.models import CLAIM_CHARS, FactInput


@pytest.mark.parametrize("binding", [DastBinding()])
def test_fact_tools_expose_object_shape_without_reference_resolution(binding):
    tools = {tool["name"]: tool["input_schema"] for tool in specs("execute", binding)}
    for name in ("record_fact",):
        schema = tools[name]
        jsonschema.Draft202012Validator.check_schema(schema)
        fact = schema["properties"]["fact"]
        assert "$ref" not in fact
        assert fact["type"] == "object"
        stored = FactInput.model_json_schema()["properties"]
        assert fact["properties"]["claim"]["maxLength"] == CLAIM_CHARS
        assert {k: v for k, v in fact["properties"].items() if k != "claim"} == {
            k: v for k, v in stored.items() if k != "claim"
        }
        assert fact["required"] == ["claim"]
        jsonschema.validate({"claim": "observed", "evidence": "trace"}, fact)
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate('{"claim":"observed"}', fact)
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({"claim": "observed", "unexpected": True}, fact)
