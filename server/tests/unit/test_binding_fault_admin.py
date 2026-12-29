import httpx
from dispatcher_contracts.model_faults import ClearBindingFault

from cyber_agent.core.runs.model_admin import ModelAdminClient


def test_clear_fault_uses_fixed_admin_operation_without_key_configuration():
    observed = []

    def handle(request):
        observed.append(request)
        return httpx.Response(200, json={"bindings": []})

    with httpx.Client(
        base_url="https://dispatcher.test", transport=httpx.MockTransport(handle)
    ) as transport:
        client = ModelAdminClient("", "", client=transport)
        response = client.request(
            "binding-faults/clear",
            change=ClearBindingFault(
                key_id="key-a", model_id="grok", expected_revision=3
            ),
        )
    assert response.bindings == []
    assert observed[0].url.path == "/v1/admin/llm/binding-faults/clear"
    assert observed[0].method == "POST"
    assert b'"expected_revision":3' in observed[0].content
    assert b"api_key" not in observed[0].content
