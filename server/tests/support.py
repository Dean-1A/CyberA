from dispatcher_contracts import (
    AgentRunSpecV1,
    Capabilities,
    ResultCallback,
    ResultSubmission,
    RunStatus,
    canonical_sha256,
)

from tests.integration.test_run_coordinator import Client


class FakeDispatcher(Client):
    def capabilities(self):
        self.no_transaction()
        return Capabilities(
            service_version="0.1.0",
            runtime_profiles=[],
            worker_profiles=["pi-primary"],
            approval_profiles=[],
            approval_worker_profiles=[],
            agent_budget_worker_profiles=["pi-primary"],
            live_tools_worker_profiles=["pi-primary"],
        )

    def get_llm_capacity(self):
        from tests.model_settings_support import capacity_example

        self.no_transaction()
        return capacity_example()

    def get_llm_models(self):
        from tests.model_settings_support import directory_example

        self.no_transaction()
        return directory_example()

    def get_events(self, run_id, *, since=0, limit=2000):
        self.no_transaction()
        return list(getattr(self, "events", {}).get(run_id, []))[since : since + limit]

    def enqueue_control(self, run_id, kind, message, *, expected_attempt=None):
        self.no_transaction()
        self.controls = getattr(self, "controls", [])
        self.controls.append((run_id, kind, message, expected_attempt))
        return {"id": "ctl1", "kind": kind, "message": message}

    def close(self):
        pass


def submit(app, client, run, tool, arguments, *, submission_id="submission"):
    spec = run.spec if hasattr(run, "spec") else AgentRunSpecV1.model_validate(run)
    result = ResultSubmission(tool_name=tool, arguments=arguments)
    body = ResultCallback(
        delivery_id="delivery",
        run_id=spec.run_id,
        correlation=spec.correlation,
        attempt=1,
        submission_id=submission_id,
        payload_sha256=canonical_sha256(result),
        result=result,
    )
    response = client.post(
        "/internal/dispatcher/result",
        headers={"Authorization": "Bearer callback"},
        json=body.model_dump(mode="json"),
    )
    if response.status_code == 200 and response.json()["accepted"]:
        dispatcher = app.state.services.coordinator.client
        dispatcher.runs[spec.run_id] = dispatcher.runs[spec.run_id].model_copy(
            update={"status": RunStatus.SUCCEEDED}
        )
    return response


def live_call(rig, run, name, arguments, call_id="call_1"):
    return rig.client.post(
        "/internal/dispatcher/tool",
        headers={"Authorization": "Bearer callback"},
        json={
            "run_id": run.run_id,
            "correlation": run.spec.correlation.model_dump(mode="json"),
            "attempt": 1,
            "tool_call_id": call_id,
            "tool_name": name,
            "arguments": arguments,
        },
    )
