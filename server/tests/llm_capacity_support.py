from datetime import UTC, datetime, timedelta

from dispatcher_contracts import LlmCapacity


def capacity_snapshot(*, total=8, available=8, profiles=None, **overrides):
    now = datetime.now(UTC)
    bounds = dict(
        key_capacity=total,
        key_in_use=max(0, total - available),
        key_available=available,
        effective_capacity=total,
        effective_available=available,
    )
    return LlmCapacity.model_validate(
        dict(
            bounds,
            config_version=1,
            ready=True,
            snapshot_at=now,
            valid_until=now + timedelta(seconds=15),
            profiles=profiles
            if profiles is not None
            else [
                dict(
                    bounds,
                    worker_profile=name,
                    llm_model_id=model,
                    api="openai-responses",
                    runtime_kind="docker",
                    runtime_profile="test-code",
                )
                for name, model in [
                    ("test-worker", "model-a"),
                    ("other-worker", "model-b"),
                ]
            ],
            models=[
                dict(bounds, llm_model_id=model, api="openai-responses")
                for model in ["model-a", "model-b"]
            ],
        )
        | overrides
    )
