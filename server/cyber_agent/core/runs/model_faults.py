"""Business retry decisions use Dispatcher fault codes, not free-text guessing."""


def quota_failed(run):
    return (
        run.status == "failed"
        and run.context.get("dispatcher_error_code") == "model_quota_exhausted"
    )


def retain_quota_work(runs):
    return any(run.context.get("quota_no_alternative") for run in runs)
