import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent_dispatcher.runtimes.base import ProcessResult, WorkerProcessError
from agent_dispatcher.runtimes.pool_process import PoolProcess, PoolProcessController


def pool_process(receipt):
    controller = Mock()
    controller.command.return_value = ["python3", "launcher.py"]
    controller.wait_for_exit.return_value = receipt
    controller.confirm_stop.return_value = receipt
    native = controller.runtime.start_process.return_value
    native.wait.return_value = True
    native.finish.return_value = ProcessResult(0, "output", "")
    p = PoolProcess(
        controller,
        SimpleNamespace(id="env", external_id="sandbox"),
        {},
        command=["pi"],
        env={},
        cwd="/tmp",
        timeout_seconds=None,
        idle_timeout_seconds=None,
    )
    return p, controller


def test_normal_finish_only_observes_exit_receipt():
    p, controller = pool_process({"returncode": 0})
    assert p.finish().returncode == 0
    controller.wait_for_exit.assert_called_once()
    controller.confirm_stop.assert_not_called()


def test_transport_completion_cannot_manufacture_exit_by_killing_agent():
    p, controller = pool_process(None)
    with pytest.raises(WorkerProcessError) as error:
        p.finish()
    assert error.value.code == "worker_transport_error"
    controller.confirm_stop.assert_not_called()
    controller.runtime.start_process.return_value.cancel.assert_not_called()


def test_real_signal_exit_is_preserved():
    p, controller = pool_process({"returncode": -9})
    assert p.finish().returncode == -9
    controller.confirm_stop.assert_not_called()


def test_explicit_cancel_still_stops_the_process():
    p, controller = pool_process({"returncode": -9})
    p.cancel("operator stopped run")
    assert p.finish().cancelled
    controller.confirm_stop.assert_called_once()
    controller.wait_for_exit.assert_not_called()


def test_wait_for_exit_reads_only_matching_receipts():
    runtime = Mock()
    ref = {
        "nonce": "nonce",
        "directory": "/tmp/launch",
        "environment_id": "env",
        "external_id": "sandbox",
    }
    receipt = {
        "nonce": "nonce",
        "environment": "sandbox",
        "state": "stopped",
        "proof": "reaped_all",
        "pid": 12,
        "starttime": "100",
        "boot_id": "boot",
        "returncode": 0,
    }
    runtime.read_text.return_value = json.dumps(receipt)
    controller = PoolProcessController(runtime)
    environment = SimpleNamespace(id="env", external_id="sandbox")
    assert controller.wait_for_exit(environment, ref, timeout=0) == receipt
    runtime.start_process.assert_not_called()
    runtime.write_text.assert_not_called()
    runtime.read_text.side_effect = [RuntimeError("temporary transport failure"), json.dumps(receipt)]
    assert controller.wait_for_exit(environment, ref, timeout=1) == receipt
    runtime.read_text.side_effect = None
    runtime.start_process.assert_not_called()
    runtime.write_text.assert_not_called()
    runtime.read_text.return_value = json.dumps({**receipt, "nonce": "foreign"})
    assert controller.wait_for_exit(environment, ref, timeout=0) is None
