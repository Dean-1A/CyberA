"""Real Linux process-tree behavior, no models or remote service calls."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from agent_dispatcher.runtimes import pool_launcher


@unittest.skipUnless(
    sys.platform == "linux", "Linux subreaper; use check-llm-pool.sh launcher-linux"
)
class PoolLauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self.tmp.name) / "launch"
        self.nonce = uuid.uuid4().hex
        self.environment = "disposable-local-environment"
        self.processes = []
        marker = self.call("prepare")
        self.assertEqual(marker["nonce"], self.nonce)

    def tearDown(self):
        for process in self.processes:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
        self.tmp.cleanup()

    def argv(self, mode):
        return [
            sys.executable,
            pool_launcher.__file__,
            mode,
            str(self.directory),
            self.nonce,
            self.environment,
        ]

    def call(self, mode):
        return json.loads(subprocess.check_output(self.argv(mode), text=True))

    def launch(self, code):
        process = subprocess.Popen(
            [*self.argv("launch"), json.dumps([sys.executable, "-c", code])]
        )
        self.processes.append(process)
        return process

    def await_file(self, filename):
        path = self.directory / filename
        for _ in range(100):
            if path.exists():
                return json.loads(path.read_text())
            time.sleep(0.05)
        self.fail(f"missing {filename}")

    def await_stopped(self):
        for _ in range(100):
            value = self.call("stop")
            if value["state"] == "stopped":
                return value
            time.sleep(0.05)
        self.fail("no confirmed stop")

    def test_natural_exit_reaps_double_fork_setsid_descendants(self):
        code = (
            "import os,time; "
            "pid=os.fork(); "
            "\nif pid == 0:\n"
            " os.setsid()\n"
            " if os.fork() == 0: time.sleep(60)\n"
            " os._exit(0)\n"
            "os.waitpid(pid,0)\n"
        )
        process = self.launch(code)
        self.assertEqual(process.wait(timeout=10), 0)
        receipt = self.await_file("stopped")
        self.assertEqual(receipt["proof"], "reaped_all")
        self.assertIn("starttime", receipt)
        self.assertIn("boot_id", receipt)
        self.assertEqual(self.call("stop"), receipt)

    def test_cancel_active_tree_and_repeated_stop(self):
        process = self.launch(
            "import os,time\nif os.fork()==0:\n os.setsid()\n time.sleep(60)\ntime.sleep(60)"
        )
        identity = self.await_file("identity")
        receipt = self.await_stopped()
        self.assertEqual(receipt["proof"], "reaped_all")
        self.assertEqual(receipt["pid"], identity["pid"])
        process.wait(timeout=5)
        self.assertEqual(self.call("stop"), receipt)

    def test_cancel_before_launch_fences_delayed_start(self):
        receipt = self.call("stop")
        self.assertEqual(receipt["proof"], "never_started")
        sentinel = Path(self.tmp.name) / "must-not-exist"
        process = self.launch(
            f"from pathlib import Path; Path({str(sentinel)!r}).touch()"
        )
        self.assertEqual(process.wait(timeout=5), 125)
        self.assertFalse(sentinel.exists())
        self.assertEqual(self.call("stop"), receipt)

    def test_missing_fence_is_not_stopping_proof(self):
        (self.directory / "prepared").unlink()
        self.assertEqual(self.call("stop")["state"], "uncertain")
        self.assertFalse((self.directory / "stopped").exists())

    def test_changed_pid_identity_retains_uncertain(self):
        state = {
            **pool_launcher.identity(os.getpid()),
            "nonce": self.nonce,
            "environment": self.environment,
            "starttime": "invalid",
        }
        pool_launcher.atomic(self.directory / "identity", state)
        self.assertEqual(self.call("stop")["state"], "uncertain")
        self.assertFalse((self.directory / "stopped").exists())

    def test_reaper_crash_with_no_proof_never_releases(self):
        # Kill before launching any real descendant, but after durable identity:
        # a missing PID/transport exit cannot distinguish this from a lost tree.
        state = {
            **pool_launcher.identity(os.getpid()),
            "nonce": self.nonce,
            "environment": self.environment,
            "pid": 2147483647,
        }
        pool_launcher.atomic(self.directory / "identity", state)
        self.assertEqual(self.call("stop")["state"], "uncertain")
        self.assertEqual(self.launch("pass").wait(timeout=5), 125)

    def test_actual_launcher_death_retains_uncertain(self):
        # Child ends on its own; even then a dead launcher cannot attest ECHILD.
        process = self.launch("import time; time.sleep(0.5)")
        self.await_file("identity")
        os.kill(process.pid, signal.SIGKILL)
        process.wait(timeout=5)
        time.sleep(0.6)
        self.assertEqual(self.call("stop")["state"], "uncertain")
        self.assertFalse((self.directory / "stopped").exists())

    def test_restart_control_uses_persisted_nonce_and_identity(self):
        process = self.launch("import time; time.sleep(60)")
        original = self.await_file("identity")
        # Every control call is a fresh process with no in-memory execution state.
        stopped = self.await_stopped()
        self.assertEqual(stopped["nonce"], self.nonce)
        self.assertEqual(stopped["starttime"], original["starttime"])
        process.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
