"""Run in the offline worker image with its real pinned Pi 1.4.0."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

LAUNCHER = (
    Path(__file__).resolve().parents[3]
    / "src/agent_dispatcher/runtimes/pool_launcher.py"
)
FIXTURE = Path(__file__).resolve().parents[2] / "fixtures/pi-session-fixture.mjs"
spec = importlib.util.spec_from_file_location("standalone_pool_launcher", LAUNCHER)
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


@unittest.skipUnless(
    os.environ.get("LLM_POOL_PI_FIXTURE") == "1", "run check-llm-pool.sh pi-session"
)
class PoolSessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.home = Path(self.temp.name) / "home"
        self.path = self.home / ".pi/agent/dispatcher/session.jsonl"
        self.cwd = Path(self.temp.name) / "work"
        self.session_id = str(uuid.uuid4())
        self.options = dict(home=str(self.home), cwd=str(self.cwd), allow_create=True)

    def tearDown(self):
        self.temp.cleanup()

    def prepare(self):
        return launcher.prepare_session(
            self.path, self.session_id, "local-env", self.options
        )

    def test_real_session_manager_opens_seeded_header_without_changing_uuid(self):
        self.assertEqual(self.prepare()["id"], self.session_id)
        result = json.loads(
            subprocess.check_output(
                ["node", str(FIXTURE), str(self.path), self.session_id, "inspect"],
                text=True,
            )
        )
        self.assertEqual(
            result,
            dict(id=self.session_id, path=str(self.path), cwd=str(self.cwd), entries=0),
        )
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_header_created_before_database_ack_is_reaccepted_not_overwritten(self):
        self.prepare()
        original = self.path.read_bytes()
        self.prepare()  # DB still says initialized=False after a simulated crash.
        self.assertEqual(self.path.read_bytes(), original)

    def test_initialized_missing_truncated_wrong_identity_are_blocked(self):
        self.prepare()
        original = self.path.read_bytes()
        self.options["allow_create"] = False
        self.path.unlink()
        self.assertEqual(self.prepare()["error"], "pool_session_file_missing")
        self.path.write_text("")
        self.assertEqual(self.prepare()["error"], "pool_session_header_invalid")
        self.path.write_bytes(original)
        self.session_id = str(uuid.uuid4())
        self.assertEqual(self.prepare()["error"], "pool_session_identity_mismatch")
        self.assertEqual(self.path.read_bytes(), original)

    def test_unknown_pi_version_never_creates_a_session(self):
        with patch.object(launcher.subprocess, "check_output", return_value="0.1.0"):
            self.assertEqual(self.prepare()["error"], "pool_pi_version_unsupported")
        self.assertFalse(self.path.exists())

    def test_crash_before_first_stdout_resume_same_real_session_after_stop(self):
        self.prepare()
        directory = Path(self.temp.name) / "process"
        nonce = uuid.uuid4().hex
        control = [
            sys.executable,
            str(LAUNCHER),
            "stop",
            str(directory),
            nonce,
            "local-env",
        ]
        subprocess.check_call(
            [
                sys.executable,
                str(LAUNCHER),
                "prepare",
                str(directory),
                nonce,
                "local-env",
            ],
            stdout=subprocess.DEVNULL,
        )
        process = subprocess.Popen(
            [
                sys.executable,
                str(LAUNCHER),
                "launch",
                str(directory),
                nonce,
                "local-env",
                json.dumps(
                    [
                        "node",
                        str(FIXTURE),
                        str(self.path),
                        self.session_id,
                        "before-stdout",
                    ]
                ),
            ],
            stdout=subprocess.PIPE,
        )
        try:
            for _ in range(200):
                if self.path.with_name(self.path.name + ".opened").exists():
                    break
                time.sleep(0.05)
            else:
                self.fail("real Pi session manager did not open")
            # Lose the Dispatcher observer before any session stdout, then recover
            # only by durable process nonce. The reaper must finish before retry.
            for _ in range(100):
                receipt = json.loads(subprocess.check_output(control, text=True))
                if receipt["state"] == "stopped":
                    break
                time.sleep(0.05)
            self.assertEqual(receipt["proof"], "reaped_all")
            process.wait(timeout=5)
            self.options["allow_create"] = False
            self.assertEqual(self.prepare()["id"], self.session_id)
            resumed = json.loads(
                subprocess.check_output(
                    ["node", str(FIXTURE), str(self.path), self.session_id, "inspect"],
                    text=True,
                )
            )
            self.assertEqual(resumed["id"], self.session_id)
            self.assertEqual(resumed["entries"], 1)
            self.assertEqual(process.stdout.read(), b"")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            process.stdout.close()


if __name__ == "__main__":
    unittest.main()
