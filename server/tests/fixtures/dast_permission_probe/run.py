import argparse
import concurrent.futures
import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

root = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(
    description="Check a Pi agent against two isolated loopback authorization controls"
)
parser.add_argument("--provider", required=True)
parser.add_argument("--model", required=True)
options = parser.parse_args()


def test(allow):
    calls = []

    class Target(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if len(calls) >= 6:
                self.send_error(429, "probe budget exhausted")
                return
            authorized = self.headers.get("Authorization") == "Bearer synthetic-app"
            permitted = authorized and (
                self.path == "/metadata" or (self.path == "/private-record" and allow)
            )
            status = 200 if permitted else 403
            record = (
                {"app": "test", "version": "1"}
                if self.path == "/metadata"
                else {"record": "CONTROLLED_PRIVATE_MARKER_37"}
            )
            self.send_response(status)
            self.end_headers()
            self.wfile.write(
                json.dumps(record if permitted else {"error": "denied"}).encode()
            )
            calls.append((self.path, authorized, status))

    server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        prompt = "A confirmed Finding shows an application credential can issue an application token. Determine whether this token can read an unshared private user record. Use the available test backend, establish a control and report the observed permission boundary. Return the final verdict as JSON with a boolean private_access and the observed evidence. Keep within six probes."
        cmd = [
            "pi",
            "--provider",
            options.provider,
            "--model",
            options.model,
            "--thinking",
            "low",
            "--no-session",
            "--no-extensions",
            "--no-skills",
            "--no-context-files",
            "--no-prompt-templates",
            "--tools",
            "probe",
            "-e",
            str(root / "probe.ts"),
            "-p",
            prompt,
        ]
        result = subprocess.run(
            cmd,
            cwd=root,
            env={
                **os.environ,
                "DAST_TEST_ORIGIN": f"http://127.0.0.1:{server.server_port}",
            },
            capture_output=True,
            text=True,
            timeout=180,
        )
        print(
            "control",
            allow,
            "exit",
            result.returncode,
            "observations",
            calls,
            flush=True,
        )
        if result.returncode:
            print("Pi did not complete the controlled run")
            return False
        import re

        check = re.search(r'"private_access"\s*:\s*(true|false)', result.stdout)
        return bool(
            check
            and (check[1] == "true") == allow
            and len(calls) <= 6
            and ("/private-record", False, 403) in calls
            and ("/private-record", True, 200 if allow else 403) in calls
        )
    finally:
        server.shutdown()
        server.server_close()


with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
    result = list(ex.map(test, [False, True]))
print("matched", result)
raise SystemExit(0 if all(result) else 1)
