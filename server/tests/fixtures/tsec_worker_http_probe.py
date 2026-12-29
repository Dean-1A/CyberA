"""Offline worker smoke test: real ffuf against an in-container loopback server."""

import json
import os
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        found = self.path == "/known"
        body = b"known endpoint" if found else b"not found"
        self.send_response(200 if found else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    words = root / "candidates.txt"
    words.write_text("known\nmissing\n")
    output = root / "results.json"
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # HOME varies per Run, while ffuf and its executable PATH are image-wide.
        env = {**os.environ, "HOME": str(root)}
        version = subprocess.run(
            ["ffuf", "-V"], env=env, capture_output=True, text=True, check=True
        ).stdout.strip()
        subprocess.run(
            [
                "ffuf",
                "-u",
                f"http://127.0.0.1:{server.server_port}/FUZZ",
                "-w",
                str(words),
                "-mc",
                "200",
                "-t",
                "2",
                "-rate",
                "2",
                "-timeout",
                "3",
                "-s",
                "-of",
                "json",
                "-o",
                str(output),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
        results = json.loads(output.read_text())["results"]
        assert len(results) == 1
        assert results[0]["status"] == 200
        assert results[0]["url"].endswith("/known")
        print(json.dumps({"ffuf": version, "matched": 1, "offline_probe": "passed"}))
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
