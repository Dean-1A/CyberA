from __future__ import annotations

import sys
from collections.abc import Sequence

import uvicorn
from dotenv import load_dotenv

from cyber_agent.cli_app.parser import run_cli


def main(argv: Sequence[str] | None = None) -> None:
    load_dotenv(".env.local")
    load_dotenv(".env")
    code = run_cli(argv, uvicorn_run=uvicorn.run, load_env=False)
    if code:
        sys.exit(code)
