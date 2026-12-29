"""Addons load the way mitmdump --scripts loads them.

mitmproxy executes each script without registering it in sys.modules, which
breaks module-level constructs (e.g. dataclasses under postponed annotations)
that unit tests importing the files normally would not catch.
"""

from pathlib import Path

import pytest
from mitmproxy.addons.script import load_script

GATEWAY_DIR = Path(__file__).resolve().parent
SCRIPTS = [
    "ua_marker.py",
    "host_headers.py",
    "identity_injection.py",
    "noise_governor.py",
    "traffic_recorder.py",
]


@pytest.mark.parametrize("name", SCRIPTS)
def test_script_loads_like_mitmdump(name):
    module = load_script(str(GATEWAY_DIR / name))
    assert module is not None, f"{name} failed to load as a mitmproxy script"
    # A script exposes either an addons list or module-level event hooks.
    assert getattr(module, "addons", None) or callable(getattr(module, "requestheaders", None))
