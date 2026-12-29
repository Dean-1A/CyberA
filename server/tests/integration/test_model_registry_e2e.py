"""Two real services and MySQL databases; deterministic worker results and fake target."""

import base64

from agent_dispatcher.config import DispatcherConfig


def test_local_deployment_uses_database_models(monkeypatch):
    import re
    from pathlib import Path

    path = Path(__file__).resolve().parents[3] / "deploy/local/dispatcher.yaml"
    for name in re.findall(r"\$\{([A-Z_]+)\}", path.read_text()):
        # Long enough for every bounded secret (gateway identity token: 32).
        monkeypatch.setenv(name, "dummy-local-value-" + "x" * 32)
    monkeypatch.setenv("DISPATCHER_LLM_ADMIN_TOKEN", "dummy-local-admin-token")
    monkeypatch.setenv(
        "DISPATCHER_LLM_MASTER_KEY", base64.b64encode(b"e" * 32).decode()
    )
    config = DispatcherConfig.load(path)
    assert set(config.worker_profiles) == {"pi-primary", "pi-browser"}
    assert (
        not {
            "PI_MODEL",
            "PI_API_KEY",
            "PI_BASE_URL",
            "PI_CONTEXT_WINDOW",
            "PI_MAX_TOKENS",
        }
        & config.worker_profiles["pi-primary"].env.keys()
    )
