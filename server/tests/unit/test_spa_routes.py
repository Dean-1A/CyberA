"""SPA deep links must resolve without starting the database or coordinator."""

import pytest
from fastapi.testclient import TestClient

from cyber_agent.app import create_app


@pytest.mark.parametrize(
    "path", ["/ledger", "/ledger/accounts", "/login-browser", "/login-browser/session"]
)
def test_spa_deep_links_return_frontend(tmp_path, path):
    html = "<!doctype html><title>Workbench</title>"
    (tmp_path / "index.html").write_text(html)
    app = create_app(frontend_dir=tmp_path, start_coordinator=False)
    # Deliberately do not enter TestClient's lifespan (no database connection).
    client = TestClient(app)
    try:
        response = client.get(path)
        assert response.status_code == 200
        assert response.text == html
    finally:
        client.close()
