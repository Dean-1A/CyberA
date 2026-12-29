from unittest.mock import Mock


def test_server_forwards_bounded_event_page_limit(investigation_app, monkeypatch):
    rig = investigation_app
    project_id = rig.create()["project"]["id"]
    events = Mock(return_value=[])
    monkeypatch.setattr(rig.coordinator, "events", events)
    url = f"/api/projects/{project_id}/runs/example-run/events"
    response = rig.client.get(url, params={"since": 5000, "limit": 200})
    assert response.status_code == 200
    events.assert_called_once_with(project_id, "example-run", since=5000, limit=200)
    for limit in (0, 2001):
        assert rig.client.get(url, params={"limit": limit}).status_code == 422
