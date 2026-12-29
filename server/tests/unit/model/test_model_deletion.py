from threading import RLock
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from dispatcher_contracts.registry import LlmConfigChange

from cyber_agent.api.routes.model_settings import registry_change
from cyber_agent.core.model_settings import SettingsError, SettingsView


@pytest.mark.parametrize("operation", ["preview", "apply"])
def test_model_deletion_rejects_stage_references(operation):
    admin = Mock()
    container = SimpleNamespace(
        model_admin=admin,
        model_settings=SimpleNamespace(
            lock=RLock(),
            get=lambda: SettingsView(
                stage_routes={"dast": {"reason": ["model-a"]}}
            ),
        ),
    )
    change = LlmConfigChange(expected_version=23, delete_models=["model-a"])
    with pytest.raises(SettingsError, match="model_still_referenced") as error:
        registry_change(operation, change, container)
    assert error.value.status == 409
    assert "dast/reason" in error.value.message
    admin.request.assert_not_called()


@pytest.mark.parametrize("operation", ["preview", "apply"])
def test_unreferenced_model_deletion_is_forwarded(operation):
    admin = Mock()
    container = SimpleNamespace(
        model_admin=admin,
        model_settings=SimpleNamespace(lock=RLock(), get=SettingsView),
    )
    change = LlmConfigChange(expected_version=23, delete_models=["model-a"])
    assert registry_change(operation, change, container) == admin.request.return_value
    admin.request.assert_called_once_with(operation, change=change)


@pytest.mark.parametrize("operation", ["preview", "apply"])
def test_binding_deletion_keeps_stage_model_references(operation):
    admin = Mock()
    container = SimpleNamespace(
        model_admin=admin,
        model_settings=SimpleNamespace(
            lock=RLock(),
            get=lambda: SettingsView(stage_routes={"dast": {"reason": ["model-a"]}}),
        ),
    )
    change = LlmConfigChange(
        expected_version=23,
        delete_bindings=[{"key_id": "key-a", "model_id": "model-a"}],
    )
    assert registry_change(operation, change, container) == admin.request.return_value
    admin.request.assert_called_once_with(operation, change=change)


@pytest.mark.parametrize("operation", ["preview", "apply"])
def test_key_deletion_is_forwarded_despite_stage_model_references(operation):
    admin = Mock()
    container = SimpleNamespace(
        model_admin=admin,
        model_settings=SimpleNamespace(
            lock=RLock(),
            get=lambda: SettingsView(stage_routes={"dast": {"reason": ["model-a"]}}),
        ),
    )
    change = LlmConfigChange(expected_version=23, delete_keys=["key-a"])
    assert registry_change(operation, change, container) == admin.request.return_value
    admin.request.assert_called_once_with(operation, change=change)
