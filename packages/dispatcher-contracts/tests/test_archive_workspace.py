import pytest
from dispatcher_contracts import ArchiveWorkspaceSpec, RuntimeSpec
from pydantic import ValidationError


def test_archive_workspace_constructor():
    base = {"kind": "docker", "profile": "dast", "environment_key": "project"}
    archive = {"identity": "snapshot", "source_url": "https://archive.test/a.tgz"}
    spec = RuntimeSpec(**base, workspace=archive)
    assert spec.workspace == ArchiveWorkspaceSpec(**archive)
    assert spec.model_dump(mode="json")["workspace"] == {**archive, "revision": None}
    with pytest.raises(ValidationError):
        RuntimeSpec(**base, workspace={"kind": "git", **archive})
