"""Opt-in real Docker smoke; never reads production configuration or credentials.

Run from dispatcher/: .venv/bin/python tests/docker/browser_state_smoke.py
Requires existing image (never pulls). UUID ownership gates every deletion.
"""
from __future__ import annotations

import argparse
import json
import uuid

import docker
from dispatcher_contracts import RuntimeKind, RuntimeSpec

from agent_dispatcher.config import (
    DispatcherConfig,
    DockerBackendConfig,
    RuntimeProfileConfig,
)
from agent_dispatcher.persistence import Database
from agent_dispatcher.runtimes.docker.runtime import (
    BROWSER_STATE_PATH,
    LABEL_BROWSER_STATE,
    LABEL_CLIENT,
    LABEL_DEPLOYMENT,
    LABEL_IDENTITY,
    LABEL_MANAGED,
    LABEL_NAMESPACE,
    DockerRuntime,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="cyberagent-browser-probe:betterwright-2.9.0")
    args = parser.parse_args()
    token = "browser-smoke-" + uuid.uuid4().hex
    client = docker.from_env()
    image = client.images.get(args.image)  # Fail closed: no image pull.
    assert image.attrs["Config"]["User"] == "kali", "candidate must default to nonroot kali"
    config = DispatcherConfig(
        deployment_id=token, namespace=token, docker=DockerBackendConfig(),
        clients={}, worker_profiles={}, runtime_profiles={"smoke": RuntimeProfileConfig(
            backend=RuntimeKind.DOCKER, image=args.image,
            options={"browser_state_volume": True},
        )},
    )
    db = Database("sqlite:///:memory:")
    runtime = DockerRuntime(db, config, client=client)
    identities = {
        runtime.external_identity(c, p): c
        for c, p in [("client-a", "project-a"), ("client-a", "project-b"), ("client-b", "project-a")]
    }
    filters = {"label": [f"{LABEL_DEPLOYMENT}={token}", f"{LABEL_NAMESPACE}={token}"]}

    def owned(resource, volume=False):
        resource.reload()
        labels = (resource.attrs.get("Labels") if volume else resource.attrs["Config"].get("Labels")) or {}
        assert labels[LABEL_MANAGED] == "true"
        assert labels[LABEL_DEPLOYMENT] == labels[LABEL_NAMESPACE] == token
        assert labels[LABEL_IDENTITY] in identities
        assert labels[LABEL_CLIENT] == identities[labels[LABEL_IDENTITY]]
        if volume:
            import hashlib
            expected = "agent-browser-" + hashlib.sha256(json.dumps(labels, sort_keys=True).encode()).hexdigest()
            assert resource.name == expected and labels[LABEL_BROWSER_STATE] == "true"
        else:
            # Helpers have random names, but exact test ownership labels above.
            assert resource.name == labels[LABEL_IDENTITY][:120] or labels.get(LABEL_BROWSER_STATE) == "true"
        return resource

    def command(container, script):
        result = container.exec_run(["python3", "-c", script])
        assert result.exit_code == 0, result.output.decode(errors="replace")
        return result.output.decode().strip()

    def ensure(c, p):
        handle = runtime.ensure(c, RuntimeSpec(kind=RuntimeKind.DOCKER, profile="smoke", environment_key=p))
        return handle, owned(client.containers.get(handle.external_id))

    print(json.dumps({"test_owner": token, "image": image.id}), flush=True)
    try:
        # Simulate interruption after volume creation, before the helper runs.
        # The next real ensure must repair that root-owned empty Docker volume.
        from unittest.mock import patch
        with patch.object(type(client.containers), "run", side_effect=RuntimeError("test-only interrupted init")):
            try:
                ensure("client-a", "project-a")
            except RuntimeError as exc:
                assert str(exc) == "test-only interrupted init"
            else:
                raise AssertionError("expected injected initialization failure")
        pending = client.volumes.list(filters=filters)
        assert len(pending) == 1
        owned(pending[0], volume=True)
        first, container = ensure("client-a", "project-a")
        print("PASS recovery after interrupted volume initialization", flush=True)
        volume_name = container.attrs["Config"]["Labels"][LABEL_BROWSER_STATE]
        owned(client.volumes.get(volume_name), volume=True)
        mounted = [m for m in container.attrs["Mounts"] if m["Destination"] == BROWSER_STATE_PATH]
        assert len(mounted) == 1 and mounted[0]["Name"] == volume_name and mounted[0]["RW"]
        result = command(container, f"""
import os, pathlib, pwd, stat, json
p = pathlib.Path({BROWSER_STATE_PATH!r})
assert os.getuid() != 0 and pwd.getpwuid(os.getuid()).pw_name == 'kali'
s = p.stat()
assert s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700
(p / 'fixture.txt').write_text('public-test-marker')
print(json.dumps(dict(uid=os.getuid(), gid=os.getgid(), mount_uid=s.st_uid, mount_gid=s.st_gid, mode=oct(stat.S_IMODE(s.st_mode)))))
""")
        print("PASS nonroot mount write " + result, flush=True)
        owned(container)  # Immediately verify exact name/labels before destroy.
        runtime.destroy(first)
        owned(client.volumes.get(volume_name), volume=True)
        restarted = DockerRuntime(db, config, client=client)
        runtime = restarted
        second, container = ensure("client-a", "project-a")
        assert first.external_id != second.external_id
        assert container.attrs["Config"]["Labels"][LABEL_BROWSER_STATE] == volume_name
        assert command(container, f"from pathlib import Path; print(Path({BROWSER_STATE_PATH!r}, 'fixture.txt').read_text())") == "public-test-marker"
        print("PASS destroy/recreate + dispatcher restart preserves same logical identity", flush=True)
        names = {volume_name}
        for c, p in [("client-a", "project-b"), ("client-b", "project-a")]:
            _, other = ensure(c, p)
            name = other.attrs["Config"]["Labels"][LABEL_BROWSER_STATE]
            assert name not in names
            names.add(name)
            command(other, f"from pathlib import Path; assert not list(Path({BROWSER_STATE_PATH!r}).iterdir())")
            print(f"PASS empty separate state {c}/{p}", flush=True)
    finally:
        for container in client.containers.list(all=True, filters=filters):
            owned(container).remove(force=True)
        for volume in client.volumes.list(filters=filters):
            owned(volume, volume=True).remove()
        assert not client.containers.list(all=True, filters=filters)
        assert not client.volumes.list(filters=filters)
        print("PASS cleanup: zero resources for exact test owner " + token, flush=True)
        db.close()
        client.close()


if __name__ == "__main__":
    main()
