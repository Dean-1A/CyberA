"""Isolated worker bootstrap tests: no host trust store or NSS tools used."""

import importlib.util
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("worker_trust", ROOT / "trust.py")
trust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trust)


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"PUBLIC CERTIFICATE")
    monkeypatch.setattr(trust, "PUBLIC_CA", ca)
    monkeypatch.setattr(trust, "SYSTEM_CA", tmp_path / "system" / "ca.crt")
    monkeypatch.setattr(trust, "SYSTEM_BUNDLE", tmp_path / "bundle.crt")
    monkeypatch.setenv("HOME", str(tmp_path / "dynamic" / "home"))
    calls = []
    state = {"existing": None, "invalid": False}

    def run(argv, **kwargs):
        calls.append(argv)
        result = subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
        if argv[0] == "openssl":
            if state["invalid"]:
                raise subprocess.CalledProcessError(1, argv)
            result.stdout = b"DER CERTIFICATE" if argv[-1] == "DER" else kwargs["input"]
        elif argv[0] == "update-ca-certificates":
            trust.SYSTEM_BUNDLE.write_bytes(b"OTHER ROOTS\n" + trust.SYSTEM_CA.read_bytes())
        elif argv[0] == "certutil":
            db = Path(argv[argv.index("-d") + 1].removeprefix("sql:"))
            if "-N" in argv:
                (db / "cert9.db").write_bytes(b"existing database")
            elif "-L" in argv and "-n" in argv:
                result.returncode = 0 if state["existing"] is not None else 255
                result.stdout = state["existing"] or b""
            elif "-A" in argv:
                assert Path(argv[argv.index("-i") + 1]).read_bytes() == b"PUBLIC CERTIFICATE"
                state["existing"] = b"DER CERTIFICATE"
            elif "-D" in argv:
                assert argv[argv.index("-n") + 1] == trust.NICKNAME
                state["existing"] = None
        return result

    monkeypatch.setattr(trust.subprocess, "run", run)
    return ca, calls, state


def test_dynamic_home_initialization_and_idempotence(sandbox, monkeypatch):
    _, calls, _ = sandbox
    locks = []
    monkeypatch.setattr(trust.fcntl, "flock", lambda handle, mode: locks.append(mode))
    trust.browser()
    trust.browser()
    assert sum("-N" in call for call in calls) == 1
    assert sum("-A" in call for call in calls) == 1
    assert not any("-D" in call for call in calls)
    assert locks == [trust.fcntl.LOCK_EX, trust.fcntl.LOCK_EX]
    assert any("-M" in call and "C,," in call for call in calls)


def test_preserve_existing_database_and_replace_only_owned_ca(sandbox, monkeypatch, tmp_path):
    _, calls, state = sandbox
    home = tmp_path / "final-home"
    monkeypatch.setenv("HOME", str(home))
    db = home / ".pki" / "nssdb"
    db.mkdir(parents=True)
    (db / "cert9.db").write_bytes(b"unrelated certificates")
    (db / "key4.db").write_bytes(b"unrelated keys")
    state["existing"] = b"OLD CA"
    trust.browser()
    assert not any("-N" in call for call in calls)
    assert (db / "cert9.db").read_bytes() == b"unrelated certificates"
    assert (db / "key4.db").read_bytes() == b"unrelated keys"
    deletes = [call for call in calls if "-D" in call]
    assert len(deletes) == 1
    assert deletes[0][-2:] == ["-n", trust.NICKNAME]
    assert state["existing"] == b"DER CERTIFICATE"


@pytest.mark.parametrize("mode", ["system", "browser"])
@pytest.mark.parametrize("kind", ["PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"])
def test_private_key_rejected_before_any_external_command(sandbox, mode, kind):
    ca, calls, _ = sandbox
    ca.write_bytes(b"PUBLIC CERTIFICATE\n" + f"-----BEGIN {kind}-----".encode())
    with pytest.raises(ValueError, match="private key"):
        getattr(trust, mode)()
    assert calls == []
    assert not trust.SYSTEM_CA.exists()


@pytest.mark.parametrize("home", ["", "relative/home"])
def test_invalid_home_rejected(sandbox, monkeypatch, home):
    monkeypatch.setenv("HOME", home)
    with pytest.raises(ValueError, match="absolute"):
        trust.browser()
    assert sandbox[1] == []


def test_missing_home_rejected(sandbox, monkeypatch):
    monkeypatch.delenv("HOME")
    with pytest.raises(ValueError, match="absolute"):
        trust.browser()


@pytest.mark.parametrize("mode", ["system", "browser"])
def test_openssl_validation_failure_is_fatal(sandbox, mode):
    _, calls, state = sandbox
    state["invalid"] = True
    with pytest.raises(subprocess.CalledProcessError):
        getattr(trust, mode)()
    assert len(calls) == 1
    assert not trust.SYSTEM_CA.exists()


def test_system_install(sandbox, monkeypatch):
    _, calls, _ = sandbox
    fake_run = trust.subprocess.run

    def check_lock(argv, **kwargs):
        if argv == ["update-ca-certificates"]:
            lock_path = trust.SYSTEM_CA.parent / ".cyber-agent-egress.lock"
            with lock_path.open("a") as contender:
                with pytest.raises(BlockingIOError):
                    trust.fcntl.flock(contender, trust.fcntl.LOCK_EX | trust.fcntl.LOCK_NB)
        return fake_run(argv, **kwargs)

    monkeypatch.setattr(trust.subprocess, "run", check_lock)
    trust.system()
    assert trust.SYSTEM_CA.read_bytes() == b"PUBLIC CERTIFICATE"
    assert trust.SYSTEM_CA.stat().st_mode & 0o777 == 0o644
    assert calls[-1] == ["update-ca-certificates"]


def test_system_unchanged_ca_reuses_completed_install(sandbox):
    _, calls, _ = sandbox
    trust.system()
    trust.system()
    assert calls.count(["update-ca-certificates"]) == 1


def test_system_ca_rotation_rebuilds_bundle(sandbox):
    ca, calls, _ = sandbox
    trust.system()
    ca.write_bytes(b"ROTATED PUBLIC CERTIFICATE")
    trust.system()
    trust.system()
    assert calls.count(["update-ca-certificates"]) == 2
    assert trust.SYSTEM_CA.read_bytes() == ca.read_bytes()
    assert ca.read_bytes() in trust.SYSTEM_BUNDLE.read_bytes()


@pytest.mark.parametrize("damage", ["missing", "absent-ca"])
def test_system_incomplete_bundle_is_rebuilt(sandbox, damage):
    _, calls, _ = sandbox
    trust.system()
    if damage == "missing":
        trust.SYSTEM_BUNDLE.unlink()
    else:
        trust.SYSTEM_BUNDLE.write_bytes(b"OTHER ROOTS")
    trust.system()
    assert calls.count(["update-ca-certificates"]) == 2


def test_system_failed_install_retries_even_if_bundle_was_written(sandbox, monkeypatch):
    ca, calls, _ = sandbox
    trust.system()
    ca.write_bytes(b"ROTATED PUBLIC CERTIFICATE")
    fake_run = trust.subprocess.run

    def fail_after_bundle_write(argv, **kwargs):
        result = fake_run(argv, **kwargs)
        if argv == ["update-ca-certificates"]:
            raise subprocess.CalledProcessError(1, argv)
        return result

    monkeypatch.setattr(trust.subprocess, "run", fail_after_bundle_write)
    with pytest.raises(subprocess.CalledProcessError):
        trust.system()
    monkeypatch.setattr(trust.subprocess, "run", fake_run)
    trust.system()
    trust.system()
    assert calls.count(["update-ca-certificates"]) == 3


def test_system_success_without_installed_ca_is_retried(sandbox, monkeypatch):
    _, calls, _ = sandbox
    fake_run = trust.subprocess.run

    def omit_bundle_ca(argv, **kwargs):
        result = fake_run(argv, **kwargs)
        if argv == ["update-ca-certificates"]:
            trust.SYSTEM_BUNDLE.write_bytes(b"OTHER ROOTS")
        return result

    monkeypatch.setattr(trust.subprocess, "run", omit_bundle_ca)
    with pytest.raises(RuntimeError, match="missing"):
        trust.system()
    monkeypatch.setattr(trust.subprocess, "run", fake_run)
    trust.system()
    assert calls.count(["update-ca-certificates"]) == 2


def test_system_racing_callers_wait_and_reuse_install(sandbox, monkeypatch):
    _, calls, _ = sandbox
    rebuilding = threading.Event()
    contender_waiting = threading.Event()
    fake_run = trust.subprocess.run
    real_flock = trust.fcntl.flock

    def observe_lock(handle, mode):
        if rebuilding.is_set():
            contender_waiting.set()
        return real_flock(handle, mode)

    def pause_rebuild(argv, **kwargs):
        if argv == ["update-ca-certificates"]:
            rebuilding.set()
            assert contender_waiting.wait(timeout=5)
        return fake_run(argv, **kwargs)

    monkeypatch.setattr(trust.fcntl, "flock", observe_lock)
    monkeypatch.setattr(trust.subprocess, "run", pause_rebuild)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(trust.system)
        assert rebuilding.wait(timeout=5)
        second = pool.submit(trust.system)
        first.result(timeout=5)
        second.result(timeout=5)
    assert calls.count(["update-ca-certificates"]) == 1


@pytest.mark.parametrize("name", ["worker_entrypoint.sh", "pi_wrapper.sh"])
def test_shell_syntax_and_exec(name):
    script = ROOT / name
    subprocess.run(["sh", "-n", str(script)], check=True)
    text = script.read_text()
    assert '"$@"' in text
    assert "exec " in text
    assert "ignore-certificate-errors" not in text
    assert "HTTP_PROXY" not in text


def test_entrypoint_installs_system_then_browser_trust_before_exec():
    text = (ROOT / "worker_entrypoint.sh").read_text()
    assert text.index("trust.py system") < text.index("trust.py browser")
    assert text.index("trust.py browser") < text.index('exec "$@"')
    assert "set -eu" in text


def test_wrapper_runs_pi_through_the_trust_entrypoint():
    text = (ROOT / "pi_wrapper.sh").read_text()
    assert 'exec /opt/cyber-agent-egress/worker_entrypoint.sh /usr/local/bin/pi.real "$@"' in text
    assert "set -eu" in text


def test_image_preserves_pi_symlink_and_trust_environment():
    text = (ROOT / "Dockerfile").read_text()
    assert "ARG WORKER_BASE_IMAGE=dast-worker:local" in text
    assert "test -L /usr/local/bin/pi" in text
    assert "mv /usr/local/bin/pi /usr/local/bin/pi.real" in text
    assert "apt-get install -y --no-install-recommends libnss3-tools\n" in text
    wrapper = (ROOT / "pi_wrapper.sh").read_text()
    for variable in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        assert f"{variable}=/etc/ssl/certs/ca-certificates.crt" in text
        assert variable not in wrapper
    assert "NODE_EXTRA_CA_CERTS=/run/cyber-agent-proxy/ca.crt" in text
    assert "NODE_EXTRA_CA_CERTS" not in wrapper
    assert 'HTTP_PROXY=""' in text
