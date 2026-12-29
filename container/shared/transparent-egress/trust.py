#!/usr/bin/env python3
"""Install the mounted public CA without weakening TLS verification."""

import argparse
import fcntl
import os
import subprocess
import tempfile
from pathlib import Path

PUBLIC_CA = Path("/run/cyber-agent-proxy/ca.crt")
SYSTEM_CA = Path("/usr/local/share/ca-certificates/cyber-agent-egress.crt")
SYSTEM_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")
NICKNAME = "CyberAgent Egress CA"


def public_certificate(path):
    pem = path.read_bytes()
    if b"PRIVATE KEY" in pem.upper():
        raise ValueError("CA mount must contain only a public certificate, never a private key")
    # Normalize to a single certificate; openssl rejects malformed input.
    certificate = subprocess.run(
        ["openssl", "x509", "-inform", "PEM", "-outform", "PEM"],
        input=pem, capture_output=True, check=True,
    ).stdout
    der = subprocess.run(
        ["openssl", "x509", "-inform", "PEM", "-outform", "DER"],
        input=certificate, capture_output=True, check=True,
    ).stdout
    return certificate, der


def system():
    SYSTEM_CA.parent.mkdir(parents=True, exist_ok=True)
    # Docker exec can race ENTRYPOINT; serialize validation and installation.
    with (SYSTEM_CA.parent / ".cyber-agent-egress.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        certificate, _ = public_certificate(PUBLIC_CA)
        installed = SYSTEM_CA.parent / ".cyber-agent-egress.installed"
        if (SYSTEM_CA.exists() and SYSTEM_CA.read_bytes() == certificate
                and installed.exists() and installed.read_bytes() == certificate
                and SYSTEM_BUNDLE.exists() and certificate in SYSTEM_BUNDLE.read_bytes()):
            return
        # A failed/interrupted rebuild must never leave a reusable success marker.
        installed.unlink(missing_ok=True)
        SYSTEM_CA.write_bytes(certificate)
        SYSTEM_CA.chmod(0o644)
        subprocess.run(["update-ca-certificates"], check=True)
        if certificate not in SYSTEM_BUNDLE.read_bytes():
            raise RuntimeError("Proxy CA is missing from the system trust bundle")
        installed.write_bytes(certificate)


def browser():
    home = os.environ.get("HOME", "")
    if not home or not Path(home).is_absolute():
        raise ValueError("HOME must be a nonempty absolute path")
    certificate, der = public_certificate(PUBLIC_CA)
    database = Path(home) / ".pki" / "nssdb"
    database.mkdir(parents=True, exist_ok=True)
    with (database / ".cyber-agent-egress.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        db = ["-d", f"sql:{database}"]
        if not (database / "cert9.db").exists():
            subprocess.run(["certutil", "-N", *db, "--empty-password"], check=True)
        # Fail closed for damaged/inaccessible databases, rather than recreating them.
        subprocess.run(["certutil", "-L", *db], check=True, capture_output=True)
        existing = subprocess.run(
            ["certutil", "-L", *db, "-n", NICKNAME, "-r"], capture_output=True,
        )
        if existing.returncode == 0 and existing.stdout == der:
            subprocess.run(["certutil", "-M", *db, "-n", NICKNAME, "-t", "C,,"], check=True)
            return
        if existing.returncode == 0:
            subprocess.run(["certutil", "-D", *db, "-n", NICKNAME], check=True)
        # Import the validated snapshot, not a mount that may rotate after validation.
        with tempfile.NamedTemporaryFile(suffix=".crt") as ca:
            ca.write(certificate)
            ca.flush()
            subprocess.run(
                ["certutil", "-A", *db, "-n", NICKNAME, "-t", "C,,", "-i", ca.name],
                check=True,
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("system", "browser"))
    args = parser.parse_args()
    {"system": system, "browser": browser}[args.mode]()
