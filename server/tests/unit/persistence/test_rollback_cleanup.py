"""A transaction-local file cleanup must not install pool-wide rollback hooks."""

import hashlib

import pytest
from sqlalchemy import create_engine

from cyber_agent.scenarios.investigation.harness_kit import _register_rollback_cleanup


def track(conn, path):
    path.write_bytes(b"draft")
    _register_rollback_cleanup(conn, path, hashlib.sha256(b"draft").hexdigest())


def test_disconnect_rollback_keeps_the_original_error_and_releases_only_its_files(
    tmp_path,
):
    engine = create_engine("sqlite://")
    saved, draft = tmp_path / "saved.txt", tmp_path / "draft.txt"
    try:
        with engine.connect() as conn:
            with conn.begin():
                track(conn, saved)
            with pytest.raises(RuntimeError, match="original database error"):
                with conn.begin():
                    track(conn, draft)
                    conn.invalidate()
                    raise RuntimeError("original database error")
            assert saved.is_file()
            assert not draft.exists()
        with engine.connect() as unrelated:
            with pytest.raises(RuntimeError, match="unrelated error"):
                with unrelated.begin():
                    unrelated.invalidate()
                    raise RuntimeError("unrelated error")
            assert unrelated.exec_driver_sql("SELECT 1").scalar_one() == 1
    finally:
        engine.dispose()


def test_cleanup_is_transaction_local_and_does_not_delete_a_later_replacement(tmp_path):
    engine = create_engine("sqlite://")
    first, second = tmp_path / "first.txt", tmp_path / "second.txt"
    try:
        with engine.connect() as conn:
            conn.begin()
            track(conn, first)
            track(conn, second)
            second.write_bytes(b"replacement")
            conn.rollback()
            assert not first.exists()
            assert second.read_bytes() == b"replacement"
            first.write_bytes(b"draft")
            with conn.begin():
                pass
            conn.begin().rollback()
            assert first.exists()
    finally:
        engine.dispose()
