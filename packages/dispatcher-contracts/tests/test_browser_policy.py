import pytest
from dispatcher_contracts import canonical_json, canonical_sha256
from dispatcher_contracts.models import ExecutionPolicy
from pydantic import ValidationError


def test_legacy_execution_bytes_and_hash_are_unchanged():
    old = {
        "timeout_seconds": None,
        "idle_timeout_seconds": None,
        "healthcheck_timeout_seconds": 20,
        "lease_seconds": 120,
        "retry": {"max_attempts": 2, "retry_backoff_seconds": 5},
    }
    restored = ExecutionPolicy.model_validate(old)
    assert restored.browser_access is None
    assert canonical_json(restored) == canonical_json(old)
    assert canonical_sha256(restored) == canonical_sha256(old)


@pytest.mark.parametrize("access", ["none", "project"])
def test_explicit_browser_permission_is_part_of_frozen_payload(access):
    policy = ExecutionPolicy(browser_access=access)
    assert policy.model_dump()["browser_access"] == access
    assert canonical_sha256(policy) != canonical_sha256(ExecutionPolicy())


@pytest.mark.parametrize("access", [True, False, "all", "shared", 1])
def test_unknown_permissions_are_rejected(access):
    with pytest.raises(ValidationError):
        ExecutionPolicy(browser_access=access)


@pytest.mark.parametrize("accounts", [[], ["A"], ["B"], ["A", "B"]])
def test_identity_policy_is_frozen_and_normalizes_the_entry_origin(accounts):
    policy = ExecutionPolicy(browser_access="none", identity_sessions={"site": "https://FIXTURE.test:443", "accounts": accounts})
    assert policy.identity_sessions.site == "https://fixture.test"
    assert policy.identity_sessions.sites == ["https://fixture.test"]
    assert "sites" not in policy.model_dump()["identity_sessions"]
    assert policy.model_dump()["identity_sessions"]["accounts"] == accounts
    assert canonical_sha256(policy) != canonical_sha256(ExecutionPolicy())


def test_multi_origin_identity_policy_preserves_single_origin_hash_and_deduplicates_sites():
    single = ExecutionPolicy(browser_access="none", identity_sessions={"site": "https://app.fixture.test", "accounts": ["A"]})
    explicit_same = ExecutionPolicy(
        browser_access="none",
        identity_sessions={"site": "https://app.fixture.test", "sites": ["https://APP.fixture.test:443/"], "accounts": ["A"]},
    )
    assert canonical_sha256(single) == canonical_sha256(explicit_same)
    multi = ExecutionPolicy(
        browser_access="none",
        identity_sessions={
            "site": "https://app.fixture.test",
            "sites": ["https://auth.fixture.test:443", "https://app.fixture.test", "https://auth.fixture.test"],
            "accounts": ["A"],
        },
    )
    assert multi.identity_sessions.sites == ["https://auth.fixture.test", "https://app.fixture.test"]
    assert multi.model_dump()["identity_sessions"]["sites"] == ["https://auth.fixture.test", "https://app.fixture.test"]
    assert canonical_sha256(multi) != canonical_sha256(single)


@pytest.mark.parametrize("site,accounts", [
    ("https://fixture.test/path", ["A"]), ("https://alice:secret@fixture.test", ["A"]),
    ("ftp://fixture.test", []), ("https://fixture.test?x=1", []),
    ("https://fixture.test", ["B", "A"]), ("https://fixture.test", ["A", "A"]),
])
def test_identity_policy_rejects_ambiguous_origins_and_account_modes(site, accounts):
    with pytest.raises(ValidationError):
        ExecutionPolicy(browser_access="none", identity_sessions={"site": site, "accounts": accounts})
