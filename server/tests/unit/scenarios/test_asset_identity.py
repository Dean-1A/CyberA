import pytest
from pydantic import ValidationError

from cyber_agent.reports.agent_report import redact_text
from cyber_agent.scenarios.investigation.assets.identity import host_name, normalize
from cyber_agent.scenarios.investigation.assets.models import (
    ObservationInput,
    RecordObservations,
)


def endpoint(target="https://API.example.test:443/v1/Orders/{id}", **overrides):
    return ObservationInput(
        client_ref="orders",
        kind="endpoint",
        target=target,
        method="get",
        summary="OpenAPI declaration, not a request",
        **overrides,
    )


def test_url_identity_preserves_path_and_separates_transport_method_route_kind():
    first = normalize(endpoint())
    second = normalize(endpoint("https://api.example.test/v1/Orders/{id}"))
    assert first.identities == second.identities
    assert first.identities[-1].fields["path"] == "/v1/Orders/{id}"
    assert first.identities[-1].fields["method"] == "GET"
    assert [edge[2] for edge in first.relations] == [
        "EXPOSES",
        "HAS_ORIGIN",
        "HAS_ENDPOINT",
    ]
    assert (
        first.identities[-1].digest
        != normalize(endpoint("https://api.example.test/v1/orders/{id}"))
        .identities[-1]
        .digest
    )
    assert (
        first.identities[-1].digest
        != normalize(endpoint(route_kind="declared_template")).identities[-1].digest
    )
    assert (
        normalize(
            ObservationInput(
                client_ref="tcp",
                kind="service",
                target="example.test",
                port=53,
                transport="tcp",
                summary="declaration",
            )
        )
        .identities[-1]
        .digest
        != normalize(
            ObservationInput(
                client_ref="udp",
                kind="service",
                target="example.test",
                port=53,
                transport="udp",
                summary="declaration",
            )
        )
        .identities[-1]
        .digest
    )


@pytest.mark.parametrize(
    "target",
    [
        "https://user:password@example.test/",
        "https://example.test/?token=secret",
        "https://example.test/#secret",
        "file:///etc/passwd",
        "https://example.test:0/",
        "https://example.test:65536/",
        "https://example.test\\@evil.test/",
        "https://exam\nple.test/path",
        "https://bad_host.example.test/",
    ],
)
def test_identity_rejects_unsafe_or_invalid_targets(target):
    with pytest.raises(ValueError):
        normalize(endpoint(target))


def test_dns_ip_and_explicit_root_grouping():
    assert host_name("API.Example.Test.") == ("domain", "api.example.test")
    assert host_name("2001:0db8::1") == ("ip", "2001:db8::1")
    topology = normalize(endpoint(root_domain="example.test"))
    assert topology.root_index == 1
    assert topology.relations[0] == (0, 1, "SUBDOMAIN_OF")
    with pytest.raises(ValueError):
        normalize(endpoint(root_domain="other.test"))
    assert normalize(endpoint()).root_index is None  # No guessed public suffix.


def test_fields_and_batch_refs_are_strict():
    with pytest.raises(ValidationError):
        endpoint().model_validate({**endpoint().model_dump(), "project_id": "foreign"})
    with pytest.raises(ValidationError):
        RecordObservations(observations=[endpoint(), endpoint()])
    with pytest.raises(ValidationError):
        ObservationInput(
            client_ref="bad",
            kind="domain",
            target="example.test",
            method="GET",
            summary="bad",
        )


def test_opt_in_report_material_redacts_known_credential_fields():
    text = 'Authorization: Bearer secret\nCookie: sid=secret\n{"password":"secret", "access_token":"secret"}'
    assert "secret" not in redact_text(text)
    assert "REDACTED" in redact_text(text)
