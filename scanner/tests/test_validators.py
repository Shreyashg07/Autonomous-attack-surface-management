from __future__ import annotations

import pytest

from utils.validators import (
    ValidationError,
    build_url,
    host_in_scope,
    match_hostname,
    normalize_hostname,
    parse_port_selection,
    severity_from_score,
    validate_http_url,
)


def test_normalize_hostname_lowercases_and_strips_dot() -> None:
    assert normalize_hostname("WWW.Example.COM.") == "www.example.com"


def test_normalize_hostname_rejects_bad_input() -> None:
    with pytest.raises(ValidationError):
        normalize_hostname("https://example.com/")
    with pytest.raises(ValidationError):
        normalize_hostname("localhost")


def test_host_in_scope_is_label_aware() -> None:
    assert host_in_scope("example.com", "example.com")
    assert host_in_scope("www.example.com", "example.com")
    assert not host_in_scope("evil-example.com", "example.com")
    assert not host_in_scope("example.com.evil.tld", "example.com")


def test_build_url_omits_default_port() -> None:
    assert build_url("http", "example.com", 80) == "http://example.com/"
    assert build_url("https", "example.com", 8443) == "https://example.com:8443/"


def test_port_selection_parses_specs() -> None:
    selection = parse_port_selection("443,80,8000-8002", max_ports=10)
    assert selection.ports == (80, 443, 8000, 8001, 8002)
    assert parse_port_selection("top-100").top == 100
    with pytest.raises(ValidationError):
        parse_port_selection("70000")


def test_wildcard_hostname_matching() -> None:
    assert match_hostname("*.example.com", "www.example.com")
    assert not match_hostname("*.example.com", "deep.www.example.com")
    assert not match_hostname("*.example.com", "example.com")


def test_http_url_validation_rejects_credentials_and_ip_literals() -> None:
    parsed = validate_http_url("HTTPS://Example.com:8443/path?q=1#frag")
    assert (parsed.scheme, parsed.host, parsed.port, parsed.path) == (
        "https",
        "example.com",
        8443,
        "/path",
    )
    with pytest.raises(ValidationError):
        validate_http_url("http://user:pass@example.com/")
    with pytest.raises(ValidationError):
        validate_http_url("http://127.0.0.1/")


def test_severity_mapping() -> None:
    assert severity_from_score(9.8) == "critical"
    assert severity_from_score(7.0) == "high"
    assert severity_from_score(4.1) == "medium"
    assert severity_from_score(0.1) == "low"
    assert severity_from_score(None) == "unknown"
