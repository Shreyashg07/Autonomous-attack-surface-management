from __future__ import annotations

import pytest

from app.services.normalization import (
    asset_id_for_hostname,
    canonicalize_asset,
    classify_exposure,
    normalize_domain,
)
from app.services.risk import calculate_risk, priority_for_score


def test_normalize_domain():
    assert normalize_domain(" Example.COM. ") == "example.com"
    assert normalize_domain("xn--bcher-kva.example") == "xn--bcher-kva.example"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "https://example.com",
        "example.com/path",
        "*.example.com",
        "example.com:443",
        "127.0.0.1",
        "localhost",
        "bad_label.example",
    ],
)
def test_normalize_domain_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        normalize_domain(value)


def test_asset_id_matches_scanner_contract():
    assert asset_id_for_hostname("lab.test") == "ast_0897e51e0ee6f9b8"


def test_canonicalize_asset_ignores_volatile_fields():
    first = {
        "asset_id": "ast_0897e51e0ee6f9b8",
        "hostname": "Lab.Test.",
        "ip_addresses": ["127.0.0.1"],
        "dns_records": {"A": ["127.0.0.1"], "AAAA": [], "CNAME": [], "MX": [], "NS": []},
        "http_information": [
            {
                "scheme": "http",
                "port": 80,
                "url": "http://lab.test/",
                "response_time_ms": 12,
                "headers": {"Server": "nginx", "Date": "today", "X-Request-Id": "abc"},
            }
        ],
        "technologies": [],
        "open_ports": [],
        "detected_services": [],
        "ssl_information": [],
        "vulnerabilities": [],
    }
    second = {
        **first,
        "hostname": "lab.test",
        "http_information": [
            {
                **first["http_information"][0],
                "response_time_ms": 999,
                "headers": {"server": "nginx", "Date": "tomorrow", "X-Request-Id": "xyz"},
            }
        ],
    }
    snapshot, first_hash = canonicalize_asset(first)
    _, second_hash = canonicalize_asset(second)
    assert snapshot["hostname"] == "lab.test"
    assert first_hash == second_hash


def test_classify_exposure():
    assert classify_exposure({"ip_addresses": ["8.8.8.8"]}, "production") == "internet"
    assert classify_exposure({"ip_addresses": ["10.0.0.1"]}, "production") == "internal"
    assert classify_exposure({"ip_addresses": ["8.8.8.8"]}, "lab") == "internal"
    assert classify_exposure({"ip_addresses": []}, "production") == "unknown"


@pytest.mark.parametrize(
    ("score", "priority"),
    [(100, "P0"), (85, "P0"), (84.9, "P1"), (70, "P1"), (50, "P2"), (25, "P3"), (24.9, "P4")],
)
def test_priority_thresholds(score, priority):
    assert priority_for_score(score) == priority


def test_risk_kev_floor_and_bonus():
    result = calculate_risk(
        cvss_score=1.0,
        severity="low",
        kev_status=True,
        match_status="confirmed",
        confidence="high",
        evidence="observed",
        exposure="internet",
        criticality="critical",
        is_new=False,
    )
    assert result.score >= 70
    assert result.priority in {"P0", "P1"}
    assert result.factors["components"]["kev_floor_applied"] is True


def test_risk_exposure_and_criticality_increase_score():
    low = calculate_risk(
        cvss_score=7.5,
        severity="high",
        kev_status=False,
        match_status="potential",
        confidence="medium",
        evidence="banner",
        exposure="internal",
        criticality="low",
        is_new=False,
    )
    high = calculate_risk(
        cvss_score=7.5,
        severity="high",
        kev_status=False,
        match_status="confirmed",
        confidence="high",
        evidence="exploit response",
        exposure="internet",
        criticality="critical",
        is_new=True,
    )
    assert high.score > low.score
    assert high.factors["components"]["new_bonus"] == 0.5


def test_risk_without_evidence_forces_low_confidence():
    result = calculate_risk(
        cvss_score=9.8,
        severity="critical",
        kev_status=False,
        match_status="confirmed",
        confidence="high",
        evidence="",
        exposure="internet",
        criticality="high",
        is_new=False,
    )
    assert result.factors["inputs"]["confidence"] == "low"
