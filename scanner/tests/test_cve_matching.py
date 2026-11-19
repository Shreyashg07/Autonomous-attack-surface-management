from __future__ import annotations

from modules.cve_correlator import (
    _metric,
    evaluate_cpe_match,
    normalize_cpe,
)


def test_normalize_cpe_23_and_22() -> None:
    parts = normalize_cpe("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
    assert parts is not None
    assert (parts.vendor, parts.product, parts.version) == (
        "apache",
        "http_server",
        "2.4.49",
    )
    legacy = normalize_cpe("cpe:/a:nginx:nginx:1.20.0")
    assert legacy is not None
    assert (legacy.vendor, legacy.product, legacy.version) == (
        "nginx",
        "nginx",
        "1.20.0",
    )
    assert normalize_cpe("not-a-cpe") is None


def _match(**overrides):
    base = {
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "vulnerable": True,
        "versionStartIncluding": "2.4.0",
        "versionEndExcluding": "2.4.50",
    }
    base.update(overrides)
    return base


def test_range_match_statuses() -> None:
    status, text = evaluate_cpe_match("2.4.49", _match())
    assert status == "confirmed"
    assert "< 2.4.50" in text
    assert evaluate_cpe_match("2.4.50", _match())[0] is None
    assert evaluate_cpe_match("2.3.9", _match())[0] is None
    assert evaluate_cpe_match(None, _match())[0] == "inferred"
    assert evaluate_cpe_match("not-a-version", _match())[0] == "potential"


def test_exact_version_match() -> None:
    match = {
        "criteria": "cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*",
        "vulnerable": True,
    }
    assert evaluate_cpe_match("1.2.3", match)[0] == "confirmed"
    assert evaluate_cpe_match("1.2.4", match)[0] is None
    assert evaluate_cpe_match(None, match)[0] == "inferred"


def test_non_vulnerable_match_is_ignored() -> None:
    match = _match(vulnerable=False)
    assert evaluate_cpe_match("2.4.49", match)[0] is None


def test_metric_prefers_primary_cvss31() -> None:
    cve = {
        "metrics": {
            "cvssMetricV31": [
                {
                    "type": "Secondary",
                    "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"},
                },
                {
                    "type": "Primary",
                    "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"},
                },
            ]
        }
    }
    assert _metric(cve) == (9.8, "critical")
    assert _metric({}) == (None, "unknown")
