from __future__ import annotations

import threading

import pytest

from config import Config
from core.scanner import (
    DEFAULT_MODULES,
    ScanSetupError,
    resolve_module_names,
    run_scan,
)


def test_dependencies_are_pulled_in_and_ordered() -> None:
    resolved = resolve_module_names(["cve_correlator"])
    assert resolved == [
        "subdomain_enum",
        "dns_resolver",
        "http_probe",
        "tech_fingerprint",
        "cve_correlator",
    ]
    assert resolve_module_names(["http_probe"]) == [
        "subdomain_enum",
        "dns_resolver",
        "http_probe",
    ]
    assert resolve_module_names(list(DEFAULT_MODULES)) == list(DEFAULT_MODULES)


def test_unknown_module_is_rejected() -> None:
    with pytest.raises(ScanSetupError):
        resolve_module_names(["not_a_module"])


async def test_scan_requires_authorization() -> None:
    config = Config()
    config.safety.authorized = False
    with pytest.raises(ScanSetupError):
        await run_scan(
            config,
            "example.com",
            ["subdomain_enum"],
            scan_id="00000000-0000-4000-8000-000000000000",
        )


async def test_scan_rejects_empty_module_selection() -> None:
    config = Config()
    config.safety.authorized = True
    with pytest.raises(ScanSetupError):
        await run_scan(
            config,
            "example.com",
            [],
            scan_id="11111111-1111-4111-8111-111111111111",
        )


async def test_scan_rejects_invalid_scan_id() -> None:
    config = Config()
    config.safety.authorized = True
    with pytest.raises(ScanSetupError):
        await run_scan(
            config,
            "example.com",
            ["subdomain_enum"],
            scan_id="not-a-uuid",
        )


def test_cli_requires_authorization_and_reports_exit_2(capsys) -> None:
    from main import main

    code = main(["--domain", "example.com", "--passive"])
    assert code == 2
    assert "authorization required" in capsys.readouterr().err


async def test_abort_event_produces_partial_aborted_report() -> None:
    config = Config()
    config.safety.authorized = True
    abort_event = threading.Event()
    abort_event.set()
    result = await run_scan(
        config,
        "example.com",
        ["subdomain_enum"],
        scan_id="22222222-2222-4222-8222-222222222222",
        abort_event=abort_event,
    )
    assert result.exit_code == 3
    assert result.aborted is True
    assert result.report["summary"]["aborted"] is True
    assert result.phase_results[0].status == "failed"
    assert "interrupted" in result.phase_results[0].errors[0]["message"]
