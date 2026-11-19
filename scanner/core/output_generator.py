"""Report assembly and atomic JSON output."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from config import Config
from core.models import PhaseResult, asset_id_for
from core.result_merger import AssetStore
from core.version import SCANNER_NAME, SCANNER_VERSION, SCHEMA_VERSION


def build_report(
    *,
    scan_id: str,
    target_domain: str,
    config: Config,
    phase_results: list[PhaseResult],
    store: AssetStore,
    started_at: str,
    finished_at: str,
    duration_seconds: float,
    requested_modules: list[str],
    executed_modules: list[str],
    aborted: bool,
    cve_checked: bool,
    cve_feed_available: bool | None,
    extra_configuration: dict[str, Any] | None = None,
) -> dict[str, Any]:
    module_status = {phase.phase: phase.status for phase in phase_results}
    summary = store.summary(
        module_status=module_status,
        cve_checked=cve_checked,
        cve_feed_available=cve_feed_available,
        duration_seconds=duration_seconds,
    )
    summary["aborted"] = aborted
    configuration = config.snapshot(
        {
            "requested_modules": requested_modules,
            "executed_modules": executed_modules,
            "scan_started_at": started_at,
            "scan_finished_at": finished_at,
            **(extra_configuration or {}),
        }
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "scanner_name": SCANNER_NAME,
        "scanner_version": SCANNER_VERSION,
        "scan_id": scan_id,
        "scan_timestamp": started_at,
        "target_domain": target_domain,
        "scan_configuration": configuration,
        "summary": summary,
        "phase_results": [phase.to_dict() for phase in phase_results],
        "assets": [asset.to_dict() for asset in store.assets()],
    }


def default_report_path(output_dir: Path, target_domain: str, scan_id: str, started_at: str) -> Path:
    safe_domain = re.sub(r"[^a-z0-9.-]", "_", target_domain.lower())
    timestamp = re.sub(r"[^0-9T]", "", started_at) or "unknown"
    return output_dir / f"aegis_{safe_domain}_{timestamp}_{scan_id[:8]}.json"


def write_report(report: dict[str, Any], path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return path


def stable_asset_id(hostname: str) -> str:
    return asset_id_for(hostname)
