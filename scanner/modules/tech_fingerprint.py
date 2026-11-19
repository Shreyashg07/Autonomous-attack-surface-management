"""Version-aware technology fingerprinting from HTTP evidence and nmap banners."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from core.base import BaseModule
from core.models import HttpObservation, ModuleOutcome, Technology
from utils.validators import normalize_whitespace, truncate

_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z._+\-]{0,39}$")
_GENERIC_SERVICES = {
    "",
    "unknown",
    "tcpwrapped",
    "http",
    "https",
    "http-proxy",
    "https-alt",
    "ssl/http",
    "http?",
}
_RULE_CONFIDENCE = {"high", "medium", "low"}


@dataclass
class _Rule:
    kind: str
    pattern: re.Pattern[str]
    name: str | None
    confidence: str
    raw_pattern: str


@dataclass
class _TechnologyDef:
    name: str
    cpe: str | None
    aliases: set[str]
    rules: list[_Rule] = field(default_factory=list)


def _normalize_key(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().lower())


def _sanitize_version(raw: str | None) -> str | None:
    if not raw:
        return None
    version = raw.strip().strip(".")
    if not version or not _VERSION_RE.match(version):
        return None
    return version


def _snippet(text: str, start: int, end: int, limit: int = 180) -> str:
    left = max(0, start - 40)
    right = min(len(text), end + 40)
    return normalize_whitespace(text[left:right], limit)


def _evidence(rule: _Rule, observation: HttpObservation, match: re.Match[str]) -> str:
    if rule.kind == "header":
        value = observation.headers.get((rule.name or "").lower(), "")
        return f"Header {rule.name}: {truncate(value, 180)}"
    if rule.kind == "cookie":
        value = observation.headers.get("set-cookie", "")
        return f"Cookie header: {truncate(value, 180)}"
    if rule.kind == "body":
        return f"Body match: {_snippet(observation.body_sample, match.start(), match.end())}"
    if rule.kind == "title":
        return f"Page title: {truncate(observation.page_title or '', 180)}"
    if rule.kind == "url":
        return f"URL: {truncate(observation.final_url or observation.url, 180)}"
    return f"Matched {rule.kind}"


def _rule_text(rule: _Rule, observation: HttpObservation) -> str:
    if rule.kind == "header":
        return observation.headers.get((rule.name or "").lower(), "")
    if rule.kind == "cookie":
        return observation.headers.get("set-cookie", "")
    if rule.kind == "body":
        return observation.body_sample or ""
    if rule.kind == "title":
        return observation.page_title or ""
    if rule.kind == "url":
        return f"{observation.url} {observation.final_url or ''}"
    return ""


class TechnologyFingerprintModule(BaseModule):
    name = "tech_fingerprint"
    phase_order = 5
    requires = ("http_probe",)

    async def run(self) -> ModuleOutcome:
        ctx = self.ctx
        outcome = ModuleOutcome()
        catalog_path = self._resolve_catalog_path()
        try:
            technologies, invalid_rules = self._load_catalog(catalog_path)
        except (OSError, ValueError, yaml.YAMLError) as exc:
            outcome.status = "failed"
            outcome.error(f"technology catalog could not be loaded: {exc}")
            self.log.error("technology catalog error: %s", exc)
            return outcome

        outcome.counts["catalog_technologies"] = len(technologies)
        outcome.counts["rules_loaded"] = sum(len(item.rules) for item in technologies)
        if invalid_rules:
            outcome.status = "partial"
            outcome.counts["invalid_rules"] = invalid_rules
            outcome.warn(f"{invalid_rules} invalid fingerprint rule(s) were skipped")

        alias_map: dict[str, _TechnologyDef] = {}
        for definition in technologies:
            alias_map[_normalize_key(definition.name)] = definition
            for alias in definition.aliases:
                alias_map[_normalize_key(alias)] = definition

        total = 0
        hosts_with_tech = 0
        for asset in ctx.store.assets():
            detected: dict[tuple[str, str], Technology] = {}

            def add(
                candidate: Technology,
                bucket: dict[tuple[str, str], Technology] = detected,
            ) -> None:
                name_key = candidate.name.lower()
                version_key = (candidate.version or "").lower()
                if not version_key:
                    for existing_key, existing in bucket.items():
                        if existing_key[0] == name_key:
                            existing.evidence = self._merge_evidence(
                                existing.evidence, candidate.evidence
                            )
                            if self._confidence_rank(
                                candidate.confidence
                            ) > self._confidence_rank(existing.confidence):
                                existing.confidence = candidate.confidence
                            return
                    bucket[(name_key, "")] = candidate
                    return
                unversioned = bucket.pop((name_key, ""), None)
                if unversioned is not None:
                    candidate.evidence = self._merge_evidence(
                        candidate.evidence, unversioned.evidence
                    )
                    if self._confidence_rank(
                        unversioned.confidence
                    ) > self._confidence_rank(candidate.confidence):
                        candidate.confidence = unversioned.confidence
                key = (name_key, version_key)
                existing = bucket.get(key)
                if existing is None:
                    bucket[key] = candidate
                    return
                if self._confidence_rank(candidate.confidence) > self._confidence_rank(
                    existing.confidence
                ):
                    candidate.evidence = self._merge_evidence(
                        candidate.evidence, existing.evidence
                    )
                    bucket[key] = candidate
                else:
                    existing.evidence = self._merge_evidence(
                        existing.evidence, candidate.evidence
                    )
                    existing.cpe = existing.cpe or candidate.cpe

            for observation in asset.http_information:
                if observation.status_code is None:
                    continue
                for definition in technologies:
                    for rule in definition.rules:
                        text = _rule_text(rule, observation)
                        if not text:
                            continue
                        match = rule.pattern.search(text)
                        if not match:
                            continue
                        version = _sanitize_version(match.groupdict().get("version"))
                        method = rule.kind if rule.kind != "header" else f"header:{rule.name}"
                        if rule.kind == "cookie":
                            method = "cookie"
                        add(
                            Technology(
                                name=definition.name,
                                version=version,
                                detection_method=method,
                                evidence=_evidence(rule, observation, match),
                                confidence=rule.confidence,
                                cpe=definition.cpe,
                            )
                        )

            used_nmap = False
            for service in asset.detected_services:
                product = (service.product or "").strip()
                service_name = (service.service or "").strip()
                key_candidates = [value for value in (product, service_name) if value]
                definition = None
                for candidate in key_candidates:
                    definition = alias_map.get(_normalize_key(candidate))
                    if definition is not None:
                        break
                generic = _normalize_key(service_name) in _GENERIC_SERVICES and not product
                if generic:
                    continue
                if definition is None and not product:
                    continue
                name = definition.name if definition else product
                if not name:
                    continue
                cpe = service.cpe or (definition.cpe if definition else None)
                version = _sanitize_version(service.version)
                if definition is None and not version and not cpe:
                    continue
                existing_same_name = [
                    item for item in detected.values() if item.name.lower() == name.lower()
                ]
                if existing_same_name:
                    existing = existing_same_name[0]
                    if existing.version is None and version:
                        existing.version = version
                        existing.detection_method = (
                            f"{existing.detection_method}+nmap_service"
                        )
                        existing.evidence = truncate(
                            f"{existing.evidence}; nmap -sV: {name} {version}", 500
                        )
                        existing.cpe = existing.cpe or cpe
                        used_nmap = True
                    continue
                confidence = "high" if version else "medium"
                evidence = f"nmap -sV: {name}"
                if version:
                    evidence += f" {version}"
                add(
                    Technology(
                        name=name,
                        version=version,
                        detection_method="nmap_service",
                        evidence=truncate(evidence, 300),
                        confidence=confidence,
                        cpe=cpe,
                    )
                )
                used_nmap = True

            if detected:
                values = sorted(
                    detected.values(), key=lambda item: (item.name.lower(), item.version or "")
                )
                ctx.store.add_technologies(asset.hostname, values)
                hosts_with_tech += 1
                total += len(values)
                outcome.findings[asset.asset_id] = {
                    "hostname": asset.hostname,
                    "technologies": [item.to_dict() for item in values],
                }
            if used_nmap:
                outcome.counts["nmap_services_used"] = (
                    outcome.counts.get("nmap_services_used", 0) + 1
                )

        outcome.counts["technologies_detected"] = total
        outcome.counts["hosts_with_technologies"] = hosts_with_tech
        return outcome

    def _resolve_catalog_path(self) -> Path:
        configured = self.ctx.config.tech.catalog
        if configured.is_absolute():
            return configured
        cwd_candidate = Path.cwd() / configured
        if cwd_candidate.is_file():
            return cwd_candidate
        project_candidate = Path(__file__).resolve().parent.parent / configured
        return project_candidate

    def _load_catalog(self, path: Path) -> tuple[list[_TechnologyDef], int]:
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or not isinstance(payload.get("technologies"), list):
            raise ValueError("catalog must contain a 'technologies' list")
        definitions: list[_TechnologyDef] = []
        invalid = 0
        for entry in payload["technologies"]:
            if not isinstance(entry, dict) or not entry.get("name"):
                invalid += 1
                continue
            name = str(entry["name"]).strip()
            cpe = str(entry["cpe"]).strip() if entry.get("cpe") else None
            aliases = entry.get("aliases") or []
            if not isinstance(aliases, list):
                raise ValueError(f"aliases for {name} must be a list")
            definition = _TechnologyDef(
                name=name,
                cpe=cpe,
                aliases={_normalize_key(str(alias)) for alias in aliases if str(alias).strip()},
            )
            rules = entry.get("rules") or []
            if not isinstance(rules, list):
                raise ValueError(f"rules for {name} must be a list")
            for raw_rule in rules:
                if not isinstance(raw_rule, dict):
                    invalid += 1
                    continue
                kind = str(raw_rule.get("type") or "").strip().lower()
                pattern = str(raw_rule.get("pattern") or "")
                confidence = str(raw_rule.get("confidence") or "medium").strip().lower()
                header_name = raw_rule.get("name")
                if kind not in {"header", "cookie", "body", "title", "url"}:
                    invalid += 1
                    continue
                if kind == "header" and not header_name:
                    invalid += 1
                    continue
                if not pattern or confidence not in _RULE_CONFIDENCE:
                    invalid += 1
                    continue
                try:
                    compiled = re.compile(pattern, re.IGNORECASE)
                except re.error:
                    invalid += 1
                    continue
                definition.rules.append(
                    _Rule(
                        kind=kind,
                        pattern=compiled,
                        name=str(header_name).lower() if header_name else None,
                        confidence=confidence,
                        raw_pattern=pattern,
                    )
                )
            definitions.append(definition)
        return definitions, invalid

    @staticmethod
    def _merge_evidence(primary: str, secondary: str) -> str:
        if not secondary or secondary in primary:
            return primary
        return truncate(f"{primary}; {secondary}", 500)

    @staticmethod
    def _confidence_rank(value: str) -> int:
        return {"low": 1, "medium": 2, "high": 3}.get(value, 0)
