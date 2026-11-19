"""Passive subdomain enumeration with optional, explicitly authorized brute force."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

import httpx

from core.base import BaseModule, ScanContext
from core.models import ModuleOutcome
from utils.validators import ValidationError, normalize_hostname


def _subprocess_flags() -> int:
    if sys.platform == "win32":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return 0


class SubdomainEnumModule(BaseModule):
    name = "subdomain_enum"
    phase_order = 1
    requires = ()

    async def run(self) -> ModuleOutcome:
        ctx = self.ctx
        outcome = ModuleOutcome()
        cfg = ctx.config

        discovered: dict[str, set[str]] = {}
        attempted_sources: list[str] = []
        succeeded_sources: list[str] = []
        failed_sources: list[str] = []

        def add(hostname: str, source: str) -> bool:
            try:
                host = normalize_hostname(hostname)
            except ValidationError:
                outcome.counts["invalid"] = outcome.counts.get("invalid", 0) + 1
                return False
            if not ctx.scope.is_in_scope(host):
                outcome.counts["out_of_scope"] = outcome.counts.get("out_of_scope", 0) + 1
                return False
            if len(discovered) >= cfg.subdomain.max_results and host not in discovered:
                outcome.warn(
                    f"subdomain result cap reached ({cfg.subdomain.max_results}); "
                    f"ignored {host}"
                )
                return False
            discovered.setdefault(host, set()).add(source)
            return True

        add(ctx.root_domain, "root_domain")

        if cfg.safety.lab_mode:
            for host in cfg.lab.seed_hostnames:
                if add(host, "lab_config"):
                    outcome.counts["seeded"] = outcome.counts.get("seeded", 0) + 1

        if "crtsh" in cfg.subdomain.sources:
            attempted_sources.append("crtsh")
            ctx.check_deadline()
            try:
                hosts = await self._crtsh(ctx, outcome)
                for host, source in hosts:
                    add(host, source)
                succeeded_sources.append("crtsh")
            except Exception as exc:
                failed_sources.append("crtsh")
                outcome.error(f"crt.sh enumeration failed: {exc}", source="crtsh")
                self.log.warning("crt.sh enumeration failed: %s", exc)

        if "subfinder" in cfg.subdomain.sources:
            attempted_sources.append("subfinder")
            if shutil.which("subfinder"):
                ctx.check_deadline()
                try:
                    hosts = await self._subfinder(ctx, outcome)
                    for host, source in hosts:
                        add(host, source)
                    succeeded_sources.append("subfinder")
                except Exception as exc:
                    failed_sources.append("subfinder")
                    outcome.error(f"subfinder failed: {exc}", source="subfinder")
                    self.log.warning("subfinder failed: %s", exc)
            else:
                outcome.warn("subfinder not installed; source skipped")

        if "amass" in cfg.subdomain.sources:
            attempted_sources.append("amass")
            if shutil.which("amass"):
                ctx.check_deadline()
                try:
                    hosts = await self._amass(ctx, outcome)
                    for host, source in hosts:
                        add(host, source)
                    succeeded_sources.append("amass")
                except Exception as exc:
                    failed_sources.append("amass")
                    outcome.error(f"amass failed: {exc}", source="amass")
                    self.log.warning("amass failed: %s", exc)
            else:
                outcome.warn("amass not installed; source skipped")

        if cfg.subdomain.active_bruteforce and not cfg.subdomain.passive_only:
            outcome.warn(
                "active DNS brute force is enabled; use only on assets you are explicitly "
                "authorized to test"
            )
            try:
                for candidate in self._wordlist_candidates(ctx):
                    add(candidate, "bruteforce")
                    if outcome.counts.get("bruteforce_added", 0) >= cfg.subdomain.max_results:
                        break
                    outcome.counts["bruteforce_added"] = (
                        outcome.counts.get("bruteforce_added", 0) + 1
                    )
            except OSError as exc:
                outcome.error(f"failed to read brute-force wordlist: {exc}")

        for hostname, sources in sorted(discovered.items()):
            asset = ctx.store.ensure(hostname)
            for source in sorted(sources):
                if source not in asset.discovery_sources:
                    asset.discovery_sources.append(source)
            outcome.findings[asset.asset_id] = {
                "hostname": hostname,
                "sources": sorted(sources),
                "validated": True,
            }

        outcome.counts.update(
            {
                "discovered": len(discovered),
                "sources_attempted": len(attempted_sources),
                "sources_ok": len(succeeded_sources),
                "sources_failed": len(failed_sources),
            }
        )
        if failed_sources or (cfg.subdomain.sources and not succeeded_sources):
            outcome.status = "partial"
        if discovered and not succeeded_sources and not cfg.safety.lab_mode:
            outcome.status = "partial"
        return outcome

    async def _crtsh(
        self, ctx: ScanContext, outcome: ModuleOutcome
    ) -> list[tuple[str, str]]:
        cfg = ctx.config
        timeout = max(10.0, min(cfg.subdomain.tool_timeout, 60.0))
        results: list[tuple[str, str]] = []
        headers = {"User-Agent": cfg.scan.user_agent, "Accept": "application/json"}
        async with httpx.AsyncClient(
            timeout=timeout, follow_redirects=True, trust_env=True, headers=headers
        ) as client:
            response = await client.get(
                "https://crt.sh/",
                params={"q": f"%.{ctx.root_domain}", "output": "json"},
            )
            response.raise_for_status()
            payload = response.json()
        if not isinstance(payload, list):
            raise ValueError("crt.sh returned an unexpected payload")
        seen: set[str] = set()
        for entry in payload:
            if not isinstance(entry, dict):
                continue
            values = str(entry.get("name_value") or "") + "\n" + str(
                entry.get("common_name") or ""
            )
            for raw in values.splitlines():
                candidate = raw.strip().lower().lstrip("*.")
                if not candidate or candidate in seen:
                    continue
                seen.add(candidate)
                results.append((candidate, "crt.sh"))
        outcome.counts["crtsh_certificates"] = len(payload)
        return results

    async def _run_tool(
        self, args: list[str], timeout: float
    ) -> tuple[str, str, int]:
        process = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            creationflags=_subprocess_flags(),
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
        except TimeoutError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()
            raise TimeoutError(
                f"{Path(args[0]).name} timed out after {timeout:.0f}s"
            ) from None
        except asyncio.CancelledError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()
            raise
        return (
            stdout.decode("utf-8", errors="replace"),
            stderr.decode("utf-8", errors="replace"),
            process.returncode or 0,
        )

    async def _subfinder(
        self, ctx: ScanContext, outcome: ModuleOutcome
    ) -> list[tuple[str, str]]:
        cfg = ctx.config
        direct_sources: dict[str, set[str]] = {}
        stdout, stderr, returncode = await self._run_tool(
            [
                "subfinder",
                "-d",
                ctx.root_domain,
                "-silent",
                "-json",
                "-timeout",
                str(max(5, int(cfg.subdomain.tool_timeout))),
            ],
            self.module_timeout(cfg.subdomain.tool_timeout),
        )
        if returncode != 0 and not stdout.strip():
            raise RuntimeError(stderr.strip() or f"subfinder exit code {returncode}")
        results: list[tuple[str, str]] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            host: str | None = None
            source = "subfinder"
            if line.startswith("{"):
                try:
                    payload = json.loads(line)
                    host = str(payload.get("host") or payload.get("input") or "").strip()
                    source = f"subfinder:{payload.get('source') or 'unknown'}"
                except json.JSONDecodeError:
                    continue
            else:
                host = line
            if not host:
                continue
            candidate = host.lower().lstrip("*.")
            results.append((candidate, "subfinder"))
            direct_sources.setdefault(candidate, set()).add(source)
        outcome.counts["subfinder_records"] = len(results)
        if direct_sources:
            outcome.metadata["subfinder_sources"] = {
                host: sorted(sources) for host, sources in sorted(direct_sources.items())
            }
        return results

    async def _amass(
        self, ctx: ScanContext, outcome: ModuleOutcome
    ) -> list[tuple[str, str]]:
        cfg = ctx.config
        stdout, stderr, returncode = await self._run_tool(
            ["amass", "enum", "-passive", "-d", ctx.root_domain, "-silent"],
            self.module_timeout(cfg.subdomain.tool_timeout),
        )
        if returncode != 0 and not stdout.strip():
            raise RuntimeError(stderr.strip() or f"amass exit code {returncode}")
        results: list[tuple[str, str]] = []
        for line in stdout.splitlines():
            candidate = line.strip().lower().lstrip("*.")
            if not candidate or " " in candidate:
                continue
            results.append((candidate, "amass"))
        outcome.counts["amass_records"] = len(results)
        return results

    def _wordlist_candidates(self, ctx: ScanContext) -> Iterable[str]:
        assert ctx.config.subdomain.wordlist is not None
        words = ctx.config.subdomain.wordlist.read_text(encoding="utf-8", errors="replace")
        for raw in words.splitlines():
            word = raw.strip().lower()
            if not word or word.startswith("#"):
                continue
            if "." in word:
                yield word
            else:
                yield f"{word}.{ctx.root_domain}"
