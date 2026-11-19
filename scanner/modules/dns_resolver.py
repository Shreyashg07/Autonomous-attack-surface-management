"""DNS record resolution for every discovered hostname."""

from __future__ import annotations

import asyncio
import ipaddress

import dns.asyncresolver
import dns.exception
import dns.resolver

from core.base import BaseModule
from core.models import DnsRecords, ModuleOutcome


def _error_code(exc: BaseException) -> str:
    if isinstance(exc, dns.resolver.NXDOMAIN):
        return "NXDOMAIN"
    if isinstance(exc, dns.resolver.NoAnswer):
        return "NOANSWER"
    if isinstance(exc, dns.resolver.NoNameservers):
        return "NONAMESERVERS"
    if isinstance(exc, (dns.exception.Timeout, asyncio.TimeoutError)):
        return "TIMEOUT"
    if isinstance(exc, dns.exception.DNSException):
        return type(exc).__name__.upper()
    return type(exc).__name__.upper()


def _is_hard_error(exc: BaseException) -> bool:
    return not isinstance(exc, (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer))


class DnsResolverModule(BaseModule):
    name = "dns_resolver"
    phase_order = 2
    requires = ("subdomain_enum",)

    async def run(self) -> ModuleOutcome:
        ctx = self.ctx
        cfg = ctx.config
        outcome = ModuleOutcome()
        resolver = dns.asyncresolver.Resolver(configure=True)
        resolver.timeout = cfg.dns.timeout
        resolver.lifetime = cfg.dns.lifetime
        if cfg.dns.nameservers:
            resolver.nameservers = list(cfg.dns.nameservers)

        overrides = ctx.resolver.overrides
        semaphore = asyncio.Semaphore(max(1, min(cfg.scan.concurrency, 20)))
        assets = ctx.store.assets()

        async def process(hostname: str) -> None:
            async with semaphore:
                ctx.check_deadline()
                records = DnsRecords()
                errors: dict[str, str] = {}
                lookup_errors: dict[str, str] = {}
                blocked_ips: list[str] = []
                override = overrides.get(hostname)

                if override:
                    for raw_ip in override:
                        ip = str(ipaddress.ip_address(raw_ip))
                        if ipaddress.ip_address(ip).version == 6:
                            records.aaaa.append(ip)
                        else:
                            records.a.append(ip)
                    status = "resolved"
                    error_code = None
                else:
                    a_task = self._lookup(resolver, hostname, "A")
                    aaaa_task = self._lookup(resolver, hostname, "AAAA")
                    cname_task = self._lookup(resolver, hostname, "CNAME")
                    tasks = [a_task, aaaa_task, cname_task]
                    if hostname == ctx.root_domain:
                        tasks.extend(
                            [
                                self._lookup(resolver, hostname, "MX", many=True),
                                self._lookup(resolver, hostname, "NS"),
                            ]
                        )
                    results = await asyncio.gather(*tasks, return_exceptions=True)

                    for rtype, value in zip(
                        ["A", "AAAA", "CNAME"], results[:3], strict=False
                    ):
                        if isinstance(value, BaseException):
                            lookup_errors[rtype] = _error_code(value)
                            if _is_hard_error(value):
                                errors[rtype] = lookup_errors[rtype]
                        else:
                            if rtype == "A":
                                records.a = list(value)
                            elif rtype == "AAAA":
                                records.aaaa = list(value)
                            else:
                                records.cname = list(value)
                    if len(results) > 3:
                        mx_result = results[3]
                        ns_result = results[4]
                        if isinstance(mx_result, BaseException):
                            if _is_hard_error(mx_result):
                                errors["MX"] = _error_code(mx_result)
                        else:
                            records.mx = list(mx_result)
                        if isinstance(ns_result, BaseException):
                            if _is_hard_error(ns_result):
                                errors["NS"] = _error_code(ns_result)
                        else:
                            records.ns = list(ns_result)

                    ips = records.a + records.aaaa
                    if ips:
                        status = "resolved"
                        error_code = None
                    elif records.cname:
                        status = "unresolved"
                        error_code = "CNAME_ONLY"
                    else:
                        status = "unresolved"
                        error_code = (
                            lookup_errors.get("A")
                            or lookup_errors.get("AAAA")
                            or "NO_DATA"
                        )

                ip_addresses = list(dict.fromkeys(records.a + records.aaaa))
                for ip in ip_addresses:
                    if not ctx.scope.is_ip_allowed(ip):
                        blocked_ips.append(ip)
                if blocked_ips:
                    outcome.warn(
                        f"{hostname} resolves to address(es) outside allowed scope: "
                        f"{', '.join(blocked_ips)}"
                    )

                ctx.store.set_dns(hostname, records, ip_addresses)
                asset = ctx.store.ensure(hostname)
                outcome.findings[asset.asset_id] = {
                    "hostname": hostname,
                    "status": status,
                    "records": records.to_dict(),
                    "ip_addresses": ip_addresses,
                    "error_code": error_code,
                    "errors": errors,
                    "blocked_ip_addresses": blocked_ips,
                }
                outcome.counts["resolved" if status == "resolved" else "unresolved"] = (
                    outcome.counts.get("resolved" if status == "resolved" else "unresolved", 0)
                    + 1
                )
                if errors:
                    outcome.counts["hosts_with_dns_errors"] = (
                        outcome.counts.get("hosts_with_dns_errors", 0) + 1
                    )
                if blocked_ips:
                    outcome.counts["hosts_with_blocked_ips"] = (
                        outcome.counts.get("hosts_with_blocked_ips", 0) + 1
                    )

        await asyncio.gather(*(process(asset.hostname) for asset in assets))
        outcome.counts["total_hosts"] = len(assets)
        if outcome.counts.get("hosts_with_dns_errors"):
            outcome.status = "partial"
        return outcome

    async def _lookup(
        self,
        resolver: dns.asyncresolver.Resolver,
        hostname: str,
        rdtype: str,
        many: bool = False,
    ):
        answer = await resolver.resolve(hostname, rdtype)
        if rdtype == "MX":
            return [
                f"{record.preference} {record.exchange.to_text(omit_final_dot=True)}"
                for record in answer
            ]
        if rdtype == "CNAME":
            return [record.to_text(omit_final_dot=True) for record in answer]
        if rdtype == "NS":
            return [record.to_text(omit_final_dot=True) for record in answer]
        return [record.address for record in answer]


