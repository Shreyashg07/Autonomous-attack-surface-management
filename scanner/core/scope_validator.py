"""Strict scope and destination policy.

Everything that leaves the scanner (HTTP, TLS, ports) must pass through this
validator. Scope is a label-suffix match, so `evil-example.com` never matches
`example.com`.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from utils.validators import (
    ParsedUrl,
    ValidationError,
    host_in_scope,
    is_ip_literal,
    normalize_hostname,
    validate_http_url,
)


class ScopeError(Exception):
    """Base class for scope/policy refusals."""


class OutOfScopeError(ScopeError):
    pass


class BlockedAddressError(ScopeError):
    pass


# Defense-in-depth: even if `is_global` changes across Python versions, these
# addresses must never be connected to by the scanner.
_ALWAYS_BLOCKED = tuple(
    ipaddress.ip_network(network, strict=False)
    for network in (
        "169.254.169.254/32",   # cloud instance metadata (IPv4)
        "169.254.170.2/32",     # ECS task metadata
        "100.100.100.200/32",   # Alibaba Cloud metadata
        "168.63.129.16/32",     # Azure platform endpoint
        "fd00:ec2::254/128",    # AWS IMDS (IPv6)
    )
)


class ScopeValidator:
    def __init__(
        self,
        root_domain: str,
        lab_mode: bool = False,
        allowed_cidrs: Iterable[str] = (),
    ) -> None:
        try:
            self.root_domain = normalize_hostname(root_domain)
        except ValidationError as exc:
            raise OutOfScopeError(f"invalid root domain: {root_domain!r}") from exc
        self.lab_mode = lab_mode
        self.allowed_networks = tuple(
            ipaddress.ip_network(value, strict=False) for value in allowed_cidrs
        )
        if lab_mode and not self.allowed_networks:
            raise BlockedAddressError("lab mode requires at least one allowed CIDR")

    def is_in_scope(self, hostname: str) -> bool:
        try:
            host = normalize_hostname(hostname)
        except ValidationError:
            return False
        return host_in_scope(host, self.root_domain)

    def require_in_scope(self, hostname: str) -> str:
        try:
            host = normalize_hostname(hostname)
        except ValidationError as exc:
            raise OutOfScopeError(f"invalid hostname: {hostname!r}") from exc
        if not host_in_scope(host, self.root_domain):
            raise OutOfScopeError(f"hostname {host!r} is outside scope {self.root_domain!r}")
        return host

    def validate_url(self, url: str) -> ParsedUrl:
        try:
            parsed = validate_http_url(url)
        except ValidationError as exc:
            raise OutOfScopeError(str(exc)) from exc
        if not host_in_scope(parsed.host, self.root_domain):
            raise OutOfScopeError(f"URL host {parsed.host!r} is outside scope")
        return parsed

    def validate_ip(self, value: str) -> str:
        try:
            address = ipaddress.ip_address(value.strip().strip("[]"))
        except ValueError as exc:
            raise BlockedAddressError(f"invalid IP address: {value!r}") from exc
        return str(address)

    def is_ip_allowed(self, value: str) -> bool:
        try:
            address = ipaddress.ip_address(value.strip().strip("[]"))
        except ValueError:
            return False
        if any(address in network for network in _ALWAYS_BLOCKED):
            return False
        if address.is_global:
            return True
        if self.lab_mode and any(address in network for network in self.allowed_networks):
            return True
        return False

    def require_allowed_ip(self, value: str) -> str:
        address = self.validate_ip(value)
        if not self.is_ip_allowed(address):
            scope = "lab allowlist" if self.lab_mode else "public scope"
            raise BlockedAddressError(f"IP {address} is not allowed by {scope}")
        return address

    def require_allowed_ips(self, values: Iterable[str]) -> list[str]:
        addresses = list(values)
        if not addresses:
            raise BlockedAddressError("hostname resolved to no addresses")
        validated = [self.require_allowed_ip(item) for item in addresses]
        return list(dict.fromkeys(validated))

    def describe(self) -> dict[str, object]:
        return {
            "root_domain": self.root_domain,
            "lab_mode": self.lab_mode,
            "allowed_cidrs": [str(network) for network in self.allowed_networks],
            "blocks_ip_literals": True,
            "strict_hostname_suffix": True,
        }


def ensure_not_ip_literal(hostname: str) -> None:
    if is_ip_literal(hostname):
        raise OutOfScopeError("IP literals are not valid scan targets")
