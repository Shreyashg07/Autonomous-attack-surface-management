from __future__ import annotations

import pytest

from core.scope_validator import (
    BlockedAddressError,
    OutOfScopeError,
    ScopeValidator,
)


def test_scope_requires_strict_suffix() -> None:
    scope = ScopeValidator("example.com")
    assert scope.require_in_scope("WWW.Example.com.") == "www.example.com"
    with pytest.raises(OutOfScopeError):
        scope.require_in_scope("evil-example.com")
    with pytest.raises(OutOfScopeError):
        scope.validate_url("https://example.com.evil.tld/")


def test_private_ips_blocked_without_lab_mode() -> None:
    scope = ScopeValidator("example.com")
    with pytest.raises(BlockedAddressError):
        scope.require_allowed_ip("127.0.0.1")
    with pytest.raises(BlockedAddressError):
        scope.require_allowed_ip("10.0.0.1")
    assert scope.require_allowed_ip("8.8.8.8") == "8.8.8.8"


def test_lab_mode_allows_only_listed_cidrs() -> None:
    scope = ScopeValidator(
        "lab.test", lab_mode=True, allowed_cidrs=["127.0.0.0/8"]
    )
    assert scope.require_allowed_ip("127.0.0.1") == "127.0.0.1"
    with pytest.raises(BlockedAddressError):
        scope.require_allowed_ip("192.168.1.10")


def test_cloud_metadata_always_blocked_even_in_lab_mode() -> None:
    scope = ScopeValidator(
        "lab.test",
        lab_mode=True,
        allowed_cidrs=["169.254.0.0/16", "fd00::/8"],
    )
    with pytest.raises(BlockedAddressError):
        scope.require_allowed_ip("169.254.169.254")
    with pytest.raises(BlockedAddressError):
        scope.require_allowed_ip("fd00:ec2::254")


def test_lab_mode_requires_allowed_cidrs() -> None:
    with pytest.raises(BlockedAddressError):
        ScopeValidator("lab.test", lab_mode=True)
