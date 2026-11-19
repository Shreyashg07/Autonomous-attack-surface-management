"""Shared context and module protocol."""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from config import Config
from core.models import ModuleOutcome
from core.net_guard import SafeResolver
from core.result_merger import AssetStore
from core.scope_validator import ScopeValidator

if TYPE_CHECKING:  # pragma: no cover
    pass


class ScanAborted(Exception):
    """Raised when the global scan deadline has been exceeded."""


@dataclass
class ScanContext:
    config: Config
    scan_id: str
    root_domain: str
    scope: ScopeValidator
    store: AssetStore
    resolver: SafeResolver
    logger: logging.Logger
    started_monotonic: float = field(default_factory=time.monotonic)
    deadline_monotonic: float = 0.0
    refresh_cache: bool = False
    abort_event: threading.Event | None = None

    def remaining_seconds(self) -> float:
        return max(0.0, self.deadline_monotonic - time.monotonic())

    def check_deadline(self) -> None:
        if self.abort_event is not None and self.abort_event.is_set():
            raise ScanAborted("scan interrupted by operator")
        if self.remaining_seconds() <= 0:
            raise ScanAborted("global scan deadline exceeded")


class BaseModule:
    name: str = "base"
    phase_order: int = 0
    requires: tuple[str, ...] = ()

    def __init__(self, ctx: ScanContext) -> None:
        self.ctx = ctx
        self.log = ctx.logger

    async def run(self) -> ModuleOutcome:
        raise NotImplementedError

    def module_timeout(self, fallback: float) -> float:
        remaining = self.ctx.remaining_seconds()
        if remaining <= 0:
            raise ScanAborted("global scan deadline exceeded")
        return min(fallback, remaining)
