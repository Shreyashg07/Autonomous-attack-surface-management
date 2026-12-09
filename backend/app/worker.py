from __future__ import annotations

import asyncio
import logging

from app.core.config import settings
from app.core.logging import configure_logging
from app.db.init_db import initialize_database
from app.db.session import AsyncSessionLocal
from app.services.notifications import deliver_pending_notifications
from app.services.scanning import claim_job, run_scan_job, run_scheduler_tick

logger = logging.getLogger(__name__)


async def worker_loop(stop_event: asyncio.Event | None = None) -> None:
    stop = stop_event or asyncio.Event()
    await initialize_database()
    logger.info("scan worker started")
    while not stop.is_set():
        try:
            async with AsyncSessionLocal() as session:
                job = await claim_job(session)
            if job is not None:
                logger.info("running scan job %s for domain %s", job.id, job.domain_id)
                await run_scan_job(job.id)
                continue

            async with AsyncSessionLocal() as session:
                await run_scheduler_tick(session)
            async with AsyncSessionLocal() as session:
                await deliver_pending_notifications(session)
        except Exception:
            logger.exception("worker loop iteration failed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=settings.worker_poll_seconds)
        except TimeoutError:
            pass
    logger.info("scan worker stopped")


def main() -> None:
    configure_logging()
    try:
        asyncio.run(worker_loop())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
