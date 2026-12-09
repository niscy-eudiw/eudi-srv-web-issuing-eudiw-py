# coding: latin-1
###############################################################################
# Copyright (c) 2026 European Commission
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
###############################################################################
"""In-process APScheduler running the purge of expired in-memory entries and,
when there is something to sweep, the nightly status sweep."""

from __future__ import annotations

import atexit
import logging
from typing import Optional

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from app.core.config import CONFIGURATION
from app.repositories.offer_store import purge_expired
from app.repositories.status_store import db_enabled
from app.services.nightly_sweep import run_sweep

logger = logging.getLogger(__name__)

#: Minutes between two purges when ``expiry.cleanup_interval`` is not set.
DEFAULT_CLEANUP_INTERVAL = 60

_scheduler: Optional[BackgroundScheduler] = None


def sweep_enabled() -> bool:
    """Tells whether the nightly status sweep has anything to do.

    It reads the status database, asks the status validator and revokes
    through the status list service, so it needs all three: the database
    (:func:`~app.repositories.status_store.db_enabled`),
    ``revocation.enabled`` and ``status_validator.enabled``.

    Returns:
        ``True`` when the sweep must be scheduled.
    """
    revocation = CONFIGURATION.get("revocation") or {}
    status_validator = CONFIGURATION.get("status_validator") or {}
    return (
        db_enabled(CONFIGURATION)
        and bool(revocation.get("enabled", True))
        and bool(status_validator.get("enabled", False))
    )


def start_scheduler() -> BackgroundScheduler:
    """Starts the background scheduler inside this Flask process.

    It purges expired offers, revocation requests and sessions every
    ``expiry.cleanup_interval`` minutes (default
    :data:`DEFAULT_CLEANUP_INTERVAL`) and, when :func:`sweep_enabled`, runs
    the nightly status sweep at 2:00am.

    Safe to call once at start-up for a single-process deployment;
    subsequent calls return the already running scheduler.

    Returns:
        The running scheduler.
    """
    global _scheduler
    if _scheduler is not None:
        return _scheduler

    _scheduler = BackgroundScheduler()
    sweep = sweep_enabled()
    if sweep:
        _scheduler.add_job(
            run_sweep,
            trigger=CronTrigger(hour=2, minute=00),
            id="nightly_status_sweep",
            max_instances=1,
            coalesce=True,
        )
    cleanup_interval = CONFIGURATION["expiry"].get("cleanup_interval", DEFAULT_CLEANUP_INTERVAL)
    _scheduler.add_job(
        purge_expired,
        trigger=IntervalTrigger(minutes=cleanup_interval),
        id="purge_expired",
        max_instances=1,
        coalesce=True,
    )
    _scheduler.start()
    atexit.register(_scheduler.shutdown, wait=False)
    sweep_text = "nightly sweep daily at 2:00am" if sweep else "no nightly sweep"
    logger.info(f"Scheduler started ({sweep_text}, purge of expired entries every {cleanup_interval} min).")
    return _scheduler
