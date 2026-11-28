"""Storing the newest live readings (show summary facts, show clients) of an access point.

The parsing lives in `app.adapters.tables` (pure functions, read its docstring for what was and was not seen on real
hardware); this module only keeps and loads the results. Names are re-exported for callers.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adapters.tables import CLIENT_FIELDS, analyze_clients, parse_dash_tables, parse_summary_facts  # noqa: F401
from app.models import AccessPoint, ApObservation, utcnow

# ----------------------------------------------------------------------------------------------- storage


def store_observation(db: Session, ap: AccessPoint, kind: str, data: dict[str, Any], now: datetime | None = None) -> ApObservation:
    row = db.scalar(select(ApObservation).where(ApObservation.access_point_id == ap.id, ApObservation.kind == kind))
    stamp = now or utcnow()
    if row is None:
        row = ApObservation(access_point_id=ap.id, kind=kind, collected_at=stamp, data=data)
        db.add(row)
    else:
        row.collected_at, row.data = stamp, data
    db.flush()
    return row


def load_observations(db: Session, ap_id: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for row in db.scalars(select(ApObservation).where(ApObservation.access_point_id == ap_id)):
        collected = row.collected_at if row.collected_at.tzinfo else row.collected_at.replace(tzinfo=timezone.utc)
        out[row.kind] = {"collected_at": collected, **row.data}
    return out
