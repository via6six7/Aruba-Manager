from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models import Job


def enqueue_job(
    db: Session,
    *,
    job_type: str,
    access_point_id: str | None,
    requested_by: str | None,
    payload: dict[str, Any] | None = None,
) -> Job:
    job = Job(
        job_type=job_type,
        access_point_id=access_point_id,
        requested_by=requested_by,
        payload=payload or {},
        not_before=datetime.now(timezone.utc),
    )
    db.add(job)
    db.flush()
    return job
