from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditEvent


def record_event(
    db: Session,
    *,
    action: str,
    actor_user_id: str | None = None,
    object_type: str | None = None,
    object_id: str | None = None,
    success: bool = True,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    event = AuditEvent(
        actor_user_id=actor_user_id,
        action=action,
        object_type=object_type,
        object_id=object_id,
        success=success,
        details=details or {},
    )
    db.add(event)
    return event
