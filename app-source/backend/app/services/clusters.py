"""Which access points form an Instant / AOS 10 cluster, from the newest `show summary` reading of each.

A cluster elects one conductor and every member reports that conductor's address, so access points are grouped by the conductor address they
report. Nothing here is guessed beyond that: the role of an AP is "conductor" when the conductor address it reports is its own address and
"member" otherwise; an AP whose summary has not been read is listed separately instead of being placed in a cluster.

What was seen on real hardware: one AP-325 (AOS 10.4.1.9, factory) printing `Conductor IP Address`, `IP Address`, `VC IP Address`,
`Cluster-Security DTLS`, `Number of VC transition`, `Configuration Dirty`, `Allow New APs`, `Managed Via`, `Elected Time`. A member's output has
not been captured (two factory AP-325s did not join each other), so the member side follows the documented meaning of the same labels.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AccessPoint, ApObservation

STALE_AFTER = timedelta(hours=24)
_UNSET = {"", "0.0.0.0", "::", "--", "none"}


def _first(pairs: list[dict], prefix: str) -> str | None:
    for pair in pairs:
        if pair.get("label", "").lower().startswith(prefix.lower()):
            return str(pair.get("value", "")).strip()
    return None


def _set(value: str | None) -> str | None:
    return None if value is None or value.strip().lower() in _UNSET else value.strip()


def facts_from_summary(pairs: list[dict]) -> dict[str, Any]:
    return {
        "own_ip": _set(_first(pairs, "IP Address")),
        "conductor_ip": _set(_first(pairs, "Conductor IP Address")),
        "vc_ip": _set(_first(pairs, "VC IP Address")),
        "dtls": (_first(pairs, "Cluster-Security DTLS") or "").lower() or None,
        "vc_transitions": _first(pairs, "Number of VC transition"),
        "config_dirty": (_first(pairs, "Configuration Dirty") or "").lower() or None,
        "allow_new_aps": (_first(pairs, "Allow New APs") or "").lower() or None,
        "managed_via": _first(pairs, "Managed Via"),
        "elected_time": _first(pairs, "Elected Time"),
    }


def _aware(stamp: datetime) -> datetime:
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)


def build_clusters(db: Session, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    aps = list(db.scalars(select(AccessPoint).order_by(AccessPoint.name, AccessPoint.address)))
    observed = {row.access_point_id: row for row in db.scalars(select(ApObservation).where(ApObservation.kind == "summary"))}
    groups: dict[str, dict[str, Any]] = {}
    unobserved = []
    for ap in aps:
        row = observed.get(ap.id)
        if row is None:
            unobserved.append({"ap_id": ap.id, "name": ap.name, "address": ap.address, "status": ap.status})
            continue
        facts = facts_from_summary(row.data.get("pairs", []))
        own = facts["own_ip"] or ap.address
        conductor = facts["conductor_ip"]
        key = conductor or f"standalone:{ap.address}"
        group = groups.setdefault(key, {"key": key, "conductor_ip": conductor, "vc_ip": None, "members": [], "findings": []})
        role = "unknown" if conductor is None else ("conductor" if conductor == own else "member")
        collected = _aware(row.collected_at)
        group["vc_ip"] = group["vc_ip"] or facts["vc_ip"]
        group["members"].append({
            "ap_id": ap.id, "name": ap.name, "address": ap.address, "status": ap.status, "role": role, "model": ap.model, "firmware_version": ap.firmware_version,
            "observed_at": collected, "stale": now - collected > STALE_AFTER, **{k: facts[k] for k in ("dtls", "vc_transitions", "config_dirty", "allow_new_aps", "managed_via", "elected_time")},
        })
    clusters = []
    for group in groups.values():
        members = group["members"]
        found = group["findings"]
        conductors = [m for m in members if m["role"] == "conductor"]
        if group["conductor_ip"] is None:
            found.append({"severity": "info", "text": "This AP did not report a conductor address, so it is shown on its own."})
        elif len(members) > 1 and not conductors:
            found.append({"severity": "info", "text": f"The conductor ({group['conductor_ip']}) is not in this inventory or has not been read; add or refresh it to see its data."})
        if len(conductors) > 1:
            found.append({"severity": "warning", "text": "More than one access point in this group says it is the conductor."})
        for m in members:
            who = m["name"] or m["address"]
            if m["config_dirty"] == "enable":
                found.append({"severity": "warning", "text": f"{who} reports 'Configuration Dirty: enable' (its own wording)."})
            if m["dtls"] == "disable":
                found.append({"severity": "warning", "text": f"{who} reports Cluster-Security DTLS disabled: cluster traffic is not protected by DTLS."})
            if m["allow_new_aps"] == "enable":
                found.append({"severity": "info", "text": f"{who} reports 'Allow New APs: enable': new access points may be allowed to join."})
            if m["vc_transitions"] not in (None, "", "0"):
                found.append({"severity": "info", "text": f"{who}: the conductor role has moved {m['vc_transitions']} time(s) (the AP's own counter)."})
            if m["managed_via"] and m["managed_via"].lower() != "local":
                found.append({"severity": "info", "text": f"{who} says it is managed via {m['managed_via']}, so its configuration belongs to that service."})
            if m["stale"]:
                found.append({"severity": "info", "text": f"{who}: the reading is more than a day old."})
        group["size"] = len(members)
        group["conductor_in_inventory"] = bool(conductors)
        clusters.append(group)
    clusters.sort(key=lambda g: (-g["size"], g["key"]))
    return {
        "generated_at": now,
        "clusters": clusters,
        "unobserved": unobserved,
        "notice": ("Grouped by the conductor address each access point reports in `show summary`. A cluster is only as complete as the readings: "
                   "an access point that has not been read is listed separately. Joining, leaving and re-electing a conductor are not offered here: "
                   "those commands have not been checked on hardware."),
    }
