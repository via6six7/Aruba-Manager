#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import uuid
from pathlib import Path
from typing import Any

RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
FQDN_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
TIMEZONE_RE = re.compile(r"[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*")


def _is_rfc1918(network: ipaddress._BaseNetwork) -> bool:
    return network.version == 4 and any(network.subnet_of(parent) for parent in RFC1918)


def validate_document(doc: dict[str, Any]) -> dict[str, Any]:
    required = {
        "schema_version",
        "release",
        "instance_id",
        "hostname",
        "fqdn",
        "bind_address",
        "https_port",
        "allowed_hosts",
        "ap_allowed_cidrs",
        "admin_username",
        "bootstrap_admin_password",
        "timezone",
    }
    missing = sorted(required - set(doc))
    if missing:
        raise ValueError("configuration is missing fields: " + ", ".join(missing))
    unknown = sorted(set(doc) - required - {"generated_at"})
    if unknown:
        raise ValueError("configuration contains unsupported fields: " + ", ".join(unknown))
    if doc["schema_version"] != 1 or doc["release"] != "0.1.4":
        raise ValueError("configuration schema or release does not match this appliance")
    try:
        instance_id = str(uuid.UUID(str(doc["instance_id"])))
    except ValueError as exc:
        raise ValueError("instance_id must be a valid UUID") from exc
    hostname = str(doc["hostname"]).lower()
    fqdn = str(doc["fqdn"]).lower()
    if not HOST_LABEL_RE.fullmatch(hostname):
        raise ValueError("invalid hostname")
    if not FQDN_RE.fullmatch(fqdn) or ".." in fqdn:
        raise ValueError("invalid FQDN")
    if fqdn.split(".", 1)[0] != hostname:
        raise ValueError("FQDN first label must match hostname")
    bind = ipaddress.ip_address(doc["bind_address"])
    if bind.version != 4 or bind.is_unspecified or bind.is_multicast or bind.is_loopback:
        raise ValueError("bind_address must be a usable non-loopback IPv4 address")
    port = int(doc["https_port"])
    if not 1024 <= port <= 65535:
        raise ValueError("https_port must be 1024-65535")
    hosts = [str(item).strip().lower() for item in doc["allowed_hosts"] if str(item).strip()]
    if not hosts or len(hosts) > 16 or "*" in hosts or any("/" in host for host in hosts):
        raise ValueError("allowed_hosts cannot be empty, wildcarded, excessive, or contain paths")
    if fqdn not in hosts or str(bind) not in hosts:
        raise ValueError("allowed_hosts must include the FQDN and bind address")
    networks: list[str] = []
    raw_networks = list(doc["ap_allowed_cidrs"])
    if len(raw_networks) > 64:
        raise ValueError("no more than 64 AP management CIDRs are permitted")
    for raw in raw_networks:
        network = ipaddress.ip_network(str(raw), strict=True)
        if not _is_rfc1918(network):
            raise ValueError(f"AP CIDR must be RFC1918 IPv4 space: {network}")
        if network.prefixlen < 16:
            raise ValueError(f"AP CIDR is broader than permitted: {network}")
        networks.append(str(network))
    if not networks:
        raise ValueError("at least one AP management CIDR is required")
    networks = sorted(set(networks))
    admin_username = str(doc["admin_username"])
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", admin_username):
        raise ValueError("invalid administrator username")
    password = str(doc["bootstrap_admin_password"])
    if "\n" in password or "\r" in password or len(password) > 128:
        raise ValueError("bootstrap administrator password contains prohibited characters or is too long")
    if len(password) < 20 or not all(
        (
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        )
    ):
        raise ValueError("bootstrap administrator password does not meet complexity policy")
    timezone = str(doc["timezone"])
    if not TIMEZONE_RE.fullmatch(timezone) or timezone.startswith(("-", ".")) or ".." in timezone:
        raise ValueError("invalid time-zone name")
    zoneinfo = Path("/usr/share/zoneinfo") / timezone
    if not zoneinfo.is_file():
        raise ValueError(f"time-zone is not installed in the appliance: {timezone}")
    normalized = dict(doc)
    normalized["instance_id"] = instance_id
    normalized["hostname"] = hostname
    normalized["fqdn"] = fqdn
    normalized["bind_address"] = str(bind)
    normalized["https_port"] = port
    normalized["allowed_hosts"] = sorted(set(hosts))
    normalized["ap_allowed_cidrs"] = networks
    normalized["admin_username"] = admin_username
    normalized["timezone"] = timezone
    return normalized


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        document = json.loads(args.source.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("configuration root must be a JSON object")
        normalized = validate_document(document)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    args.destination.write_text(json.dumps(normalized, sort_keys=True) + "\n", encoding="utf-8")
    args.destination.chmod(0o600)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
