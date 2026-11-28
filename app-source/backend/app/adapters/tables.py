"""What the manager reads *live* from an access point's `show summary` and `show clients`.

`show summary` layout is taken from two real AP-325 captures (Instant 8.10.0.24 and AOS 10.4.1.9): "Label :value" lines
plus titled tables ("N Title", rule, header, rule, rows) whose cells can be blank, so columns are cut at the dash runs
under the header. Anything that looks like a secret is dropped before it is stored: a label naming a key/secret/
password/hash/psk/token/community loses its value, and a table column with such a header is removed (the real
capture printed the cluster Conductor Key and the internal RADIUS key this way).

`show clients` has NEVER been captured in this project. Its table is therefore read by its own header row, mapping
the header names it recognises (MAC, name, IP, OS, SSID, AP, channel, signal, speed ...) and keeping every other column as
printed. If no table with a MAC column is found, nothing is guessed: the raw output is kept for display. The
signal and speed values are kept exactly as printed, because their units are not confirmed.
"""
from __future__ import annotations

import re
from typing import Any

MAX_CLIENT_ROWS = 5000
MAX_RAW_BYTES = 256 * 1024
_SECRET_LABEL = re.compile(r"(?i)\b(?:key|secret|passw\w*|passphrase|hash|psk|token|community)\b")
_PAIR = re.compile(r"^\s*([A-Za-z][^:\n]{0,48}?)\s*:\s*(.*?)\s*$")
_TITLE = re.compile(r"^\s*(?:(\d+)\s+)?(\S.*?)\s*$")
_RULE_RUN = re.compile(r"-+")


def _key(header: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", header.lower()).strip("_")


def _is_rule(line: str) -> bool:
    return bool(line.strip()) and not line.replace("-", "").strip()


def parse_dash_tables(text: str) -> list[dict[str, Any]]:
    """Every table in `text`: {title, count, headers, keys, rows (dicts by key), first_line, last_line}.

    A header is a text line directly above a rule made of at least two dash runs. A title, if present, is the text line
    above a single-run rule that sits directly above the header ("<N> Title" says how many rows follow; without N the
    rows run to the next blank line, rule or title).
    """
    lines = (text or "").splitlines()
    tables: list[dict[str, Any]] = []
    i = 0
    while i < len(lines):
        runs = [m.start() for m in _RULE_RUN.finditer(lines[i])] if _is_rule(lines[i]) else []
        if len(runs) >= 2 and i >= 1 and lines[i - 1].strip() and not _is_rule(lines[i - 1]):
            header = lines[i - 1]
            ends = runs[1:] + [None]
            headers = [header[a:b].strip() for a, b in zip(runs, ends)]
            keys: list[str] = []
            for h in headers:
                k = _key(h) or "col"
                while k in keys:
                    k += "_"
                keys.append(k)
            title, count, first = None, None, i - 1
            if i >= 3 and _is_rule(lines[i - 2]) and len(_RULE_RUN.findall(lines[i - 2])) == 1 and lines[i - 3].strip():
                m = _TITLE.match(lines[i - 3])
                if m:
                    title, count, first = m.group(2), (int(m.group(1)) if m.group(1) else None), i - 3
            rows: list[dict[str, str]] = []
            j = i + 1
            while j < len(lines) and (count is None or len(rows) < count):
                row = lines[j]
                if not row.strip() or _is_rule(row):
                    break
                if j + 1 < len(lines) and _is_rule(lines[j + 1]) and len(_RULE_RUN.findall(lines[j + 1])) == 1:
                    break                                   # the next table's title
                rows.append({k: row[a:b].strip() for k, a, b in zip(keys, runs, ends)})
                j += 1
            tables.append({"title": title, "count": count, "headers": headers, "keys": keys, "rows": rows, "first_line": first, "last_line": j - 1})
            i = j
            continue
        i += 1
    return tables


def _drop_secret_columns(table: dict[str, Any]) -> tuple[dict[str, Any], int]:
    keep = [(h, k) for h, k in zip(table["headers"], table["keys"]) if not _SECRET_LABEL.search(h)]
    dropped = len(table["headers"]) - len(keep)
    keys = [k for _, k in keep]
    return (
        {"title": table["title"], "headers": [h for h, _ in keep], "keys": keys, "rows": [{k: row.get(k, "") for k in keys} for row in table["rows"]]},
        dropped,
    )


def parse_summary_facts(text: str | None) -> dict[str, Any]:
    """Ordered "label: value" pairs (secret labels dropped) and the tables (secret columns dropped) of `show summary`."""
    text = text or ""
    tables = parse_dash_tables(text)
    inside = {n for t in tables for n in range(t["first_line"], t["last_line"] + 1)}
    pairs: list[dict[str, str]] = []
    hidden = 0
    for n, line in enumerate(text.splitlines()):
        if n in inside:
            continue
        m = _PAIR.match(line)
        if not m:
            continue
        label, value = m.group(1).strip().rstrip("*").strip(), m.group(2)
        if _SECRET_LABEL.search(label):
            hidden += 1
            continue
        pairs.append({"label": label, "value": value})
    clean_tables, dropped = [], 0
    for table in tables:
        clean, d = _drop_secret_columns(table)
        dropped += d
        clean_tables.append(clean)
    return {"pairs": pairs, "tables": clean_tables, "hidden_labels": hidden, "hidden_columns": dropped}


# ----------------------------------------------------------------------------------------------- clients

CLIENT_FIELDS: dict[str, set[str]] = {
    "mac": {"mac", "mac_address", "client_mac", "client_mac_address"},
    "name": {"name", "user", "username", "host_name", "hostname", "client_name", "user_name"},
    "ip": {"ip", "ip_address", "ipv4", "ipv4_address"},
    "ipv6": {"ipv6", "ipv6_address"},
    "os": {"os", "os_type", "os_name", "device_type", "fingerprint", "client_os"},
    "essid": {"essid", "ssid", "network", "profile", "profile_name"},
    "ap": {"access_point", "ap", "ap_name", "associated_ap", "connected_ap"},
    "channel": {"channel", "chan"},
    "type": {"type", "phy", "radio_type", "connection_type", "client_type"},
    "role": {"role", "user_role"},
    "signal": {"signal", "rssi", "snr", "signal_db", "signal_dbm", "signal_strength"},
    "speed": {"speed", "speed_mbps", "rate", "tx_rate", "data_rate", "link_speed"},
}
_KEY_TO_FIELD = {k: field for field, keys in CLIENT_FIELDS.items() for k in keys}
_NUMBER = re.compile(r"^\s*(-?\d+(?:\.\d+)?)")
_MAC = re.compile(r"^(?:[0-9a-fA-F]{2}([:\-])[0-9a-fA-F]{2}(?:\1[0-9a-fA-F]{2}){4}|[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F]{12})$")
_CLIENT_COUNT = re.compile(r"(?im)^\s*Number of Clients\s*:\s*(\d+)\s*$")


def _plausible_client_row(row: dict[str, str]) -> bool:
    """A client row has a MAC. The real AP prints "Number of Clients   :N" and "Info timestamp      :N" straight under
    the table header (no blank line), and a column-cut would turn those into rows. A MAC-shaped cell passes; a cell of
    prose (spaces, colons mid-sentence) does not; an odd but compact value is given the benefit of the doubt."""
    mac = (row.get("mac") or "").strip()
    if not mac:
        return False
    if _MAC.match(mac):
        return True
    return len(mac) <= 24 and " " not in mac and mac.count(":") != 1


def analyze_clients(text: str | None) -> dict[str, Any]:
    """Client table from `show clients` by its own header row; raw output kept when no table can be recognised."""
    raw = text or ""
    encoded = raw.encode("utf-8", errors="replace")
    raw_truncated = len(encoded) > MAX_RAW_BYTES
    raw_kept = encoded[:MAX_RAW_BYTES].decode("utf-8", errors="ignore")
    chosen = None
    for table in parse_dash_tables(raw):
        if any(_KEY_TO_FIELD.get(k) == "mac" for k in table["keys"]):
            chosen = table
            break
    base = {"raw": raw_kept, "raw_truncated": raw_truncated}
    if chosen is None:
        return {**base, "parsed": False, "columns": [], "rows": [], "count": 0, "reported_count": None, "truncated_rows": False}
    columns, rows = [], []
    for key, header in zip(chosen["keys"], chosen["headers"]):
        field = _KEY_TO_FIELD.get(key)
        if _SECRET_LABEL.search(header):
            continue
        columns.append({"key": field or key, "header": header, "mapped": field is not None})
    reported = _CLIENT_COUNT.search(raw)
    reported_count = int(reported.group(1)) if reported else None
    candidates = chosen["rows"]
    for source in candidates[:MAX_CLIENT_ROWS]:
        row = {}
        for key, header in zip(chosen["keys"], chosen["headers"]):
            if _SECRET_LABEL.search(header):
                continue
            row[_KEY_TO_FIELD.get(key) or key] = source.get(key, "")
        if not any(str(v).strip() for v in row.values()) or not _plausible_client_row(row):
            continue
        if "signal" in row:
            m = _NUMBER.match(row["signal"])
            row["signal_number"] = float(m.group(1)) if m else None
        rows.append(row)
    if reported_count is not None and len(rows) > reported_count:
        rows = rows[:reported_count]          # the AP's own count wins over anything the column-cut let through
    return {
        **base, "parsed": True, "columns": columns, "rows": rows, "count": len(rows), "reported_count": reported_count,
        "truncated_rows": len(candidates) > MAX_CLIENT_ROWS,
    }
