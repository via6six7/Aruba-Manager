"""Normalization, secret masking, and readable diffs of device running configurations.

Everything here is a pure function of text. The rules follow documented Aruba Instant CLI
conventions and are exercised with synthetic fixtures; they have NOT been validated against
real device output, which is why the volatile-line and secret-keyword tables below are easy to
extend and why change detection fails safe (see ``config_digest``).

Secret values (passphrases, keys, community strings, password hashes) are masked and are
deliberately *not* compared. A device may re-encrypt a stored secret every time the
configuration is read; comparing the ciphertext would make every backup look "changed". The
consequence is that changing only a secret outside the manager is not detected.
"""
from __future__ import annotations

import difflib
import hashlib
import re
from dataclasses import dataclass, field

SECRET_MASK = "<redacted>"

# Lines a device renders freshly on every read. They must not make a configuration look changed.
VOLATILE_LINE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)^\s*(?:building|current) configuration\b"),
    re.compile(r"(?i)^\s*(?:system )?uptime\b"),
    re.compile(r"(?i)^\s*(?:current )?(?:date|time)(?:/time)?\s*[:=]"),
    re.compile(r"(?i)^\s*last (?:configuration )?(?:change|saved?)\b"),
)

# A whitespace-separated token that names a secret. The rest of the line is the secret value.
_SECRET_TOKEN = re.compile(r"(?i)(?:pass(?:phrase|word)?|secret|psk|community|token|(?:^|[_-])key(?:$|[_-]))")
# Commands whose first arguments are public and whose remaining arguments are credential material.
_CREDENTIAL_COMMANDS = {"mgmt-user": 2, "user": 2, "snmp-server-user": 2}


def normalize_lines(text: str) -> list[str]:
    """Strip whitespace noise, comments, and volatile lines; keep indentation (it carries structure)."""
    lines: list[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.rstrip()
        if not line.strip():
            continue
        if line.lstrip().startswith(("!", "#")):
            continue
        if any(pattern.search(line) for pattern in VOLATILE_LINE_PATTERNS):
            continue
        lines.append(line)
    return lines


def redact_line(line: str) -> str:
    """Mask the value of a secret-bearing line, keeping the command and indentation."""
    stripped = line.strip()
    if not stripped:
        return line
    indent = line[: len(line) - len(line.lstrip())]
    tokens = stripped.split()
    keep = _CREDENTIAL_COMMANDS.get(tokens[0].lower())
    if keep is not None and len(tokens) > keep:
        return indent + " ".join(tokens[:keep] + [SECRET_MASK])
    if tokens[0].lower() == "snmp-server" and len(tokens) > 3:
        # Seen on a real AP-325 (2026-11-22): `snmp-server host 192.0.2.60 version 2c <community in CLEAR>` and
        # `snmp-server user <name> SHA <hash> AES <hash>`. Neither line has a keyword the general rule below would notice.
        sub = tokens[1].lower()
        if sub == "host" and len(tokens) > 5:
            return indent + " ".join(tokens[:5] + [SECRET_MASK])
        if sub == "user":
            return indent + " ".join(tokens[:3] + [SECRET_MASK])
    for index, token in enumerate(tokens):
        if _SECRET_TOKEN.search(token):
            if index + 1 < len(tokens):
                return indent + " ".join(tokens[: index + 1] + [SECRET_MASK])
            break  # the keyword is the last token: it is a name, not a secret-bearing command
    return line


def comparable_lines(text: str) -> list[str]:
    """The lines used for comparison and display: normalized, with secret values masked."""
    return [redact_line(line) for line in normalize_lines(text)]


def config_digest(text: str) -> str:
    """Stable digest of the comparable configuration (see module docstring for what it ignores)."""
    return hashlib.sha256("\n".join(comparable_lines(text)).encode("utf-8")).hexdigest()


def _blocks(lines: list[str]) -> list[tuple[tuple[str, int], list[str]]]:
    """Group lines into blocks: an unindented header line plus the indented lines under it.

    A block is keyed by (header, occurrence) so a header that legitimately repeats still pairs up
    positionally. Indented lines before any header form a block named "(top of configuration)".
    """
    blocks: list[tuple[str, list[str]]] = []
    for line in lines:
        if line[0].isspace() and blocks:
            blocks[-1][1].append(line)
        elif line[0].isspace():
            blocks.append(("(top of configuration)", [line]))
        else:
            blocks.append((line.strip(), [line]))
    seen: dict[str, int] = {}
    keyed: list[tuple[tuple[str, int], list[str]]] = []
    for header, body in blocks:
        seen[header] = seen.get(header, 0) + 1
        keyed.append(((header, seen[header]), body))
    return keyed


@dataclass
class ConfigDiff:
    added: int = 0
    removed: int = 0
    truncated: bool = False
    hunks: list[dict] = field(default_factory=list)
    sections: list[dict] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed)

    def as_dict(self) -> dict:
        return {
            "changed": self.changed,
            "added": self.added,
            "removed": self.removed,
            "truncated": self.truncated,
            "sections": self.sections,
            "hunks": self.hunks,
        }


def diff_configs(old: str, new: str, *, context: int = 3, max_lines: int = 2000) -> ConfigDiff:
    """Readable, block-aware diff of two configurations.

    Blocks (a header plus its indented lines) are matched by header. A block that exists on only
    one side is shown whole as added or removed; a block on both sides is diffed line by line
    within itself, so shared lines such as ``enable`` can never be matched across unrelated
    blocks. ``added``/``removed``/``sections`` always describe the whole diff; only the displayed
    ``hunks`` are capped at ``max_lines`` (``truncated`` says so).
    """
    old_blocks, new_blocks = _blocks(comparable_lines(old)), _blocks(comparable_lines(new))
    old_map, new_map = dict(old_blocks), dict(new_blocks)
    old_keys, new_keys = [key for key, _ in old_blocks], [key for key, _ in new_blocks]

    # Order the output by position, with removed blocks at the place they used to occupy.
    ordered: list[tuple[str, tuple[str, int]]] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old_keys, new_keys, autojunk=False).get_opcodes():
        if tag == "equal":
            ordered.extend(("both", key) for key in old_keys[i1:i2])
        else:
            ordered.extend(("removed", key) for key in old_keys[i1:i2])
            ordered.extend(("added", key) for key in new_keys[j1:j2])

    result = ConfigDiff()
    pending: list[dict] = []
    for where, key in ordered:
        header = key[0]
        if where == "removed":
            body = old_map[key]
            lines = [{"type": "remove", "text": text} for text in body]
            added, removed = 0, len(body)
        elif where == "added":
            body = new_map[key]
            lines = [{"type": "add", "text": text} for text in body]
            added, removed = len(body), 0
        else:
            old_body, new_body = old_map[key], new_map[key]
            if old_body == new_body:
                continue
            matcher = difflib.SequenceMatcher(None, old_body[1:], new_body[1:], autojunk=False)
            lines = [{"type": "context", "text": new_body[0]}]
            added = removed = 0
            groups = matcher.get_grouped_opcodes(context)
            for number, group in enumerate(groups):
                if number:
                    lines.append({"type": "gap", "text": "…"})
                for tag, i1, i2, j1, j2 in group:
                    if tag == "equal":
                        lines.extend({"type": "context", "text": text} for text in new_body[1:][j1:j2])
                        continue
                    if tag in {"replace", "delete"}:
                        lines.extend({"type": "remove", "text": text} for text in old_body[1:][i1:i2])
                        removed += i2 - i1
                    if tag in {"replace", "insert"}:
                        lines.extend({"type": "add", "text": text} for text in new_body[1:][j1:j2])
                        added += j2 - j1
        result.added += added
        result.removed += removed
        result.sections.append({"section": header, "added": added, "removed": removed, "change": where})
        pending.append({"section": header, "change": where, "lines": lines})

    result.sections.sort(key=lambda item: item["section"])
    emitted = 0
    for hunk in pending:
        emitted += len(hunk["lines"])
        if emitted > max_lines:
            result.truncated = True
            break
        result.hunks.append(hunk)
    return result
