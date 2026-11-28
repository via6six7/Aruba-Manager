"""Factory-default access points: the first login forces a new management password.

A factory AP accepts the default login (user ``admin``, password = its serial number) and then insists on a new management
password before it gives a shell (seen on real AP-325s, AOS 10.4.1.9 and 10.4.1.10, over serial and SSH). The manager sets a long
random one, keeps it encrypted in a NEW credential profile that belongs to that AP alone, and points the AP at it. The profile
that held the default login is left untouched.
"""
from __future__ import annotations

import secrets
import string

_ALPHABET = string.ascii_letters + string.digits      # no punctuation: nothing here needs quoting on a CLI or in a shell
MIN_LENGTH = 16


def generate_device_password(length: int = 24) -> str:
    """A random management password with at least one upper-case letter, lower-case letter and digit."""
    length = max(int(length), MIN_LENGTH)
    required = [secrets.choice(string.ascii_uppercase), secrets.choice(string.ascii_lowercase), secrets.choice(string.digits)]
    rest = [secrets.choice(_ALPHABET) for _ in range(length - len(required))]
    chars = required + rest
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def device_login_profile_name(label: str, taken: set[str]) -> str:
    """"<label> device login", made unique against names already in use."""
    base = f"{(label or 'access point').strip()[:100]} device login"
    if base not in taken:
        return base
    for n in range(2, 1000):
        candidate = f"{base} ({n})"
        if candidate not in taken:
            return candidate
    return f"{base} ({secrets.token_hex(4)})"
