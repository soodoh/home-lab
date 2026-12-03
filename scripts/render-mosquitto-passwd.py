#!/usr/bin/env python3
"""Idempotently render a Mosquitto 2.x $7$ PBKDF2-HMAC-SHA512 passwd file from JSON on stdin."""

import base64
import hashlib
import hmac
import json
import os
import re
import sys

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
DEFAULT_ITERATIONS = 101
SALT_BYTES = 12
DK_BYTES = 64


def verify_mosquitto_hash(encoded: str, password: str) -> bool:
    parts = encoded.split("$")
    if len(parts) != 5 or parts[0] != "" or parts[1] != "7":
        return False
    try:
        iterations = int(parts[2])
        if iterations < 1:
            return False
        salt = base64.b64decode(parts[3], validate=True)
        expected = base64.b64decode(parts[4], validate=True)
    except Exception:
        return False
    if not salt or not expected:
        return False
    actual = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), salt, iterations, dklen=len(expected))
    return hmac.compare_digest(actual, expected)


def hash_mosquitto_password(password: str, iterations: int = DEFAULT_ITERATIONS) -> str:
    salt = os.urandom(SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), salt, iterations, dklen=DK_BYTES)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"$7${iterations}${salt_b64}${dk_b64}"


def parse_existing(content: str) -> dict[str, str]:
    existing: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        user, encoded = line.split(":", 1)
        existing[user] = encoded
    return existing


def render(current: str, desired_users: dict[str, str]) -> tuple[bool, str]:
    if not isinstance(desired_users, dict) or not desired_users:
        raise ValueError("desired users map must be non-empty")
    existing = parse_existing(current)
    lines: list[str] = []
    changed = set(existing.keys()) != set(desired_users.keys())

    for user in sorted(desired_users):
        password = desired_users[user]
        if not isinstance(user, str) or not USERNAME_RE.match(user):
            raise ValueError(f"invalid mosquitto username: {user!r}")
        if not isinstance(password, str) or not password or "\n" in password or "\r" in password:
            raise ValueError(f"invalid mosquitto password for user {user!r}")
        current_hash = existing.get(user)
        if current_hash and verify_mosquitto_hash(current_hash, password):
            lines.append(f"{user}:{current_hash}")
        else:
            lines.append(f"{user}:{hash_mosquitto_password(password)}")
            changed = True

    rendered = "\n".join(lines) + "\n"
    if rendered != current:
        changed = True
    return changed, rendered


def main() -> int:
    payload = json.load(sys.stdin)
    current = payload.get("current", "")
    users = payload.get("users", {})
    if not isinstance(current, str):
        raise ValueError("current must be a string")
    changed, content = render(current, users)
    json.dump({"changed": changed, "content": content}, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
