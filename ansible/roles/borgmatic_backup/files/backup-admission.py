#!/usr/bin/python3
"""Evaluate the live local archives and offsite mirror without taking host.lock."""

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


ARCHIVE_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?")
MAX_CLOCK_SKEW_HOURS = 0.5


def repository_archives(inputs):
    try:
        result = subprocess.run(
            [inputs["borgmatic"], "--config", inputs["config"], "list", "--last", "1", "--json"],
            env={**os.environ, "BORG_BASE_DIR": inputs["cache"], "LC_ALL": "C", "TZ": "UTC"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return {}, "unavailable"

    expected = {inputs["games"], inputs["nfs"]}
    archives = {}
    try:
        entries = json.loads(result.stdout)
        if not isinstance(entries, list):
            raise ValueError
        for entry in entries:
            location = entry["repository"]["location"]
            if location not in expected or location in archives:
                raise ValueError
            archives[location] = entry["archives"]
    except (KeyError, TypeError, ValueError):
        return {}, "invalid"
    return archives, "missing"


def archive_time(archives):
    if archives == []:
        return None, "missing"
    try:
        if not isinstance(archives, list) or len(archives) != 1:
            raise ValueError
        timestamp = archives[0].get("time") or archives[0]["start"]
        if not ARCHIVE_TIME.fullmatch(timestamp):
            raise ValueError
        value = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        # The existing archive policy observes whole-second timestamps in UTC.
        value = value.replace(microsecond=0, tzinfo=value.tzinfo or timezone.utc)
        return value.timestamp(), None
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError, OSError):
        return None, "invalid"


def mirror_time(path):
    try:
        metadata = Path(path).lstat()
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "unavailable"
    if not stat.S_ISREG(metadata.st_mode):
        return None, "invalid"
    return metadata.st_mtime, None


def summarize(timestamp, reason, now, maximum):
    if timestamp is None:
        return {"age_hours": None, "max_age_hours": maximum, "status": reason}
    age = round((now - timestamp) / 3600, 2)
    status = "future" if age < -MAX_CLOCK_SKEW_HOURS else "stale" if age > maximum else "fresh"
    return {"age_hours": age, "max_age_hours": maximum, "status": status}


def evaluate(inputs, admission, require_proton, *, now=None):
    limits = {key: float(inputs[key + "_max"]) for key in ("strict", "routine", "proton")}
    if not all(math.isfinite(limit) and limit >= 0 for limit in limits.values()) or inputs["games"] == inputs["nfs"]:
        raise ValueError
    archives, absent = repository_archives(inputs)
    evidence = {
        key: archive_time(archives[inputs[key]]) if inputs[key] in archives else (None, absent)
        for key in ("games", "nfs")
    }
    evidence["proton"] = mirror_time(inputs["proton"])
    if now is None:
        now = datetime.now(timezone.utc).timestamp()
    maxima = {"games": limits[admission], "nfs": limits["routine"], "proton": limits["proton"]}
    summary = {key: summarize(*reading, now, maxima[key]) for key, reading in evidence.items()}
    summary.update(admission=admission, proton_required=require_proton)
    admitted = all(summary[key]["status"] == "fresh" for key in ("games", "nfs")) and (
        not require_proton or summary["proton"]["status"] == "fresh"
    )
    return admitted, summary


def read_request(stream):
    # Select only a canonical policy, never input paths, argv or observation overrides.
    admissions = {b"GET /admit HTTP/1.0\r\n": "routine", b"GET /admit/strict HTTP/1.0\r\n": "strict"}
    admission = admissions.get(stream.readline(4096))
    if not admission:
        return None
    remaining = 4096
    while remaining > 0:
        line = stream.readline(remaining)
        if line == b"\r\n":
            return admission
        if not line.endswith(b"\r\n"):
            return None
        remaining -= len(line)
    return None


def serve(policy):
    try:
        admission = read_request(sys.stdin.buffer)
        admitted = admission and evaluate(json.loads(policy.read_bytes()), admission, True)[0]
    except (KeyError, TypeError, ValueError, OSError, OverflowError):
        admitted = False
    status, body = ("200 OK", "ADMITTED") if admitted else ("503 Service Unavailable", "REFUSED")
    try:
        sys.stdout.write(f"HTTP/1.0 {status}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}")
        sys.stdout.flush()
    except BrokenPipeError:
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    socket = modes.add_parser("serve")
    socket.add_argument("policy", type=Path)
    observe = modes.add_parser("observe")
    observe.add_argument("admission", choices=("strict", "routine"))
    observe.add_argument("--without-proton", action="store_true")
    args = parser.parse_args()
    if args.mode == "serve":
        serve(args.policy)
        return 0
    try:
        admitted, summary = evaluate(json.load(sys.stdin), args.admission, not args.without_proton)
    except (KeyError, TypeError, ValueError, OSError, OverflowError):
        admitted, summary = False, {"admission": args.admission, "status": "invalid_policy"}
    print(json.dumps(summary))
    return 0 if admitted else 1


if __name__ == "__main__":
    sys.exit(main())
