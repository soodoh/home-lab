#!/usr/bin/env python3
"""Email root when the Docker VM stops responding, runs low on disk or misses a backup.

Runs on Proxmox and asks the VM through the QEMU guest agent, so a dead VM is
reported too. Mail to root goes through Proxmox notifications. It mails once when a
problem appears or gets worse and once when it clears.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import time

VMID = os.environ["VMID"]
MOUNTS = os.environ["MOUNTS"].split()
WARNING = int(os.environ["DISK_WARNING_PERCENT"])
CRITICAL = int(os.environ["DISK_CRITICAL_PERCENT"])
BACKUP_CHECK = os.environ["BACKUP_CHECK"].split()
BACKUP_CHECK_HOUR = int(os.environ["BACKUP_CHECK_HOUR"])
STATE = Path(os.environ["STATE_DIRECTORY"]) / "state.json"
# Usage must fall this far below a threshold before its alert clears.
HYSTERESIS = 5
# Consecutive failed runs before the VM counts as down, so a reboot stays quiet.
VM_FAILURES = 2


def agent(*command):
    """Return parsed guest agent output, or None when the VM does not answer."""
    try:
        done = subprocess.run(
            ["qm", *command], capture_output=True, text=True, timeout=90, check=True
        )
        return json.loads(done.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def disk_level(percent, previous):
    for level, limit in ((2, CRITICAL), (1, WARNING)):
        if percent >= limit or (previous >= level and percent > limit - HYSTERESIS):
            return level
    return 0


def check(state, hour):
    """Return the new state: failure count and problems as {key: [level, text]}."""
    old = state["problems"]
    filesystems = agent("agent", VMID, "get-fsinfo")
    if filesystems is None:
        failures = state["vm_failures"] + 1
        problems = dict(old)
        if failures >= VM_FAILURES:
            problems["vm"] = [2, f"VM {VMID} is not responding to Proxmox."]
        return {"vm_failures": failures, "problems": problems}

    problems = {}
    usage = {fs["mountpoint"]: fs for fs in filesystems}
    for mount in MOUNTS:
        key = f"disk {mount}"
        fs = usage.get(mount)
        if not fs or not fs.get("total-bytes"):
            problems[key] = [2, f"{mount} is not mounted in the VM."]
            continue
        percent = 100 * fs["used-bytes"] / fs["total-bytes"]
        level = disk_level(percent, old.get(key, [0])[0])
        if level:
            free = (fs["total-bytes"] - fs["used-bytes"]) / 1e9
            problems[key] = [level, f"{mount} is {percent:.0f}% full, with {free:.0f} GB free."]

    # Before this hour today's backup may still be running, so keep the last result.
    if hour >= BACKUP_CHECK_HOUR:
        result = agent("guest", "exec", VMID, "--timeout", "30", "--", *BACKUP_CHECK)
        if result is None or result.get("exitcode") != 0:
            detail = (result or {}).get("err-data", "The backup check did not run.").strip()
            problems["backup"] = [2, f"The Borgmatic or Proton backup is out of date.\n{detail}"]
    elif "backup" in old:
        problems["backup"] = old["backup"]
    return {"vm_failures": 0, "problems": problems}


def message(old, new):
    """Return (subject, body) when something appeared, got worse or cleared."""
    raised = [k for k in new if new[k][0] > old.get(k, [0])[0]]
    cleared = [k for k in old if k not in new]
    if not raised and not cleared:
        return None
    subject = f"Docker VM alert: {', '.join(raised)}" if raised else f"Docker VM recovered: {', '.join(cleared)}"
    lines = [new[k][1] for k in raised] + [f"Recovered: {k}" for k in cleared]
    lines += [f"Still a problem: {new[k][1]}" for k in new if k not in raised]
    return subject, "\n\n".join(lines) + "\n"


def main():
    try:
        state = json.loads(STATE.read_text())
    except FileNotFoundError:
        state = {"vm_failures": 0, "problems": {}}
    new = check(state, time.localtime().tm_hour)
    mail = message(state["problems"], new["problems"])
    if mail:
        subject, body = mail
        print(subject)
        # A failed send leaves the old state, so the next run tries again.
        subprocess.run(["mail", "-s", subject, "root"], input=body, text=True, check=True)
    temporary = STATE.with_suffix(".tmp")
    temporary.write_text(json.dumps(new))
    temporary.replace(STATE)


if __name__ == "__main__":
    sys.exit(main())
