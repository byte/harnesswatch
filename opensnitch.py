"""Create one disabled OpenSnitch 1.8 deny proposal offline. Never call a firewall."""
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

import linuxwatch
from pin_review import fingerprint
import reports


def require(ok):
    if not ok:
        raise ValueError("unsupported OpenSnitch proposal")


def identity(program):
    uid = os.getuid()
    app = linuxwatch.candidate(program)
    require(uid > 0 and uid == os.geteuid() and app and len(program) <= 1024
            and re.fullmatch(r"(?:/[a-zA-Z0-9_.+-]+)+", program)
            and not {"..", "."}.intersection(program.split("/")))
    with reports.regular_input(program) as f:
        info = os.fstat(f.fileno())
        require(info.st_uid in (uid, 0) and not info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
                and os.access(program, os.X_OK) and f.read(4) == b"\x7fELF")
    return dict(program=program, uid=uid, app=app, device=info.st_dev, inode=info.st_ino,
                ctime=info.st_ctime_ns, size=info.st_size)


def supported(item, target):
    app, address, _, protocol = reports.key(item)
    ip = ipaddress.ip_address(address)
    if (app != target["app"] or not protocol.endswith(str(ip.version))
            or ip.is_unspecified or ip.is_multicast or ip.is_link_local
            or getattr(ip, "ipv4_mapped", None) or item["profile"] != "unspecified"
            or item["parents"] or item["image"] or any(item.get(k) for k in reports.CONTEXT)):
        return False
    owner = item["component"], item["owner_method"], item["confidence"]
    if item["source"] == "sampled":
        return not item["version"] and owner == ("Linux executable candidate", "sampled kernel path", "inferred")
    if item["source"] != "events":
        return False
    if owner == ("Linux event candidate", "Linux kernel executable name", "name-only"):
        return not item["version"]
    return (owner == ("Claude version path candidate", "Linux version path", "inferred")
            and app == "Claude" and item["version"] and target["program"].endswith(
                "/.local/share/claude/versions/" + item["version"]))


def proposal(target, item):
    require(supported(item, target))
    _, address, port, protocol = reports.key(item)
    values = [("user.id", str(target["uid"])), ("process.path", target["program"]),
              ("dest.ip", address), ("dest.port", str(port)),
              ("protocol", protocol[:3] if protocol.endswith("4") else protocol)]
    return [dict(type="simple", operand=name, sensitive=True, data=value) for name, value in values]


def review(report, program, export=None):
    require(sys.platform == "linux")
    target = identity(program)
    plan = reports.review(report, plan_only=True)
    require(plan.header["collector_snapshot"]["platform"] == "Linux")
    print("Private OpenSnitch 1.8 preview | new outbound deny | disabled | no automatic import")
    print("Linux UID", target["uid"], "| exact executable path", program, "|", plan.scope)
    print("The selected path is your assertion. The watch cannot prove that exact executable initiated traffic.")
    print("All profiles and future builds at this path, no expiry. A shared IP can cover other services.")
    print("One numeric address, transport and port per proposal. No other firewall policy is simulated.")
    selected = None
    eligible = skipped = 0
    for change in plan.changes:
        item = change.item
        if not item or item["app"] != target["app"]:
            continue
        if not supported(item, target):
            skipped += 1
            continue
        eligible += 1
        terms = proposal(target, item)
        token = fingerprint([target, item, change.token, terms])
        print("Deny", token, "|", change.app, change.topic, "|", item["owner_method"], "|", item["count"], "observations")
        if export and token == export[0]:
            require(selected is None)
            selected = terms
    print("Eligible", eligible, "| skipped with unsupported scope or evidence", skipped)
    if not export:
        if eligible:
            print("Repeat with --export-deny ID FILE.json.disabled to save one private proposal.")
        return
    token, output = export
    require(selected and Path(output).name.endswith(".json.disabled") and identity(program) == target)
    now = datetime.now(timezone.utc).isoformat()
    data = dict(name="harnesswatch-" + token, action="deny", duration="always", enabled=False,
                precedence=False, nolog=False, created=now, updated=now,
                operator=dict(type="list", operand="list", data="", sensitive=False, list=selected))
    with reports.private_file(output) as f:
        print(json.dumps(data, indent=2), file=f)
    print("Saved disabled private proposal. No firewall contacted. No network permissions changed.")
