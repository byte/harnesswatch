"""Explicitly select observed changes for a new comparison pin. No rule operations."""
from collections import Counter, defaultdict
import hashlib
import json

import diagnostics
import reports
import sift_fields


SCOPE = ("source", "profile", "workload", "scope")
PIN_FIELDS = {"schema", "event", "gaps", "app", "ip", "port", "protocol", "owner_method",
              "first", "last", "count", "parents", "confidence", "method", "expires", *reports.ATTRIBUTES}


def require(condition):
    if not condition:
        raise ValueError("invalid report for selective pinning, check pin format, platform and watch scope")


def check_header(item):
    require(isinstance(item, dict) and item.get("event") == "SIGNALS" and item.get("schema") == 1)
    require(not item.keys() - {"schema", "event", "enabled", "signals", "collector_snapshot",
                               "diagnostic_states", "pin_count", *reports.SIFT_KEYS.values()})
    enabled = item.get("enabled")
    require(type(enabled) is bool and isinstance(item.get("signals"), list))
    require(enabled or not item["signals"])
    for entry in item["signals"]:
        require(isinstance(entry, (list, tuple)) and len(entry) == 2)
        reports.valid_signal(*entry)
    if "diagnostic_states" in item:
        require(enabled)
        diagnostics.validate_states(item["diagnostic_states"])
    for signal, field in reports.SIFT_KEYS.items():
        if field in item:
            require(("Claude", signal) in map(tuple, item["signals"]))
            sift_fields.validated_indicators(item[field])
    snapshot = reports.checked_snapshot(item.get("collector_snapshot"))
    require("platform" in snapshot and snapshot["collector"] in ("verified", "sampled"))
    return snapshot["platform"], snapshot["source"]


def check_pin(row, source):
    require(set(row) == PIN_FIELDS and row["schema"] == 1 and row["event"] == "PIN")
    require(row["source"] == source and row["scope"] in ("public", "local-and-public"))
    require(row["workload"] and row["profile"])
    require(type(row["count"]) is int and row["count"] > 0 and type(row["gaps"]) is int and row["gaps"] >= 0)
    require(isinstance(row["parents"], list) and len(row["parents"]) <= 12
            and all(app in reports.APPS for app in row["parents"]))
    for field in ("owner_method", "method", "confidence", *reports.ATTRIBUTES):
        if row[field] is not None:
            reports.label(row[field])
    first, last = (reports.report_time(row[name]) for name in ("first", "last"))
    require(first.tzinfo and last.tzinfo and first <= last)
    if row["expires"] is not None:
        require(reports.report_time(row["expires"]).tzinfo)
    reports.key(row)
    return tuple(row[name] for name in SCOPE)


def fingerprint(*collections):
    digest = hashlib.sha256()
    for items in collections:
        for row in items:
            digest.update(json.dumps(row, sort_keys=True, allow_nan=False).encode("ascii") + b"\n")
        digest.update(b"\0")
    return digest.hexdigest()[:16]


def family(item):
    return reports.key(item), item["component"], item["owner_method"]


def describe(item):
    return "  ".join(f"{name}={item[name] or 'unknown'}"
                     for name in ("component", "version", "image", *reports.CONTEXT))


def revise(baseline, header, rows, choices, output):
    original = reports.read(baseline)
    try:
        previous = next(original, None)
        platform, source = check_header(previous)
        require((platform, source) == check_header(header))
        old = list(original)
    finally:
        original.close()
    require(old and rows and ("pin_count" not in previous or previous["pin_count"] == len(old)))
    scope = check_pin(old[0], source)
    index = reports.PinIndex()
    variants = defaultdict(list)
    for i, item in enumerate(old):
        require(check_pin(item, source) == scope)
        index.add(item)
        variants[family(item)].append(i)
    for item in rows:
        require(check_pin(item, source) == scope)
    batch = fingerprint([previous, *old], [header, *rows])
    selected = set(choices)
    if bool(selected) != bool(output) or len(selected) != len(choices):
        raise ValueError("invalid report selection, choose unique changes and a fresh --pin")
    ids = set()

    def propose(description):
        token = f"{len(ids)+1}-{batch}"
        ids.add(token)
        print("Change", token, "|", description)
        return token in selected

    print("Private comparison", platform, *scope, "| No network permissions change.")
    print("Retaining the original coverage and diagnostic states. Observations do not prove delivery.")
    for change in reports.coverage_changes(previous["collector_snapshot"], header["collector_snapshot"]):
        print("Coverage", change)
    current = Counter(map(family, rows))
    additions = []
    for item in rows:
        peer = reports.key(item)
        diff = index.compare(peer, reports.attributes(item))
        if not diff:
            continue
        candidates = variants[family(item)]
        replace = len(candidates) == current[family(item)] == 1
        action = "replace one variant" if replace else "add variant"
        app, addr, port, protocol = peer
        chosen = propose(f"{action} | {app} {protocol} {addr} port {port} | " + ", ".join(diff))
        if replace:
            print("  Before", describe(old[candidates[0]]))
        print("  Observed", describe(item), "|", item["confidence"], "| gaps", item["gaps"])
        if chosen:
            if replace:
                old[candidates[0]] = item
            else:
                additions.append(item)

    # A detector result is independent of every socket in this report.
    signals = set(map(tuple, previous["signals"]))
    if (previous["enabled"] == header["enabled"]
            and previous.get("diagnostic_states") == header.get("diagnostic_states")):
        for app, signal in sorted(set(map(tuple, header["signals"])) - signals):
            field = reports.SIFT_KEYS.get(signal)
            indicators = header.get(field, ())
            description = f"add local evidence | {app} {signal} | delivery unknown"
            if indicators:
                description += " | " + ", ".join(indicators)
            if propose(description):
                signals.add((app, signal))
                if indicators:
                    previous[field] = indicators
        for signal, field in reports.SIFT_KEYS.items():
            if field not in previous or field not in header:
                continue
            for indicator in sorted(set(header[field]) - set(previous[field])):
                if propose(f"add local evidence | Claude {signal} | {indicator}"):
                    previous[field] = sorted([*previous[field], indicator])
    else:
        print("Local evidence coverage differs. Existing signal reference retained.")

    if not output:
        print("Preview only. Repeat --accept-change ID for each choice with --pin NEW." if ids
              else "No selectable changes.")
        return
    if selected - ids:
        raise ValueError("invalid report selection, preview the current inputs again")
    previous.update(signals=sorted(signals), pin_count=len(old) + len(additions))
    with reports.private_file(output, frozen=True) as f:
        for item in (previous, *old, *additions):
            print(json.dumps(item), file=f)
    print(f"Pinned {len(selected)} selected changes. Choose the previous file to roll back.")
