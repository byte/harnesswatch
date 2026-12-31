"""Explicitly select observed changes for a new comparison pin. No rule operations."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json

import change_notes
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
                               "diagnostic_states", "change_notes", "pin_count", *reports.SIFT_KEYS.values()})
    change_notes.checked(item.get("change_notes", {}))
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


@dataclass(frozen=True)
class Change:
    token: str
    app: str
    topic: str
    reason: str
    item: dict = None
    replacement: int = None
    signal: str = None
    indicators: tuple = ()
    note_key: str = None

    @property
    def action(self):
        if self.item is None:
            return "add local evidence"
        return "replace one variant" if self.replacement is not None else "add variant"

    def details(self, old):
        if self.item is None:
            return ["Local evidence only. Delivery and network destination unknown.", *self.indicators]
        item = self.item
        lines = []
        if self.replacement is not None:
            prior = old[self.replacement]
            for field in reports.ATTRIBUTES:
                if prior[field] != item[field]:
                    lines.append(f"{field.title()}   {prior[field] or 'unknown'} → {item[field] or 'unknown'}")
            lines.append("Before   " + describe(prior))
        lines.extend(("Observed   " + describe(item),
                      f"Owner   {item['confidence']}   ·   {item['owner_method'] or 'unknown'}",
                      f"Destination   {item['method']}   ·   Expires {item['expires'] or 'unknown'}",
                      f"First {item['first']}   ·   Last {item['last']}   ·   {item['count']} observations"))
        return lines


@dataclass
class Plan:
    header: dict
    old: list
    scope: str
    notices: list
    changes: list
    counts: reports.EventCounts

    def note(self, change):
        return self.header.get("change_notes", {}).get(change.note_key)

    def save(self, output, choices, edits=None):
        edits = edits or {}
        selected = set(choices)
        if (not (selected or edits) or len(selected) != len(choices) or selected.intersection(edits)
                or selected - {change.token for change in self.changes}
                or edits.keys() - {change.token for change in self.changes if change.note_key}):
            raise ValueError("invalid report selection, preview the current inputs again")
        reference = dict(self.header)
        signals = set(map(tuple, reference["signals"]))
        notes = dict(reference.pop("change_notes", {}))
        rows = list(self.old)
        for change in self.changes:
            if change.token in edits or change.token in selected:
                notes.pop(change.note_key, None)
                entry = edits.get(change.token)
                if entry is not None:
                    change_notes.validate(entry, editing=True)
                    if entry["through"] and not change_notes.eligible(change.item):
                        raise ValueError("Cannot snooze uncertain owner")
                    notes[change.note_key] = entry
            if change.token not in selected:
                continue
            if change.signal:
                signals.add((change.app, change.signal))
                if change.indicators:
                    field = reports.SIFT_KEYS[change.signal]
                    reference[field] = sorted(set(reference.get(field, ())).union(change.indicators))
            elif change.replacement is None:
                rows.append(change.item)
            else:
                rows[change.replacement] = change.item
        if not rows:
            raise ValueError("pin requires at least one destination")
        reference.update(signals=sorted(signals), pin_count=len(rows))
        if notes:
            reference["change_notes"] = change_notes.checked(notes)
        if len(json.dumps(reference)) >= 65536:
            raise ValueError("Pin header too large")
        with reports.private_file(output, frozen=True) as f:
            print(json.dumps(reference), file=f)
            for row in rows:
                print(json.dumps(row), file=f)


def prepare(baseline, header, rows, counts):
    platform, source = check_header(header)
    if baseline:
        original = reports.read(baseline)
        try:
            previous = next(original, None)
            require((platform, source) == check_header(previous))
            old = list(original)
        finally:
            original.close()
        require(old and ("pin_count" not in previous or previous["pin_count"] == len(old)))
    else:
        old = []
        previous = {k: v for k, v in header.items() if k not in reports.SIFT_KEYS.values()}
        previous["signals"] = []
    require(rows)
    scope = check_pin(rows[0], source)
    index = reports.PinIndex()
    variants = defaultdict(list)
    for i, item in enumerate(old):
        require(check_pin(item, source) == scope)
        index.add(item)
        variants[family(item)].append(i)
    for item in rows:
        require(check_pin(item, source) == scope)
    batch = fingerprint([previous, *old], [header, *rows])
    changes = []
    notices = ["Retaining the original coverage and diagnostic states." if baseline else
               "First pin includes the watch's collector and diagnostic states."]
    notices.extend(reports.coverage_changes(previous["collector_snapshot"], header["collector_snapshot"]))

    def propose(*args, **kwargs):
        changes.append(Change(f"{len(changes)+1}-{batch}", *args, **kwargs))

    current = Counter(map(family, rows))
    for item in rows:
        peer = reports.key(item)
        diff = index.compare(peer, reports.attributes(item), item)
        if not diff:
            continue
        candidates = variants[family(item)]
        target = candidates[0] if len(candidates) == current[family(item)] == 1 else None
        app, addr, port, protocol = peer
        propose(app, f"{protocol} {addr} port {port}", ", ".join(diff) if baseline else "Observed destination",
                item=item, replacement=target,
                note_key=change_notes.identity(platform, peer, reports.attributes(item), item) if old else None)

    # A detector result is independent of every socket in this report.
    signals = set(map(tuple, previous["signals"]))
    if (previous["enabled"] == header["enabled"]
            and previous.get("diagnostic_states") == header.get("diagnostic_states")):
        for app, signal in sorted(set(map(tuple, header["signals"])) - signals):
            indicators = tuple(header.get(reports.SIFT_KEYS.get(signal), ()))
            propose(app, signal, "delivery unknown", signal=signal, indicators=indicators)
        for signal, field in reports.SIFT_KEYS.items():
            if field not in previous or field not in header:
                continue
            for indicator in sorted(set(header[field]) - set(previous[field])):
                propose("Claude", signal, indicator, signal=signal, indicators=(indicator,))
    else:
        notices.append("Local evidence coverage differs. Existing signal reference retained.")
    gaps = rows[0]["gaps"]
    profile = (f"{platform}   ·   {source}   ·   {scope[1]} / {scope[2]}   ·   {scope[3]}   ·   "
               f"{gaps} coverage gap{'s' if gaps != 1 else ''}")
    return Plan(previous, old, profile, notices, changes, counts)


def revise(baseline, header, rows, choices, output, counts):
    plan = prepare(baseline, header, rows, counts)
    print("Private comparison", plan.scope, "| No network permissions change.")
    for note in plan.notices:
        print(note)
    for change in plan.changes:
        print("Change", change.token, "|", change.action, "|", change.app, change.topic, "|", change.reason)
        if plan.note(change):
            for line in change_notes.describe(plan.note(change))[0]:
                print(" ", line)
        for line in change.details(plan.old):
            print(" ", line)
    if not output:
        if choices:
            raise ValueError("invalid report selection, provide a new --pin")
        print("Preview only. Repeat --accept-change ID for each choice with --pin NEW." if plan.changes
              else "No selectable changes.")
        return
    plan.save(output, choices)
    print(f"Pinned {len(choices)} selected changes. Choose the previous file to roll back.")


def save_reviewed(report, baseline, output, choices, edits=None):
    # Re-read both files on save. IDs bind the selected variants and all
    # normalized comparison rows, so a stale screen cannot accept new data.
    reports.review(report, baseline=baseline, plan_only=True).save(output, choices, edits)
