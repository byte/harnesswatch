"""In-memory, per-watch alert groups. No system notifications or network actions."""
from collections import OrderedDict, deque
from dataclasses import dataclass, replace
import time

import network_ranges
import reports


MAX_GROUPS = 256
MAX_RECENT = 20


@dataclass(frozen=True)
class Alert:
    number: int
    app: str
    reason: str
    first: str
    last: str
    start: float
    count: int
    recent: tuple
    lines: tuple
    badge: bool
    important: bool
    target: tuple = ()


class Inbox:
    """Mutated only while holding the same lock as the rest of a session."""
    def __init__(self):
        self.muted = set()
        self.groups = OrderedDict()
        self.latest = {}
        self.times = {app: deque(maxlen=3) for app in reports.APPS}
        self.serial = self.evicted = 0
        self.read_through = 0

    def add(self, row, reason, identity=(), lines=(), important=False, count=1, quiet=False, target=()):
        now = time.monotonic()
        app = row["app"] if row["app"] in reports.APPS else "Monitor"
        key = app, reason, identity, quiet, target
        prior = self.latest.get(key)
        previous = self.groups.get(prior)
        when = row.get("observed", row["time"])
        event = f"{when}   ·   {row['event']}"
        if row.get("flow") is not None:
            event += f"   ·   #{row['flow']}"
        if count > 1:
            event += f"   ·   {count:,} records"
        if previous and previous.number > self.read_through and now - previous.start < 30:
            self.groups[prior] = replace(previous, last=when, count=previous.count + count,
                                         recent=(event, *previous.recent[:MAX_RECENT-1]))
            return
        badge = important
        if not important and not quiet and app in self.times and app not in self.muted:
            times = self.times[app]
            if len(times) < 3 or now - times[0] >= 60:
                times.append(now)
                badge = True
        self.serial += 1
        self.latest[key] = self.serial
        self.groups[self.serial] = Alert(self.serial, app, reason, when, when, now, count,
                                         (event,), tuple(lines), badge, important, target)
        if len(self.groups) > MAX_GROUPS:
            removed, _ = self.groups.popitem(last=False)
            self.latest = {k: v for k, v in self.latest.items() if v != removed}
            self.evicted += 1

    def network(self, row, key, changed, notes, quiet=False):
        decision = row["event"] == "DECISION"
        if decision:
            reason = "Windows " + row["outcome"]
        elif changed:
            reason = "New destination vs baseline"
        elif row.get("changes"):
            reason = ", ".join(row["changes"])
        else:
            return
        owner = row.get("subject", {})
        dest = row.get("destination", {})
        _, addr, port, proto = key
        addr = f"[{addr}]" if ":" in addr else addr
        sent = row.get("tcp_bytes") if row.get("operation") == "write" else row.get("first_sent")
        if proto.startswith("udp"):
            sending = "Datagram delivery unknown"
        elif sent:
            sending = "Socket bytes already recorded · delivery unknown"
        else:
            sending = "Prior transfer unknown"
        lines = [f"{addr}:{port}   ·   {proto.upper()}",
                 f"Owner   {reports.owner_label(owner)}   ·   {owner.get('confidence') or 'unknown'}",
                 f"Host   {dest.get('host') or 'unknown'}   ·   Operator   {dest.get('operator') or 'unknown'}",
                 f"Service   {dest.get('service') or 'unknown'}   ·   Possible recipient   {dest.get('recipient') or 'unknown'}",
                 f"Purpose   {dest.get('purpose') or 'unknown'}   ·   {dest.get('confidence') or 'unknown'}",
                 "At first detection   ·   " + sending, *notes]
        hint = network_ranges.lookup(key[1])
        if hint:
            lines.append("At detection · " + hint.describe(network_ranges.today()))
        # An expired annotation can change the claimed recipient at the same
        # numeric endpoint. Do not carry that label into later detections.
        identity = (key, reports.owner_label(owner), owner.get("image"), owner.get("version"),
                    owner.get("confidence"), tuple(dest.get(k) for k in reports.CONTEXT),
                    dest.get("confidence"), tuple(notes))
        self.add(row, reason, identity, lines, important=decision and row["outcome"] == "blocked",
                 quiet=quiet and not decision, target=("Connections", key))

    def snapshot(self):
        alerts = list(reversed(self.groups.values()))
        return dict(alerts=alerts, badges=sum(a.badge and a.number > self.read_through for a in alerts),
                    muted=frozenset(self.muted), evicted=self.evicted)
