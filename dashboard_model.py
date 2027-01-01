"""Bounded per-watch desktop state. Receives only live, redacted collector records."""
from collections import Counter, OrderedDict, deque
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import datetime
import threading
import time
import weakref
from time import monotonic
from typing import Optional

from activity import History
from inbox import Inbox
import diagnostics
import network_ranges
import policy
import reports
import versions


SHARE_ALERTS = {
    "share-create": "Share attempt",
    "share-sync": "Share sync attempt",
    "share-sync-error": "Share sync failed",
    "share-sync-http-error": "Share sync error",
}
MAX_PEERS = 2048
MAX_GROUPS = 4096
MAX_FLOWS = 16384
MAX_SIGNALS = 256
START = ("FIRST", "TARGET", "TCP_IO", "DECISION")
STATES = ("ATTEMPT", "CONNECTED", "CLOSED", "END", "TRANSFER")


def stamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone().strftime("%H:%M:%S")


def size(value):
    if value is None:
        return "—"
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:,} B" if unit == "B" else f"{value:,.1f} {unit}"
        value /= 1024


@dataclass
class Peer:
    key: tuple
    first: str
    last: str
    owner: dict = field(default_factory=dict)
    destination: dict = field(default_factory=dict)
    changes: tuple = ()
    builds: tuple = ()
    notes: tuple = ()
    events: int = 0
    flows: int = 0
    activity: str = ""
    sent: int = None
    received: int = None
    initial_sent: int = None
    initial_received: int = None
    attempted: int = None
    attempts: int = 0
    connected: int = 0
    closed: int = 0
    missing_sizes: int = 0
    permitted: int = 0
    blocked: int = 0
    incomplete: bool = False
    recent: tuple = ()
    process_label: str = ""
    observed_at: float = 0
    transition: bool = False
    outcomes: tuple = ()
    network: network_ranges.Hint = None

    def options(self):
        return (self.process_label, reports.owner_label(self.owner),
                self.owner.get("confidence") or "Unknown", self.destination.get("purpose") or "Unknown")

    def matches(self, choices, outcome, since, transition):
        return (self.observed_at >= since and (not transition or self.transition)
                and (not outcome or outcome in (self.outcomes or ("Unknown",)))
                and all(not selected or selected == actual for selected, actual in zip(choices, self.options())))

    def add(self, field, value):
        if value is not None:
            setattr(self, field, (getattr(self, field) or 0) + value)

    def update(self, row, changed):
        kind = row["event"]
        self.events += 1
        if kind in ("TARGET", "ATTEMPT"):
            self.attempts += 1
        elif kind == "CONNECTED":
            self.connected += 1
        elif kind == "CLOSED":
            self.closed += 1
        if self.process_label:
            self.observed_at = monotonic()
            outcome = {"CONNECTED": "Connected", "ATTEMPT": "Attempt", "TARGET": "Attempt",
                       "DECISION": row.get("outcome")}.get(kind)
            if outcome and outcome not in self.outcomes:
                self.outcomes += (outcome,)
        self.last = row["time"]
        if kind in START:
            self.owner = row.get("subject", {})
            self.destination = row.get("destination", {})
        changes = list(row.get("changes", ()))
        if changed:
            changes.append("New destination")
        if changes:
            self.changes = tuple(dict.fromkeys((*self.changes, *changes)))[:16]
        if kind == "FIRST":
            self.flows += 1
            self.activity = "Inventory" if row.get("initial_inventory") else "Observed"
            if self.key[3].startswith("udp"):
                self.activity = "Socket peer"
            elif not row.get("counter_continuation"):
                self.add("initial_sent", row.get("first_sent"))
                self.add("initial_received", row.get("first_received"))
        elif kind == "TRANSFER":
            self.activity = "Transfer"
            self.add("sent", row.get("sent_delta"))
            self.add("received", row.get("received_delta"))
        elif kind == "TCP_IO":
            self.activity = "TCP write" if row["operation"] == "write" else "TCP read"
            self.add("sent" if row["operation"] == "write" else "received", row["tcp_bytes"])
        elif kind == "TARGET":
            self.activity = "Attempt"
            if self.key[3].startswith("udp"):
                self.add("attempted", row.get("udp_attempted_bytes"))
                self.missing_sizes += int(row.get("udp_attempted_bytes") is None)
        elif kind == "DECISION":
            self.activity = "OS " + row["outcome"]
            self.permitted += int(row["outcome"] == "permitted")
            self.blocked += int(row["outcome"] == "blocked")
        else:
            self.activity = {"END": "Last seen" if row.get("estimated") else "Ended",
                             "ATTEMPT": "Attempt", "CONNECTED": "Connected", "CLOSED": "Closed"}[kind]
        self.incomplete |= bool(row.get("discontinuity"))
        event = self.activity
        if kind == "TRANSFER":
            event += f"   ↑ {size(row.get('sent_delta'))}    ↓ {size(row.get('received_delta'))}"
        if kind == "TCP_IO":
            event += "   " + size(row["tcp_bytes"])
        if row.get("flow"):
            event += f"   ·   #{row['flow']}"
        self.recent = ((stamp(self.last), event), *self.recent[:23])


def process_key(row, key):
    owner = row.get("subject", {})
    # A process token is meaningful only inside this watch and coverage interval.
    identity = tuple(owner.get(field) for field in (
        "process", "component", "role", "method", "confidence", "version", "image", "parent", "cgroup_token"))
    parents = tuple(owner.get("parents") or ())
    context = row.get("destination", {})
    return (key, row["source"], row.get("interval"), identity, parents, reports.bundle_function(owner),
            tuple(context.get(name) for name in reports.CONTEXT), row.get("outcome"),
            row.get("version_context", {}).get("state"))


def process_label(row):
    token = row.get("subject", {}).get("process")
    if type(token) is not int or token <= 0:
        return "Unknown"
    label = f"{row.get('interval') or '?'}/P{token}"
    owner = row["subject"]
    if "cgroup_token" in owner:
        label += f"/G{owner['cgroup_token'] or '?'}"
    return label


@dataclass
class Signal:
    app: str
    origin: str
    summary: str
    times: reports.EvidenceTimes
    signal: str
    title_state: Optional[str]
    sharing: bool
    notes: tuple
    count: int
    changed: bool

    @property
    def sensitive(self):
        return self.title_state == "sensitive"


class Session:
    """Collector callbacks never call Tk. The window takes a short snapshot lock."""
    def __init__(self):
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.peers = OrderedDict()
        self.groups = OrderedDict()
        self.group_omissions = 0
        self.flows = OrderedDict()
        self.signals = OrderedDict()
        self.inbox = Inbox()
        self.preview = policy.WatchIndex()
        self.history = None
        self.notices = deque(maxlen=100)
        self.gaps = self.evidence_gaps = self.unresolved = self.omitted = 0
        self.partial_logs = set()
        self.unassigned = Counter()
        self.owner_hints = Counter()
        self.udp = {}
        self.bindings = {}
        self.checks = {}
        self.coverage = {}
        self.source = None
        self.last_pulse = None
        self.pulse_at = self.healthy_at = None
        self.ended = None
        self.cadence = None
        self.ready = False
        self.revision = 0
        self.code = None
        self.error = None
        self.report_incomplete = False

    def quick_snapshot(self):
        with self.lock:
            return self.inbox.snapshot()

    def preview_snapshot(self):
        with self.lock:
            return self.preview.snapshot(), self.gaps, self.unresolved

    def begin_history(self):
        with self.lock:
            self.history = History()
            if self.code is not None:
                self.history.cutoff = int(time.monotonic())

    def end_history(self):
        with self.lock:
            self.history = None

    def clear_history(self, app):
        with self.lock:
            self.history.clear(app)

    def history_snapshot(self):
        with self.lock:
            return self.history.snapshot()

    def mute(self, app):
        if app not in reports.APPS:
            raise ValueError("select a harness")
        with self.lock:
            self.inbox.muted.symmetric_difference_update({app})
            self.revision += 1

    def acknowledge(self, through):
        with self.lock:
            self.inbox.read_through = min(through, self.inbox.serial)
            self.revision += 1

    def pulse(self, checks=None):
        with self.lock:
            if checks is not None:
                # Update visible health promptly without forcing a full table
                # redraw merely because the age of a read changed.
                if (checks.keys() != self.checks.keys() or
                        any(check["state"] != self.checks[name]["state"] for name, check in checks.items())):
                    self.revision += 1
                self.checks = checks
            now = time.monotonic()
            if self.last_pulse is not None:
                self.cadence = now - self.last_pulse
            self.last_pulse = now
            self.pulse_at = datetime.now().strftime("%H:%M:%S")
            if self.ready and not (self.omitted or self.gaps or self.unresolved):
                self.healthy_at = self.pulse_at

    def report_failure(self, message):
        """Keep a writer failure visible without marking socket data missing."""
        with self.lock:
            if self.report_incomplete:
                return
            self.report_incomplete = True
            self.gaps += 1
            self.revision += 1
            when = datetime.now().astimezone().isoformat(timespec="seconds")
            row = dict(app="Monitor", event="GAP", time=when)
            self.notices.appendleft((stamp(when), "Gap", message))
            self.inbox.add(row, "Report incomplete", lines=(message,), important=True,
                           target=("Coverage", ()))

    def finish(self, code, error=None):
        with self.lock:
            if self.history is not None:
                self.history.cutoff = int(time.monotonic())
            self.ended = datetime.now().strftime("%H:%M:%S")
            self.code = code
            self.error = error
            self.revision += 1

    def record(self, row, changed=False, notes=(), alert=None, quiet=False):
        if row["source"] not in ("events", "sampled"):
            raise ValueError("live observations only")
        with self.lock:
            self.revision += 1
            self._apply(row, changed, notes, quiet)
            if alert:
                self.inbox.add(row, "TCP upload threshold", lines=(alert,), important=True)

    def _apply(self, row, changed, notes, quiet):
        app, kind = row["app"], row["event"]
        if kind == "STATUS":
            if "udp_bindings" in row:
                counts = reports.binding_counts(row)
                for key in self.bindings.keys() | counts.keys():
                    count = counts.get(key, 0)
                    self.bindings[key] = count, max(count, self.bindings.get(key, (0, 0))[1])
            if "coverage" in row:
                self.coverage = row["coverage"]
                self.source = row["source"]
                ready = self.coverage["collector"]["status"] in ("verified", "sampled")
                if ready and not self.ready and self.last_pulse is not None and not (
                        self.omitted or self.gaps or self.unresolved):
                    self.healthy_at = self.pulse_at
                self.ready = ready
            if "diagnostic_reads" in row:
                self.checks = row["diagnostic_reads"]
            if row.get("changes"):
                self.inbox.add(row, "Coverage changed", tuple(row["changes"]), row["changes"], important=True,
                               target=("Coverage", ()))
                self.notices.appendleft((stamp(row["time"]), "Changed", ", ".join(row["changes"])))
            return
        # Group by harness and socket visibility, never by observed address.
        # Windows decisions and Linux send attempts have no socket counters.
        missing = kind == "UNKNOWN" or row.get("socket_peer_missing") is True
        if kind in ("UNKNOWN", "FIRST", "TRANSFER") and row.get("protocol") in ("udp", "udp4", "udp6"):
            bucket = app, missing
            if bucket not in self.udp:
                self.udp[bucket] = reports.PeerBytes()
            self.udp[bucket].record(row)
        if kind in ("GAP", "RECOVER", "UNVERIFIED", "UNKNOWN"):
            if kind == "GAP":
                # A bounded or denied evidence read cannot invalidate TCP
                # counters in the same second. Keep the overall warning.
                if row.get("gap_scope") == "evidence":
                    self.evidence_gaps += 1
                    if row.get("skipped_bytes") and row.get("log_app") in reports.APPS:
                        self.partial_logs.add(row["log_app"])
                elif self.history is not None:
                    self.history.record(row)
                message = row["detail"][:400]
                self.inbox.add(row, "Coverage gap", message, (message,), important=True, target=("Coverage", ()))
            elif kind == "UNVERIFIED":
                hint = row.get("subject", {}).get("candidate")
                hint = hint if hint in reports.APPS else "unknown"
                self.owner_hints[hint] += 1
                code = row.get("owner_gap")
                reason = reports.OWNER_GAPS.get(code, reports.OWNER_GAPS["lookup"])
                lines = (f"Name hint   {hint}", reason, "Destination withheld")
                self.inbox.add(row, "Unverified owner", lines, lines, important=True, target=("Coverage", ()))
            elif kind == "UNKNOWN":
                target = ("udp", app, True) if (app, True) in self.udp else ()
                self.inbox.add(row, "Unknown destination", important=True, target=("Coverage", target))
            self.gaps += int(kind == "GAP")
            self.unresolved += int(kind in ("UNVERIFIED", "UNKNOWN"))
            # A late native heartbeat marks coverage partial but leaves live sockets intact.
            if kind == "GAP" and ("interrupted" in row or row.get("interval_reset")):
                self.flows.clear()
            self.notices.appendleft((stamp(row["time"]), kind.title(), row["detail"][:400]))
            return
        if kind in ("HISTORY", "LOG", "CACHE", "MARKER"):
            reports.valid_signal(app, row["signal"])
            summary = reports.signal_summary(row)
            origin = "History" if kind == "HISTORY" else "New record"
            key = app, origin, summary
            old = self.signals.pop(key, None)
            times = deepcopy(old.times) if old else reports.EvidenceTimes()
            count = row.get("entries", 1)
            times.record(row, count)
            # signal_summary already validated this enum. Never retain the title value.
            title_state = (row.get("field_summary", {}).get("title_state")
                           if row["signal"] in reports.SIFT_KEYS else None)
            # Removal and model selection do not indicate an outbound share attempt.
            sharing = row["signal"] in SHARE_ALERTS
            signal = Signal(app, origin, summary, times, row["signal"], title_state, sharing, notes,
                            count + (old.count if old else 0),
                            bool(row.get("changes") or old and old.changed))
            self.signals[key] = signal
            if kind != "HISTORY":
                reason = ("Possible chat title" if signal.sensitive else
                          SHARE_ALERTS.get(row["signal"], summary.split(" | ")[0]))
                self.inbox.add(row, reason, summary, (summary, *notes, "Local evidence only. Delivery unknown."),
                               important=signal.sensitive or sharing, count=count, target=("Evidence", key))
            if len(self.signals) > MAX_SIGNALS:
                self.signals.popitem(last=False)
                self.omitted += 1
            return
        if kind not in START + STATES:
            return  # PEER, NEW and KNOWN are followed by the detailed FIRST.
        if kind == "TRANSFER" and (row.get("counter_scope") == "socket" or
                                   row.get("destination_known") is False or
                                   "next_flow" in row or row.get("protocol", "").startswith("udp")):
            self.unassigned[app] += 1
            return
        ref = app, row.get("flow")
        if kind in START:
            key = reports.key(row)
            peer = self.peers.get(key)
            if peer is None:
                peer = self.peers[key] = Peer(key, row["time"], row["time"],
                                              network=network_ranges.lookup(key[1]))
                if len(self.peers) > MAX_PEERS:
                    self.peers.popitem(last=False)
                    self.omitted += 1
            index = process_key(row, key)
            group = self.groups.get(index)
            if group is None:
                group = self.groups[index] = Peer(key, row["time"], row["time"],
                                                 process_label=process_label(row), network=peer.network)
                if len(self.groups) > MAX_GROUPS:
                    self.groups.popitem(last=False)
                    self.group_omissions += 1
            if ref[1] is not None:
                # Never reattach late deltas to a replacement group after eviction.
                self.flows[ref] = weakref.ref(peer), weakref.ref(group), index
                if len(self.flows) > MAX_FLOWS:
                    self.flows.popitem(last=False)
                    self.omitted += 1
        else:
            link = self.flows.get(ref)
            if kind == "END" or (kind == "CLOSED" and "tcp_state" in row):
                self.flows.pop(ref, None)
            if link is None:
                return
            peer, group, index = link[0](), link[1](), link[2]
            key = index[0]
            if peer is None or self.peers.get(key) is not peer:
                if group is not None and self.groups.get(index) is group:
                    self.groups.move_to_end(index)
                    group.update(row, changed)
                    if self.history is not None:
                        self.history.record(row, group, group)
                return
            if self.groups.get(index) is not group:
                group = None
        self.peers.move_to_end(key)
        if kind in START:
            if "version_context" in row:
                entry = row["version_context"]
                label = versions.describe(entry)
                peer.builds = (label, *(old for old in peer.builds if old != label))[:8]
                group.builds = (label,)
                if entry["state"] == versions.CHANGED:
                    group.transition = True
                    self.inbox.add(row, label, lines=("Compared with the selected pin. Timing alone cannot show cause.",
                                                      "See Connections for individual changes."))
            group.notes = peer.notes = notes
            self.inbox.network(row, key, changed, notes, quiet)
            self.preview.record(row)
        peer.update(row, changed)
        if group is not None:
            self.groups.move_to_end(index)
            group.update(row, changed)
        if self.history is not None:
            self.history.record(row, peer, group)

    def status(self):
        with self.lock:
            age = None if self.last_pulse is None else time.monotonic() - self.last_pulse
            stale = self.code is None and age is not None and age > (3 if self.source == "sampled" else 5)
            if self.code is not None:
                state = "Unavailable" if self.code else "Paused" if self.stop.is_set() else "Stopped"
            elif self.stop.is_set():
                state = "Stopping"
            elif stale or self.omitted or self.gaps or self.unresolved:
                state = "Degraded"
            elif self.ready and age is not None:
                state = "Live"
            else:
                state = "Starting"
            return dict(state=state, age=age, source=self.source, cadence=self.cadence, stale=stale,
                        pulse_at=self.pulse_at, healthy_at=self.healthy_at,
                        revision=self.revision, gaps=self.gaps, evidence_gaps=self.evidence_gaps,
                        unresolved=self.unresolved,
                        omitted=self.omitted, error=self.error, ended=self.ended,
                        report_incomplete=self.report_incomplete)

    def snapshot(self, by_process=False):
        with self.lock:
            groups = {k: replace(g) for k, g in self.groups.items()} if by_process else {}
            coverage = self.coverage
            if self.checks and "diagnostics" in coverage:
                # A heartbeat can supersede the latest periodic STATUS. Keep
                # both levels in sync without mutating recorded snapshots.
                cell = diagnostics.capability(self.checks)
                if self.partial_logs:
                    cell["reason"] += " | partial log history"
                coverage = dict(coverage, diagnostics=cell)
            return dict(groups=groups, group_omissions=self.group_omissions,
                        **self.inbox.snapshot(), peers=[replace(p) for p in self.peers.values()],
                        signals=list(self.signals.values()), notices=list(self.notices),
                        coverage=coverage, checks=self.checks, partial_logs=frozenset(self.partial_logs),
                        owner_hints=dict(self.owner_hints), unassigned=dict(self.unassigned), bindings=dict(self.bindings),
                        udp={k: v.snapshot() for k, v in self.udp.items() if k[1] or v.values})
