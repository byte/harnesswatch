"""Local report inspection, explicit pinning and allowlist-only sharing."""
from collections import Counter, deque
from contextlib import contextmanager
from dataclasses import dataclass
import datetime as dt
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import threading

import amp_signals
import change_notes
import diagnostics
import network_ranges
import sift_fields
import versions
import volume


COLLECTOR = "M1.1"
APPS = ("Claude", "Codex", "Amp", "Antigravity", "OpenCode", "Cursor", "Grok")
PROTOCOLS = ("tcp4", "tcp6", "udp4", "udp6")
OWNER_GAPS = {
    "lookup": "Owner could not be verified",
    "no-lifetime": "Socket lacked a process lifetime",
    "no-image": "Socket lacked an executable ID",
    "no-live-owner": "Process disappeared before verification",
    "no-snapshot": "No live or exit snapshot was available",
    "lost-exit": "Process disappeared before exit confirmation",
    "exit-check": "Exit snapshot did not pass identity checks",
    "uncorroborated": "No recent matching CLI image was confirmed",
}
KINDS = ("TCP_IO", "TARGET", "DECISION", "FIRST", "ATTEMPT", "CONNECTED", "CLOSED", "END", "UNKNOWN",
         "TRANSFER", "PEER", "KNOWN", "NEW", "HISTORY", "CACHE", "MARKER",
         "LOG", "GAP", "RECOVER", "STATUS", "TOTAL", "UNVERIFIED")
CONTEXT = ("host", "operator", "service", "purpose", "recipient")
ATTRIBUTES = ("source", "workload", "profile", "scope", "component", "version", "image", *CONTEXT)


# Persist only known detector outcomes, never log lines or observed field values.
STATSIG = {
    "Statsig POST ab.chatgpt.com/v1/rgstr": "statsig-post",
    "Statsig event response HTTP 202 (accepted)": "statsig-accepted",
    "Statsig event response (other status)": "statsig-other",
    "Statsig network request failed": "statsig-failure",
}
SIFT_KEYS = {"sift-cache": "sift_indicators", "sift-chrome": "chrome_sift_indicators"}
OPENCODE = {
    "catalog-fetch-failed": "Model catalog GET models.dev/api.json failed",
    "opencode-catalog-fetch-failed": "Model catalog GET models.opencode.ai/api.json failed",
    "stream-title": "Title generation started | may include the prompt | send unverified",
    "stream-build": ("Build agent inference started | may include instructions, local paths and "
                     "skill metadata | send unverified"),
    "upgrade-reported": "Installer reported upgrade success | running version and download source unknown",
    "runtime-opencode-prefix": ("Selected provider ID starting with opencode | possible project, "
                                "session, request and client headers | send unverified"),
    "runtime-other-provider": ("Selected other model provider | possible session and parent "
                               "session headers | send unverified"),
    "share-create": "Session share creation started | success unknown",
    "share-sync": "Share sync started | may include messages and diffs | delivery unknown",
    "share-remove": "Session share removal started | removal unconfirmed",
    "share-sync-error": "Session share sync failed | delivery unknown",
    "share-sync-http-error": "Share sync returned HTTP error | data receipt unknown",
}
SIGNALS = {
    "Claude": ("sift-cache", "sift-chrome", "finch-worker", "finch-record", "summit-next", "summit-last"),
    "Amp": ("telemetry-failure", *amp_signals.LABELS),
    "Codex": tuple(STATSIG.values()),
    "Antigravity": ("clearcut-response",),
    "OpenCode": tuple(OPENCODE),
    "Cursor": (),
    "Grok": (),
}


def image_id(value):
    # Some live macOS executables have no image UUID. Older reports and
    # pins may contain the all-zero sentinel rather than a null value.
    if value in (None, "", "00000000-0000-0000-0000-000000000000"):
        return None
    return value


def valid_signal(app, name):
    if app not in APPS or name not in SIGNALS[app]:
        raise ValueError("invalid report signal")
    return app, name


@contextmanager
def parent_handle(path):
    # Do not normalize ".." away before verifying the preceding directory.
    parts = Path(path).absolute().parts[1:]
    if not parts:
        raise ValueError("invalid report path")
    if sys.platform == "darwin" and parts[0] in ("tmp", "var", "etc"):
        # Only fixed macOS aliases, never a caller-supplied redirect.
        parts = ("private", *parts)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    directory = os.open("/", flags)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = nxt
        yield directory, parts[-1]
    finally:
        os.close(directory)


def regular_input(path, binary=True):
    """Read the verified inode, never a replacement link, device or FIFO."""
    if sys.platform == "win32":
        from windowsfiles import open_file
        return open_file(path, binary=binary)
    with parent_handle(path) as (directory, name):
        expected = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(expected.st_mode):
            raise ValueError("invalid report file")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        fd = os.open(name, flags, dir_fd=directory)
    try:
        current = os.fstat(fd)
        if not stat.S_ISREG(current.st_mode) or not os.path.samestat(current, expected):
            raise ValueError("invalid report file, changed during open")
        if binary:
            return os.fdopen(fd, "rb")
        return os.fdopen(fd, "r", newline="", encoding="utf-8-sig")
    except BaseException:
        os.close(fd)
        raise


def private_file(path, frozen=False, binary=False):
    if sys.platform == "win32":
        from windowsfiles import open_file
        return open_file(path, write=True, frozen=frozen, binary=binary)
    with parent_handle(path) as (directory, name):
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o400 if frozen else 0o600, dir_fd=directory)
    if binary:
        return os.fdopen(fd, "wb", buffering=0)
    return os.fdopen(fd, "w", encoding="utf-8")


class Journal:
    """Write complete rows or retire this session's exclusive output handle."""
    def __init__(self, path, *, on_failure=None):
        self.on_failure = on_failure
        self.file = private_file(path, binary=True)
        self.offset = self.last = 0
        self.failed = False
        self.failure_lock = threading.Lock()

    def write(self, record):
        if self.failed:
            return
        self.append((json.dumps(record) + "\n").encode("utf-8"), record["event_id"])

    def append(self, data, event_id):
        try:
            if self.file.write(data) != len(data):
                raise OSError("short report write")
        except OSError:
            # Only this freshly created file, never reopen by name. Keep the
            # completed prefix readable if the filesystem still permits it.
            try:
                os.ftruncate(self.file.fileno(), self.offset)
            except OSError:
                pass
            self.fail()
        else:
            self.offset += len(data)
            self.last = event_id

    def fail(self, reason=None):
        with self.failure_lock:
            if self.failed:
                return
            self.failed = True
        if reason is None:
            reason = f"Last successful write was event {self.last}. Check free space."
        message = f"Report incomplete. {reason} Start a new report."
        if self.on_failure is not None:
            # May run on the writer thread while the collector is waiting for
            # shutdown. Never route back through the journal or collector lock.
            self.on_failure(message)
        else:
            print(f"GAP       Monitor       {message}", flush=True)

    def close(self):
        try:
            self.file.close()
        except OSError:
            if not self.failed:
                self.fail()


class LiveJournal(Journal):
    """Keep blocking file writes off the foreground collector and alert path."""
    def __init__(self, path, capacity=512, *, on_failure=None):
        super().__init__(path, on_failure=on_failure)
        self.capacity = capacity
        self.pending = deque()
        self.changed = threading.Condition()
        self.closing = False
        self.worker = threading.Thread(target=self.run, name="report-writer", daemon=True)
        try:
            self.worker.start()
        except RuntimeError:
            super().close()
            raise OSError("report writer unavailable") from None

    def write(self, record):
        # Queue immutable, already redacted bytes. Bound both row size and
        # queue depth. A missing row must never be followed by a clean end.
        if self.failed:
            return
        data = (json.dumps(record) + "\n").encode("utf-8")
        with self.changed:
            if self.failed or self.closing:
                return
            if len(data) > 65536:
                self.fail("Record exceeds the 64 KiB read limit.")
            elif len(self.pending) >= self.capacity:
                self.fail("Storage backlog limit reached.")
            else:
                self.pending.append((data, record["event_id"]))
            self.changed.notify()

    def run(self):
        try:
            while True:
                with self.changed:
                    self.changed.wait_for(lambda: self.pending or self.closing or self.failed)
                    if self.failed or not self.pending:
                        return
                    data, event_id = self.pending.popleft()
                self.append(data, event_id)
        except Exception:
            self.fail("Report writer stopped.")
        finally:
            with self.changed:
                self.pending.clear()
            super().close()

    def close(self, timeout=4):
        with self.changed:
            self.closing = True
            self.changed.notify()
        self.worker.join(timeout)
        if self.worker.is_alive():
            self.fail("Timed out waiting for storage. Final write status unknown.")


def check_depth(line):
    # Keep ordinary records on the fast path. In larger records count
    # containers outside strings, skipping escaped quotes and backslashes.
    if line.count(b"[") + line.count(b"{") <= 32:
        return
    depth = 0
    quoted = False
    for match in re.finditer(rb'\\.|["{}\[\]]', line):
        token = match[0]
        if token == b'"':
            quoted = not quoted
        elif not quoted:
            depth += 1 if token in (b"[", b"{") else -1
            if not 0 <= depth <= 32:
                raise ValueError("invalid report nesting")


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("invalid report duplicate field")
    return result


def finite_number(raw):
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("invalid report number")
    return value


def read(path, preview=False):
    tracking = finished = linked = False
    pin_count = None
    snapshot = source = None
    session = None
    number = 0
    with regular_input(path) as f:
        while True:
            line = f.readline(65537)
            if not line:
                break
            if len(line) > 65536:
                raise ValueError("oversized report row")
            # Apply the same strict framing to previews, private review,
            # annotations and pins. Keep versionless legacy records readable.
            check_depth(line)
            try:
                item = json.loads(line.decode("utf-8-sig"), object_pairs_hook=unique_fields,
                                  parse_constant=finite_number,
                                  parse_float=finite_number)
            except (ValueError, RecursionError):
                raise ValueError("invalid report JSON") from None
            schema = item.get("schema", 1) if isinstance(item, dict) else None
            if type(schema) is not int or schema != 1:
                raise ValueError("invalid report schema")
            if "receive_only_gap" in item and not volume.receive_only_gap(item.get("event"), item):
                raise ValueError("invalid report receive-only gap")
            number += 1
            if number == 1:
                if item.get("event") == "SIGNALS" and "pin_count" in item:
                    pin_count = item["pin_count"]
                    if type(pin_count) is not int or pin_count < 1:
                        raise ValueError("invalid report pin count")
                linked = item.get("collector") == COLLECTOR
                tracking = "journal" in item
                session = item.get("session")
            if linked or item.get("collector") == COLLECTOR:
                # One pass, constant space. Never let a fallback or later
                # capability change inherit the preceding source's status.
                if not linked or not tracking or item.get("collector") != COLLECTOR:
                    raise ValueError("invalid report collector sequence")
                if "coverage" in item:
                    coverage = item["coverage"]
                    source = item.get("source")
                    if (item.get("event") != "STATUS" or source not in ("events", "sampled", "history", "replay")
                            or not isinstance(coverage, dict) or not isinstance(coverage.get("collector"), dict)):
                        raise ValueError("invalid report capability snapshot")
                    snapshot = f"{source}-{number}"
                if not snapshot or item.get("source") != source or item.get("capabilities") != snapshot:
                    raise ValueError("invalid report capability reference")
            if tracking or "journal" in item:
                if (not tracking or finished or not session or item.get("session") != session
                        or type(item.get("event_id")) is not int or item["event_id"] != number
                        or item.get("journal") not in ("row", "end")):
                    raise ValueError("invalid report sequence")
                finished = item["journal"] == "end"
                if finished and item.get("event") != "STATUS":
                    raise ValueError("invalid report ending")
            if pin_count is not None and number > 1 and item.get("event") != "PIN":
                raise ValueError("invalid report revision")
            yield item
    if pin_count is not None and number != pin_count + 1:
        raise ValueError("invalid report incomplete pin")
    if tracking and not finished:
        if not preview:
            raise ValueError("invalid report ending, incomplete session")
        print("GAP       Monitor       Incomplete session. Preview only.")


def label(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_. -]{1,120}", value):
        raise ValueError("invalid label")
    return value


def bundle_function(owner):
    # Optional presentation hint. Never authorize rules or alter pin identity with it.
    value = owner.get("function")
    if owner.get("component") == "bundle" and value in ("Desktop", "Bundled CLI", "Bundled helper"):
        return value
    if owner.get("component") in ("bundle", "bundle component") and value in (
            "Language server", "Computer use helper"):
        return value
    if owner.get("component") == "shared-host" and value == "Updater":
        return value


def owner_label(owner):
    component = owner.get("component") or "unknown"
    function = bundle_function(owner)
    return f"{function} ({component})" if function else component


def key(row):
    addr = ipaddress.ip_address(row["ip"])
    if "%" in str(addr) or row["app"] not in APPS or row["protocol"] not in PROTOCOLS:
        raise ValueError("invalid report peer")
    if type(row["port"]) is not int or not 0 < row["port"] <= 65535:
        raise ValueError("invalid report port")
    return row["app"], str(addr), row["port"], row["protocol"]


def read_context(path):
    # No resolver activity. An annotation is a user assertion for this exact peer.
    entries = {}
    if path:
        for row in read(path):
            if not isinstance(row.get("expires"), str):
                raise ValueError("invalid annotation expiry")
            expires = dt.datetime.fromisoformat(row["expires"].replace("Z", "+00:00"))
            if not expires.tzinfo or key(row) in entries:
                raise ValueError("invalid annotation")
            entries[key(row)] = dict({k: label(row[k]) for k in CONTEXT if row.get(k)},
                                     method="local annotation", confidence="unverified",
                                     expires=expires.isoformat())
    return entries


def current(annotation, now):
    if annotation and dt.datetime.fromisoformat(annotation["expires"]) > now:
        return annotation
    return {}


def attributes(row):
    return tuple(row.get(field) for field in ATTRIBUTES)


class HostLabels:
    """Compare explicit labels in like scopes. Never bind an IP to another peer's host."""
    def __init__(self):
        self.hosts = {}
        self.addresses = {}
        self.labels = {}

    @staticmethod
    def context(app, row):
        if not row or row.get("method") != "local annotation" or not row.get("expires"):
            return None
        if row.get("first"):
            first, expires = report_time(row["first"]), report_time(row["expires"])
            if not first.tzinfo or not expires.tzinfo or expires <= first:
                return None
        host = network_ranges.hostname(row.get("host"))
        scope = (app, *(row.get(k) for k in ("source", "profile", "workload", "scope", "component")))
        return (scope, host) if host and all(scope) else None

    def add(self, peer, row):
        app, address, port, proto = peer
        context = self.context(app, row)
        if not context:
            return
        scope, host = context
        self.hosts.setdefault((scope, address), set()).add(host)
        self.addresses.setdefault(context, set()).add(address)
        for field in ("operator", "purpose"):
            value = row.get(field)
            if value and value.casefold() != "unknown":
                self.labels.setdefault((context, port, proto[:3], field), set()).add(value)

    def compare(self, peer, row):
        app, address, port, proto = peer
        context = self.context(app, row)
        if not context:
            return []
        scope, host = context
        result = []
        hosts = self.hosts.get((scope, address))
        if hosts and host not in hosts:
            result.append("new host label on pinned address")
        addresses = self.addresses.get(context)
        if addresses and address not in addresses:
            result.append("different address for pinned host label")
            # Across addresses, only compare labels for the same named
            # endpoint, port and TCP/UDP transport. IPv4/IPv6 may differ.
            for field in ("operator", "purpose"):
                previous = self.labels.get((context, port, proto[:3], field))
                value = row.get(field)
                if previous and value and value.casefold() != "unknown" and value not in previous:
                    result.append(field + " differs for pinned host label")
        return result


class PinIndex:
    """Index only the dimensions used for comparison, never report prose."""
    def __init__(self):
        self.addresses = set()
        self.ports = {}
        self.endpoints = set()
        self.variants = {}
        self.labels = HostLabels()

    def add(self, row):
        peer = key(row)
        app, address, port, _ = peer
        values = attributes(row)
        for value in values:
            if value is not None:
                label(value)
        self.addresses.add((app, address))
        self.ports.setdefault(app, set()).add(port)
        self.endpoints.add(peer[:3])
        self.variants.setdefault(peer, set()).add(values)
        self.labels.add(peer, row)
        return peer

    def compare(self, peer, values, annotation=None):
        app, address, port, _ = peer
        same = self.variants.get(peer)
        if same is None:
            if app not in self.ports:
                return ["first app"]
            extra = self.labels.compare(peer, annotation)
            if (app, address) not in self.addresses:
                return ["new address"] + ([] if port in self.ports[app] else ["new port"]) + extra
            return ["new transport" if peer[:3] in self.endpoints else "new port"] + extra
        if values in same:
            return []
        # Compare only variants at this peer. Do not assemble an apparently
        # familiar executable/version combination from different sightings.
        result = []
        for i, (field, value) in enumerate(zip(ATTRIBUTES, values)):
            if all(previous[i] != value for previous in same):
                result.append(field + (" unavailable" if value is None else " changed"))
        result = result or ["new combination of known attributes"]
        for change in self.labels.compare(peer, annotation):
            if change != "new host label on pinned address" or "host changed" not in result:
                result.append(change)
        return result


def changes(pinned, peer, current_row):
    index = PinIndex()
    for row in pinned:
        index.add(row)
    return index.compare(peer, attributes(current_row), current_row)


# Only allowlisted statuses enter a pin. Never trust report reason strings.
FEATURES = ("collector", "owner", "direction", "open", "close", "bytes",
            "tcp4", "tcp6", "udp4", "udp6", "udp-sendto")
CAPABILITY_STATES = ("verified", "sampled", "unavailable", "permission denied", "untested")


OPTIONAL_FEATURES = ("tcp-bytes", "udp-bytes", "permitted", "blocked")
PLATFORMS = {"darwin": "macOS", "linux": "Linux", "win32": "Windows"}


def checked_snapshot(snapshot):
    required = {"source", *FEATURES}
    if (not isinstance(snapshot, dict) or not required <= snapshot.keys()
            or snapshot.keys() - required - {"platform", *OPTIONAL_FEATURES}
            or snapshot["source"] not in ("events", "sampled")
            or ("platform" in snapshot and snapshot["platform"] not in PLATFORMS.values())
            or any(snapshot[name] not in CAPABILITY_STATES for name in (*FEATURES, *OPTIONAL_FEATURES)
                   if name in snapshot)):
        raise ValueError("invalid report collector snapshot")
    for platform, keys in (("Linux", ("tcp-bytes", "udp-bytes")), ("Windows", ("permitted", "blocked"))):
        present = set(keys).intersection(snapshot)
        if present and (present != set(keys) or snapshot["source"] != "events"
                        or snapshot.get("platform") != platform):
            raise ValueError("invalid report collector features")
    return snapshot


def collector_snapshot(source, fields):
    coverage = fields.get("coverage")
    if source not in ("events", "sampled") or coverage is None:
        return None
    if not isinstance(coverage, dict):
        raise ValueError("invalid report coverage")
    if any(name not in coverage for name in FEATURES):
        return None  # Older reports may only describe some capabilities.
    result = dict(source=source)
    keys = list(FEATURES)
    if "platform" in fields:
        result["platform"] = fields["platform"]
        keys.extend(name for name in OPTIONAL_FEATURES if name in coverage)
    for name in keys:
        if not isinstance(coverage[name], dict):
            raise ValueError("invalid report coverage")
        result[name] = coverage[name].get("status")
    return checked_snapshot(result)


def coverage_changes(before, after, early=False):
    changes = []
    if "platform" in before and "platform" in after and before["platform"] != after["platform"]:
        changes.append(f"platform changed from {before['platform']} to {after['platform']}")
    if before["source"] != after["source"]:
        changes.append(f"collector changed from {before['source']} to {after['source']}")
    if changes:
        return changes
    # At readiness, signal definite losses only. A quiet protocol may yet appear.
    for name in (*FEATURES, *OPTIONAL_FEATURES):
        if name not in before or name not in after or before[name] == after[name]:
            continue
        if early and (name not in OPTIONAL_FEATURES or after[name] not in ("unavailable", "permission denied")):
            continue
        changes.append(f"{name} observation changed from {before[name]} to {after[name]}")
    return changes


def binding_counts(row):
    """The sampled binding inventory contains no ports, PID or traffic evidence."""
    entries = row["udp_bindings"]
    if (row.get("source") != "sampled" or not isinstance(entries, list)
            or len(entries) > 2 * (len(APPS) + 1)):
        raise ValueError("invalid report UDP bindings")
    counts = {}
    for entry in entries:
        if (not isinstance(entry, list) or len(entry) != 3
                or entry[0] not in (*APPS, "shared ChatGPT host") or entry[1] not in ("udp4", "udp6")
                or type(entry[2]) is not int or not 0 < entry[2] < 2**64
                or tuple(entry[:2]) in counts):
            raise ValueError("invalid report UDP binding")
        counts[entry[0], entry[1]] = entry[2]
    return counts


class CaptureHealth:
    """Bounded summary of coverage evidence, separate from app signals."""
    def __init__(self):
        self.snapshot = self.reference = None
        self.block_audit = self.sleep_clock = None
        self.metrics = {}
        self.peak = {}

    def record(self, row):
        def measured(value):
            if type(value) is not int or not 0 <= value < 2**64:
                raise ValueError("invalid report coverage count")
            return value

        if row["event"] == "UNVERIFIED":
            code = row.get("owner_gap")
            reason = OWNER_GAPS.get(code) if isinstance(code, str) else None
            label = "Unverified · " + (reason or OWNER_GAPS["lookup"])
            self.metrics[label] = self.metrics.get(label, 0) + 1
        elif row["event"] == "STATUS":
            snapshot = collector_snapshot(row.get("source"), row)
            if snapshot:
                if self.snapshot and self.snapshot["source"] != snapshot["source"]:
                    self.metrics.clear()
                self.snapshot = snapshot
            if "reference_collector" in row:
                self.reference = checked_snapshot(row["reference_collector"])
            for key, label in (("interval", "coverage interval"),
                               ("late_first_sightings", "late first sightings"),
                               ("sources_without_metadata", "sources removed without metadata"),
                               ("missing_counter_rows", "samples with missing byte readings"),
                               ("recovered_udp_rows", "UDP rows recovered on reread"),
                               ("sample_age_ms", "last sample age ms"),
                               ("sample", "samples"), ("sample_interval_ms", "last sample interval ms")):
                if row.get(key) is not None:
                    self.metrics[label] = measured(row[key])
            if row.get("sleep_clock") is not None:
                if type(row["sleep_clock"]) is not bool:
                    raise ValueError("invalid report sleep clock")
                self.sleep_clock = row["sleep_clock"]
            if "windows_block_audit" in row:
                if row.get("source") != "events" or type(row["windows_block_audit"]) is not bool:
                    raise ValueError("invalid report Windows audit coverage")
                self.block_audit = row["windows_block_audit"]
            if "udp_bindings" in row:
                for (app, proto), count in binding_counts(row).items():
                    label = f"{app} {proto} bindings without peer, sends unknown"
                    self.peak[label] = max(count, self.peak.get(label, 0))
            if "tcp_readings" in row or "tcp_observations" in row:
                total = measured(row.get("tcp_observations"))
                readings = measured(row.get("tcp_readings"))
                if readings > total:
                    raise ValueError("invalid report TCP coverage")
                self.metrics["TCP rows with byte measurements"] = readings
                self.metrics["TCP rows without byte measurements"] = total - readings
            losses = row.get("losses", {})
            if not isinstance(losses, dict):
                raise ValueError("invalid report losses")
            for key, label in (("sequence", "missing native sequence numbers"),
                               ("native pipe drops", "dropped native frames"),
                               ("Linux ring overflow", "Linux ring drops"),
                               ("Linux target incomplete", "Linux incomplete targets"),
                               ("Linux state tracking reset", "Linux TCP tracking resets"),
                               ("owner discontinuity", "owner changes or revalidation failures"),
                               ("unresolved", "unresolved sampled rows"),
                               ("closed or reused descriptor", "closed or reused descriptors"),
                               ("access denied", "denied checks"),
                               ("missing table", "missing table samples"),
                               ("dropped sample", "sample snapshots dropped before display"),
                               ("late native heartbeat", "late heartbeats"),
                               ("malformed", "malformed rows")):
                if key in losses:
                    self.metrics[label] = measured(losses[key])
        elif row["event"] in ("GAP", "DECISION", "TARGET", "TCP_IO"):
            for key, label in (("queue_delay_ms", "output delay ms"),
                               ("audit_delay_ms", "Windows audit delay ms"),
                               ("kernel_delay_ms", "Linux target delay ms"),
                               ("heartbeat_age_ms", "heartbeat age ms"),
                               ("interrupted", "interrupted observations")):
                if key in row:
                    self.peak[label] = max(self.peak.get(label, 0), measured(row[key]))
            for key, label in (("sleep_change_ms", "sleep offset change ms"),
                               ("wall_shift_ms", "wall clock change ms")):
                if key in row:
                    if type(row[key]) is not int:
                        raise ValueError("invalid report clock shift")
                    self.peak[label] = max(self.peak.get(label, 0), measured(abs(row[key])))
            if row.get("system_delivery_failures"):
                label = "host delivery warnings across all listeners"
                self.metrics[label] = self.metrics.get(label, 0) + 1

    def show(self, counts):
        if self.snapshot:
            snap = self.snapshot
            print("Collector", snap["source"], "| last status", snap["collector"],
                  "| observed features do not establish completeness")
            if "platform" in snap:
                print("  Platform", snap["platform"])
            print(" ", " | ".join(f"{name} {snap[name]}" for name in (*FEATURES[1:], *OPTIONAL_FEATURES)
                                   if name in snap))
            if self.reference:
                for change in coverage_changes(self.reference, snap):
                    print("  vs reference |", change)
        if self.sleep_clock is not None:
            print("Sleep detection |", "paired clocks" if self.sleep_clock else "wall clock comparison only")
        if self.block_audit is not None:
            scope = "permits and blocks" if self.block_audit else "permits only, block auditing disabled"
            print(f"Windows audit policy | {scope} | delayed or missing records possible")
        if counts["GAP"] or counts["UNKNOWN"] or counts["UNVERIFIED"]:
            print(f"Coverage | {counts['GAP']} notices | {counts['UNKNOWN']} unknown destinations"
                  f" | {counts['UNVERIFIED']} unverified owners | missing connections unknown")
        for label, value in self.metrics.items():
            print(f"  {label} {value}")
        for label, value in self.peak.items():
            print(f"  Peak reported {label} {value}")


class Comparison:
    def __init__(self, args):
        self.profile = label(args.profile)
        self.workload = label(args.workload)
        self.scope = "local-and-public" if args.include_local else "public"
        self.entries = read_context(args.context)
        self.notes = {}
        self.pinned = PinIndex()
        self.builds = versions.Index()
        self.peers = set()
        self.notified = set()
        self.signals = set()
        self.evidence_enabled = not getattr(args, "network_only", False)
        self.reference_evidence = None
        self.reference_collector = None
        self.reference_sift = {}
        self.reference_checks = None
        self.last_checks = None
        if args.baseline and args.baseline.suffix.lower() != ".csv":
            for item in read(args.baseline):
                if item.get("event") == "PIN":
                    item["image"] = image_id(item.get("image"))
                    self.peers.add(self.pinned.add(item)[:3])
                    self.builds.pin(item)
                elif item.get("event") == "SIGNALS":
                    if self.reference_evidence is not None or type(item.get("enabled")) is not bool:
                        raise ValueError("invalid report signal reference")
                    self.reference_evidence = item["enabled"]
                    self.notes = change_notes.checked(item.get("change_notes", {}))
                    if "collector_snapshot" in item:
                        self.reference_collector = checked_snapshot(item["collector_snapshot"])
                    if "diagnostic_states" in item:
                        if not self.reference_evidence:
                            raise ValueError("invalid report diagnostic reference")
                        self.reference_checks = diagnostics.validate_states(item["diagnostic_states"])
                    for entry in item["signals"]:
                        if not isinstance(entry, list) or len(entry) != 2:
                            raise ValueError("invalid report signal")
                        self.signals.add(valid_signal(*entry))
                    for signal, field in SIFT_KEYS.items():
                        if field in item:
                            if not self.reference_evidence or ("Claude", signal) not in self.signals:
                                raise ValueError("invalid report Sift reference")
                            self.reference_sift[signal] = sift_fields.validated_indicators(item[field])
                elif "ip" in item:
                    # Legacy event journals retain the app/address/port
                    # comparison, without promoting them to reference pins.
                    self.peers.add((item["app"], item["ip"], int(item["port"])))

    def annotate(self, source, kind, app, fields, presentation=None):
        fields.update(profile=self.profile, workload=self.workload, scope=self.scope)
        if kind == "STATUS":
            fields["evidence_enabled"] = self.evidence_enabled
            result = []
            if self.reference_collector and "coverage" in fields:
                snapshot = collector_snapshot(source, fields)
                self.builds.current = snapshot
                final = "active" in fields
                if snapshot and (final or snapshot["collector"] in ("verified", "sampled")):
                    fields["reference_collector"] = self.reference_collector
                    for change in coverage_changes(self.reference_collector, snapshot, early=not final):
                        if ("collector", change) not in self.notified:
                            self.notified.add(("collector", change))
                            result.append(change)
            if (self.reference_evidence is not None and self.evidence_enabled != self.reference_evidence
                    and "coverage" not in self.notified):
                self.notified.add("coverage")
                result.append("evidence coverage changed")
            if self.reference_checks and self.evidence_enabled and "diagnostic_reads" in fields:
                states = {k: v["state"] for k, v in fields["diagnostic_reads"].items()}
                fields["reference_checks"] = self.reference_checks
                if states != self.last_checks:
                    self.last_checks = states
                    result.extend(diagnostics.changes(self.reference_checks, states))
            return result
        if kind in ("HISTORY", "LOG", "CACHE", "MARKER") and fields.get("signal"):
            key_signal = valid_signal(app, fields["signal"])
            signal = key_signal[1]
            if signal in self.reference_sift:
                current_indicators = sift_fields.indicators(fields)
                if current_indicators is not None:
                    history = kind == "HISTORY"
                    added = sorted(i for i in current_indicators - self.reference_sift[signal]
                                   if (signal, history, i) not in self.notified)
                    if added:
                        self.notified.update((signal, history, i) for i in added)
                        fields["sift_added"] = added
                        when = "historical" if history else "newly observed"
                        return [f"{when} Sift indicators absent from reference | " + ", ".join(added)]
            # History never claims new activity. A later live observation
            # still gets its own alert, even if history included this result.
            if self.reference_evidence and key_signal not in self.signals:
                token = (kind == "HISTORY", key_signal)
                if token not in self.notified:
                    self.notified.add(token)
                    return ["historical signal absent from reference" if kind == "HISTORY" else
                            "new local signal vs reference, peer unknown"]
            return []
        if kind not in ("FIRST", "DECISION", "TARGET", "TCP_IO", "PEER", "NEW", "KNOWN"):
            return []
        peer = key(dict(fields, app=app))
        now = dt.datetime.now(dt.timezone.utc)
        context = current(self.entries.get(peer), now)
        fields["destination"] = dict({k: context.get(k) for k in CONTEXT},
                                     method=context.get("method", "Windows decision target" if kind == "DECISION"
                                                        else "Linux outbound target" if kind == "TARGET"
                                                        else "Linux TCP socket" if kind == "TCP_IO"
                                                        else "numeric socket only"),
                                     confidence=context.get("confidence", "unknown"),
                                     expires=context.get("expires"), observed=now.isoformat())
        if (not self.pinned.variants or (source == "events" and kind not in ("FIRST", "DECISION", "TARGET", "TCP_IO"))
                or (source == "sampled" and "sampled_flow" in fields)):
            return []
        identity = fields.get("subject", {})
        row = dict(context, profile=self.profile, workload=self.workload, scope=self.scope,
                   source=source, component=identity.get("component", fields.get("component")),
                   image=image_id(identity.get("image")), version=identity.get("version"))
        variant = peer, attributes(row)
        token = variant
        snapshot = self.builds.current
        if (self.notes and kind in ("FIRST", "TARGET", "TCP_IO", "DECISION") and snapshot
                and snapshot.get("platform") and snapshot["platform"] == self.reference_collector.get("platform")
                and source == snapshot["source"] == self.reference_collector["source"]
                and snapshot["collector"] == self.reference_collector["collector"]
                and snapshot["collector"] in ("verified", "sampled")):
            dest = fields["destination"]
            meta = dict(row, owner_method=identity.get("method"), confidence=identity.get("confidence") or "unknown",
                        parents=identity.get("parents", []), method=dest["method"], expires=dest["expires"])
            entry = self.notes.get(change_notes.identity(snapshot["platform"], *variant, meta))
            if entry and (not entry["through"] or change_notes.eligible(meta)):
                lines, quiet = change_notes.describe(entry)
                if presentation is not None:
                    presentation.update(lines=lines, quiet=quiet)
                # A snoozed observation cannot consume the first normal alert
                # after expiry, or the alert for a different owner method.
                if quiet:
                    token = (*variant, "snoozed")
        if token in self.notified:
            return []
        comparable = (snapshot and snapshot.get("platform") and self.reference_collector
                      and snapshot["platform"] == self.reference_collector.get("platform")
                      and source == snapshot["source"] == self.reference_collector["source"])
        result = self.pinned.compare(*variant, annotation=row if comparable else None)
        self.builds.check(source, app, fields, self.reference_collector, result)
        if result:
            self.notified.add(token)
        return result


class EvidenceTimes:
    """Keep discovery and retained source timestamps on distinct timelines."""
    def __init__(self):
        self.discovery = {}
        self.retained = {}
        self.basis = None
        self.incomplete = False

    def record(self, row, count):
        seen = row.get("observed", row["time"])
        if not self.discovery:
            self.discovery = dict(first=report_time(seen), last=report_time(seen))
        extend_range(self.discovery, seen)
        if row["signal"] in SIFT_KEYS:
            self.basis = "Cache file modification times"
            low, high = row.get("oldest_file"), row.get("newest_file")
        elif (row["signal"] in STATSIG.values() or row["signal"] in OPENCODE
              or row["signal"] in amp_signals.LABELS):
            self.basis = "Diagnostic timestamps"
            low, high = row.get("earliest_record"), row.get("latest_record")
            missing = row.get("undated", 0)
            if type(missing) is not int or not 0 <= missing <= count:
                raise ValueError("invalid report undated count")
            self.incomplete |= bool(missing)
        else:
            return
        if low is None or high is None:
            self.incomplete = True
        for stamp in (low, high):
            if stamp is not None:
                if not self.retained:
                    self.retained = dict(first=report_time(stamp), last=report_time(stamp))
                extend_range(self.retained, stamp)
        if low is not None and high is not None and report_time(low) > report_time(high):
            raise ValueError("invalid report evidence interval")

    def show(self):
        def span(times):
            if not times:
                return "unavailable"
            first, last = (times[k].isoformat(timespec="seconds") for k in ("first", "last"))
            return first if first == last else f"{first} through {last}"
        print("   Discovered", span(self.discovery))
        if self.basis:
            suffix = " | partial dates" if self.incomplete and self.retained else ""
            print(f"   {self.basis} {span(self.retained)}{suffix}")


def signal_summary(row):
    """Reconstruct evidence from enums only. Imported prose is never printed."""
    signal = row["signal"]
    if signal in SIFT_KEYS:
        status = row.get("status")
        if status is not None and status not in sift_fields.OUTCOMES:
            raise ValueError("invalid report Sift outcome")
        label = "Chrome Default | Sift" if signal == "sift-chrome" else "Sift"
        parts = [label, "s-cdn.anthropic.com", status or "outcome unavailable"]
        if "fields" in row:
            if type(row["fields"]) is not int or not 0 <= row["fields"] <= 512:
                raise ValueError("invalid report field count")
            parts.append(f"{row['fields']} fields")
        if "field_summary" in row:
            parts.append(sift_fields.render(row["field_summary"]))
        else:
            parts.append("field and title breakdown unavailable")
        if "sift_added" in row:
            added = sift_fields.validated_indicators(row["sift_added"])
            if not added or not added <= (sift_fields.indicators(row) or set()):
                raise ValueError("invalid report Sift changes")
            parts.append("absent from reference | " + ", ".join(sorted(added)))
        return " | ".join(parts)
    if signal in amp_signals.LABELS:
        return amp_signals.describe(signal, row.get("amp_metrics", {}))
    if signal == "clearcut-response":
        code = row.get("response_status")
        if code is None:
            return "Clearcut response, status unavailable"
        if type(code) is not int or not 100 <= code <= 599:
            raise ValueError("invalid report response status")
        return f"Clearcut HTTP {code}"
    for description, key_name in STATSIG.items():
        if key_name == signal:
            return description
    if signal in OPENCODE:
        return OPENCODE[signal]
    return {"telemetry-failure": "Telemetry send failed",
            "finch-worker": "Umber Finch worker started",
            "finch-record": "Umber Finch record, delivery unverified",
            "summit-next": "Glistening Summit next trace",
            "summit-last": "Glistening Summit last trace"}[signal]


def report_time(stamp):
    if not isinstance(stamp, str):
        raise ValueError("invalid report time")
    return dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def extend_range(entry, stamp):
    # Old reports can have naive timestamps. Don't silently assign a zone
    # to them or sort mixed offsets lexicographically.
    stamp = report_time(stamp)
    if (entry["first"].tzinfo is None) != (stamp.tzinfo is None):
        raise ValueError("invalid report time zone combination")
    entry["first"] = min(entry["first"], stamp)
    entry["last"] = max(entry["last"], stamp)


class LinuxTotals:
    """Count socket operations separately from connect and send attempts."""
    def __init__(self):
        self.sizes = Counter()
        self.calls = self.attempts = self.missing = 0
        self.tracked = self.established = self.closed = self.unconfirmed = 0

    def transition(self, established, connected):
        if established:
            self.established += 1
        else:
            self.closed += 1
            self.unconfirmed += int(not connected)

    def record(self, proto, row):
        if "operation" in row:
            key = row["operation"]
            amount = row.get("tcp_bytes")
            if (key not in ("read", "write") or not proto.startswith("tcp")
                    or type(amount) is not int or not 0 < amount < 2**31
                    or "udp_attempted_bytes" in row):
                raise ValueError("invalid report Linux TCP operation")
            self.calls += 1
        else:
            self.attempts += 1
            if row.get("flow") is not None:
                if proto not in ("tcp4", "tcp6"):
                    raise ValueError("invalid report Linux tracked protocol")
                self.tracked += 1
            if "tcp_bytes" in row:
                raise ValueError("invalid report Linux TCP attempt")
            if "udp_attempted_bytes" not in row:
                self.missing += int(proto.startswith("udp"))
                return False
            key = "udp"
            amount = row["udp_attempted_bytes"]
            if not proto.startswith("udp") or type(amount) is not int or not 0 <= amount < 2**31:
                raise ValueError("invalid report Linux UDP length")
        self.sizes[key] += amount
        return True

    def describe(self):
        parts = []
        if self.tracked:
            parts.append(f"TCP tracked {self.tracked}, established {self.established}, closed {self.closed}")
            if self.unconfirmed:
                parts.append(f"{self.unconfirmed} closed without observed establishment")
            if self.closed < self.tracked:
                parts.append(f"no close observed for {self.tracked - self.closed}")
            if not self.sizes:
                parts.append("bytes unknown")
        for key, label in (("write", "TCP written"), ("read", "TCP read"), ("udp", "UDP attempted")):
            if key in self.sizes:
                parts.append(f"{label} {self.sizes[key]:,} B")
        if parts:
            if self.missing:
                parts.append(f"UDP sizes unknown for {self.missing} attempts")
            return " | ".join(parts) + " | delivery unknown"
        return "bytes and delivery unknown"


class PeerBytes:
    """Aggregate observed counters only. Never assign cross-peer UDP deltas."""
    def __init__(self):
        self.values = {}
        self.continued = self.incomplete = 0
        self.layer = None

    def record(self, row):
        if "counter_layer" in row:
            layer = row["counter_layer"]
            if (layer not in ("linux-tcp-info", "windows-estats") or row.get("source") != "sampled"
                    or self.layer not in (None, layer)
                    or row.get("protocol") not in ("tcp4", "tcp6")):
                raise ValueError("invalid report byte source")
            self.layer = layer
        initial = row["event"] != "TRANSFER"
        if initial and row.get("counter_continuation"):
            self.continued += 1
            return
        fields = ("first_sent", "first_received") if initial else ("sent_delta", "received_delta")
        incomplete = False
        for field in fields:
            value = row.get(field)
            if value is None:
                incomplete = True
            elif type(value) is not int or not 0 <= value < 2**64:
                raise ValueError("invalid report byte counter")
            else:
                self.values[field] = self.values.get(field, 0) + value
        if incomplete or row.get("discontinuity"):
            self.incomplete += 1

    def snapshot(self):
        """Detach aggregate measurements from a live reader without exposing any peer."""
        return dict(initial_sent=self.values.get("first_sent"), initial_received=self.values.get("first_received"),
                    sent_growth=self.values.get("sent_delta"), received_growth=self.values.get("received_delta"),
                    incomplete_counter_observations=self.incomplete, continued_readings=self.continued)

    def describe(self, growth_only=False):
        def size(field):
            return f"{self.values[field]:,} B" if field in self.values else "unknown"
        growth = (f"  Observed growth | sent {size('sent_delta')} | received {size('received_delta')}"
                  f" | incomplete readings {self.incomplete}")
        if growth_only:
            return growth
        layer = {"linux-tcp-info": "  Linux TCP_INFO | data bytes sent include retransmissions\n",
                 "windows-estats": "  Windows EStats | TCP data bytes include retransmissions\n"}.get(self.layer, "")
        return (layer + f"  Socket counters at first sight | sent {size('first_sent')} | "
                f"received {size('first_received')}\n"
                f"{growth} | continued sockets skipped {self.continued}")


PREVIEW_SHARE = object()


@dataclass(frozen=True)
class EventCounts:
    """Only retain a count for each allowed event, never text from a report."""
    values: tuple

    @classmethod
    def capture(cls, counts):
        return cls(tuple(counts.get(kind, 0) for kind in KINDS))

    def payload(self):
        if (len(self.values) != len(KINDS) or not any(self.values)
                or any(type(n) is not int or not 0 <= n < 2**63 for n in self.values)):
            raise ValueError("invalid report counts")
        counts = {kind: n for kind, n in zip(KINDS, self.values) if n}
        return json.dumps(dict(schema=1, counts=counts), sort_keys=True)

    def save(self, path):
        data = (self.payload() + "\n").encode("ascii")
        with private_file(path, binary=True) as output:
            if output.write(data) != len(data):
                raise OSError("short counts write")


def review(path, pin=None, share=None, simulation=None, uploads=None, *, baseline=None, choices=(), plan_only=False):
    if ((choices and not baseline) or (baseline and (share or simulation or uploads))
            or (plan_only and (pin or choices or share or simulation or uploads))):
        raise ValueError("invalid report revision options")
    counts = Counter()
    capture = CaptureHealth()
    transitions = versions.Summary()
    peers = {}
    functions = {}
    counters = {}
    decisions = {}
    linux = {}
    linux_connections = {}
    unassigned = {}
    udp = {}
    unknown = {}
    active = {}
    sessions = set()
    sources = set()
    signals = set()
    sift = {signal: set() for signal in SIFT_KEYS}
    incomplete_sift = set()
    summaries = Counter()
    times = {}
    omitted = 0
    enabled = set()
    checks = ()
    check_states = check_changes = None
    for row in read(path, preview=not (pin or share or simulation or uploads or baseline or plan_only)):
        if simulation or uploads or baseline or plan_only:
            if row.get("collector") != COLLECTOR or row.get("source") not in ("sampled", "events"):
                raise ValueError("invalid report for analysis, need a complete live journal")
            if simulation:
                simulation.record(row)
        kind = row.get("event")
        if kind not in KINDS:
            raise ValueError("invalid report event")
        counts[kind] += 1
        if share:
            continue
        source = row.get("source", "legacy")
        if source not in ("events", "sampled", "replay", "history", "legacy"):
            raise ValueError("invalid report source")
        if not isinstance(row.get("time"), str) or not isinstance(row.get("session", ""), str):
            raise ValueError("invalid report timestamp or session")
        sessions.add(row.get("session"))
        if kind in ("STATUS", "GAP", "DECISION", "TARGET", "TCP_IO", "UNVERIFIED"):
            capture.record(row)
        if kind == "STATUS" and "diagnostic_reads" in row:
            checks = tuple(diagnostics.describe(row["diagnostic_reads"]))
            check_states = {k: v["state"] for k, v in row["diagnostic_reads"].items()}
            check_changes = None
            if "reference_checks" in row:
                prior = diagnostics.validate_states(row["reference_checks"])
                check_changes = diagnostics.changes(prior, check_states)
        if kind == "STATUS" and "evidence_enabled" in row:
            if type(row["evidence_enabled"]) is not bool:
                raise ValueError("invalid report evidence setting")
            enabled.add(row["evidence_enabled"])
        if kind in ("HISTORY", "LOG", "CACHE", "MARKER") and "signal" in row:
            app, signal = valid_signal(row["app"], row["signal"])
            signals.add((app, signal))
            summary = (kind, app, signal_summary(row))
            if signal in SIFT_KEYS:
                observed = sift_fields.indicators(row)
                if observed is None:
                    incomplete_sift.add(signal)
                else:
                    sift[signal].update(observed)
            n = row.get("entries", 1)
            if type(n) is not int or not 0 < n < 2**63:
                raise ValueError("invalid report evidence count")
            if len(summaries) < 256 or summary in summaries:
                summaries[summary] += n
                times.setdefault(summary, EvidenceTimes()).record(row, n)
            else:
                omitted += 1
        session, flow = row.get("session"), row.get("flow")
        if flow is not None and (type(flow) is not int or flow <= 0):
            raise ValueError("invalid report flow")
        ref = session, flow
        if kind == "GAP" and "interval" in row and linux_connections:
            linux_connections = {k: v for k, v in linux_connections.items()
                                 if k[0] != session or v[1] == row["interval"]}
        if "tcp_state" in row or ref in linux_connections:
            entry = linux_connections.get(ref)
            established = kind == "CONNECTED"
            if (entry is None or kind not in ("CONNECTED", "CLOSED") or source != "events"
                    or row.get("tcp_state") != ("established" if established else "closed")
                    or type(row.get("interval")) is not int or row["interval"] != entry[1]
                    or (established and entry[2]) or key(row) != entry[0][:4]
                    or any(k in row for k in ("operation", "tcp_bytes", "udp_attempted_bytes"))):
                raise ValueError("invalid report TCP state")
            token, interval, connected = entry
            linux[token].transition(established, connected)
            extend_range(peers[token], row["time"])
            if established:
                linux_connections[ref] = token, interval, True
            else:
                del linux_connections[ref]
            continue
        if kind == "GAP" and "interrupted" in row:
            active = {k: v for k, v in active.items() if k[0] != session}
            unknown = {k: v for k, v in unknown.items() if k[0] != session}
        if kind == "UNKNOWN" or (kind == "TRANSFER" and ref in unknown):
            app, proto = row["app"], row["protocol"]
            if app not in APPS or proto not in ("udp", "udp4", "udp6"):
                raise ValueError("invalid report UDP identity")
            if kind == "UNKNOWN":
                if ref in active or ref in unknown:
                    raise ValueError("invalid report overlapping flow")
                if flow is not None:
                    unknown[ref] = app, proto
            elif unknown[ref] != (app, proto):
                raise ValueError("invalid report UDP identity")
            udp.setdefault((app, proto, "peer unavailable"), PeerBytes()).record(row)
            continue
        if kind == "END":
            unknown.pop(ref, None)
        socket_only = row.get("counter_scope") == "socket" or row.get("destination_known") is False
        if kind == "TRANSFER" and (ref not in active or "next_flow" in row or
                                   (socket_only and ("ip" in row or
                                    not peers[active[ref]]["protocol"].startswith("udp")))):
            app = row["app"]
            if app not in APPS:
                raise ValueError("invalid report app")
            unassigned.setdefault(app, PeerBytes()).record(row)
            continue
        if ref in active and kind in ("ATTEMPT", "CONNECTED", "CLOSED", "TRANSFER", "END"):
            token = active[ref]
            entry = peers[token]
            for field in ("app", "ip", "port", "protocol", "source"):
                if field in row and row[field] != entry[field]:
                    raise ValueError("invalid report flow identity")
            extend_range(entry, row["time"])
            if kind == "TRANSFER":
                counters[token].record(row)
                if uploads:
                    uploads.observe(kind, entry["app"], row)
            if kind == "END":
                active.pop(ref)
        if kind not in ("FIRST", "DECISION", "TARGET", "TCP_IO", "PEER", "KNOWN", "NEW"):
            continue
        if kind not in ("FIRST", "DECISION", "TARGET", "TCP_IO") and (source == "events" or
                                                    (source == "sampled" and "sampled_flow" in row)):
            continue
        sources.add(source)
        app, addr, port, proto = key(row)
        if "version_context" in row:
            transitions.record(app, row["version_context"])
        identity = row.get("subject", {})
        dest = row.get("destination", {})
        if not isinstance(identity, dict) or not isinstance(dest, dict):
            raise ValueError("invalid report attributes")
        owner_method = identity.get("method")
        if kind == "DECISION":
            if (source != "events" or row.get("direction") != "outbound" or flow is not None
                    or row.get("outcome") not in ("permitted", "blocked")
                    or owner_method != "Windows audit and live image"
                    or any(k in row for k in ("first_sent", "first_received", "sent_delta", "received_delta"))):
                raise ValueError("invalid report Windows decision")
        elif kind in ("TARGET", "TCP_IO"):
            direction = "inbound" if row.get("operation") == "read" else "outbound"
            version = identity.get("version")
            version_path = (owner_method == "Linux version path" and app == "Claude"
                            and identity.get("component") == "Claude version path candidate"
                            and identity.get("confidence") == "inferred"
                            and isinstance(version, str) and len(version) <= 14
                            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version))
            plain = (owner_method == "Linux kernel executable name" and version is None
                     and identity.get("confidence") == "name-only")
            if flow is not None and (kind != "TARGET" or ref in active or ref in unknown
                                     or type(row.get("interval")) is not int or row["interval"] <= 0):
                raise ValueError("invalid report Linux attempt identity")
            if (source != "events" or row.get("direction") != direction
                    or ("operation" in row) != (kind == "TCP_IO")
                    or row.get("outcome") != "unknown" or not (plain or version_path)
                    or any(k in row for k in ("first_sent", "first_received", "sent_delta", "received_delta"))):
                raise ValueError("invalid report Linux target")
        elif owner_method not in ("kernel-path", "sampled kernel path", "exit snapshot and recent CLI image",
                                  "local tool map and live ancestry",
                                "recent kernel-path and socket image"):
            owner_method = None
        values = dict(app=app, ip=addr, port=port, protocol=proto, source=source,
                      owner_method=owner_method,
                      component=identity.get("component", row.get("component")),
                      image=image_id(identity.get("image")), version=identity.get("version"))
        for field in ("scope", "profile", "workload"):
            values[field] = row.get(field)
        for field in CONTEXT:
            values[field] = dest.get(field)
        for field, value in values.items():
            if field not in ("ip", "port") and value is not None:
                label(value)
        token = tuple(values.values())
        stamp = report_time(row["time"])
        chain = identity.get("parents", [])
        if not isinstance(chain, list) or any(p not in APPS for p in chain):
            raise ValueError("invalid report parent")
        if token not in peers:
            if kind in ("TARGET", "TCP_IO"):
                linux[token] = LinuxTotals()
            elif kind == "DECISION":
                decisions[token] = Counter()
            elif proto.startswith("udp"):
                counters[token] = udp.setdefault((app, proto, "address observed"), PeerBytes())
            else:
                counters[token] = PeerBytes()
            peers[token] = dict(values, first=stamp, last=stamp, count=0, parents=chain,
                                confidence=label(identity.get("confidence") or "unknown"),
                                method=label(dest.get("method") or "unknown"),
                                expires=dest.get("expires"))
        entry = peers[token]
        function = bundle_function(identity)
        if function:
            functions.setdefault(token, set()).add(function)
        if entry["expires"]:
            entry["expires"] = dt.datetime.fromisoformat(entry["expires"]).isoformat()
        extend_range(entry, row["time"])
        entry["count"] += 1
        if kind in ("TARGET", "TCP_IO"):
            linux[token].record(proto, row)
            if uploads and kind == "TCP_IO":
                uploads.observe(kind, app, row)
            if flow is not None:
                linux_connections[ref] = token, row["interval"], False
            continue
        if kind == "DECISION":
            decisions[token][row["outcome"]] += 1
            continue
        counters[token].record(row)
        if kind == "FIRST" and flow is not None:
            if ref in active or ref in unknown:
                raise ValueError("invalid report overlapping flow")
            active[ref] = token
    if not counts:
        raise ValueError("empty report")
    if pin or baseline or plan_only:
        if len(sessions) != 1 or None in sessions or len(sources) != 1 or not sources <= {"events", "sampled"}:
            raise ValueError("pin requires one live report with peers")
        if len(enabled) > 1 or (signals and enabled == {False}):
            raise ValueError("invalid report evidence setting")
        reference = None
        if enabled:
            reference = dict(schema=1, event="SIGNALS", enabled=True in enabled,
                             signals=sorted(signals))
            if capture.snapshot:
                reference["collector_snapshot"] = capture.snapshot
            if check_states and reference["enabled"]:
                reference["diagnostic_states"] = check_states
            for signal, field in SIFT_KEYS.items():
                if sift[signal] and signal not in incomplete_sift:
                    reference[field] = sorted(sift[signal])

        def pinned():
            for item in peers.values():
                yield dict(item, schema=1, event="PIN", gaps=counts["GAP"],
                           first=item["first"].isoformat(), last=item["last"].isoformat())

        if plan_only:
            from pin_review import prepare
            return prepare(baseline, reference, list(pinned()), EventCounts.capture(counts))
    aggregate = EventCounts.capture(counts)
    if share is PREVIEW_SHARE:
        print(aggregate.payload())
        return
    print("Aggregate event counts", aggregate.payload())
    if share:
        aggregate.save(share)
        return
    if simulation:
        simulation.show()
    if uploads:
        uploads.show()
    capture.show(counts)
    transitions.show()
    if checks:
        print("Last local checks | ages at capture, not signal delivery times")
        for line in checks:
            print(" ", line)
        for change in check_changes or ():
            print("  vs reference |", change)
    if summaries:
        print("Local evidence | no peer attribution | counts are records, not requests")
    for (kind, app, summary), number in sorted(summaries.items()):
        print(" ", kind, app, "|", number, "|", summary)
        times[kind, app, summary].show()
    if omitted:
        print("GAP | evidence summary limit reached | omitted rows", omitted)
    if counters or unassigned or udp:
        print("Socket bytes | first readings can predate capture or repeat after gaps. "
              "Growth covers measured changes only. Neither establishes payload or receipt.")
    for (app, proto, visibility), values in sorted(udp.items()):
        print(app, proto, "| socket readings |", visibility, "| datagram recipients unknown")
        print(values.describe())
    for app, values in sorted(unassigned.items()):
        print(app, "| growth without a single confirmed peer")
        print(values.describe(growth_only=True))
    for token, item in peers.items():
        print(item["app"], item["protocol"], item["ip"], item["port"],
              "| observations" if token in linux else
              "| decisions" if token in decisions else "| first sightings",
              item["count"], "|", item["first"].isoformat(), "through", item["last"].isoformat())
        if token in linux:
            totals = linux[token]
            if totals.calls:
                print(f"  Linux | {totals.attempts} connect attempts | {totals.calls} TCP operations"
                      f" | {totals.describe()}")
            else:
                print("  Linux outbound |", totals.describe())
        elif token in decisions:
            print("  Windows outbound | permitted", decisions[token]["permitted"],
                  "| blocked", decisions[token]["blocked"], "| bytes and delivery unknown")
        elif item["protocol"].startswith("udp"):
            print("  UDP address may be cached. Socket bytes are shown separately.")
        else:
            print(counters[token].describe())
        print("  Owner", item["component"] or "unknown", item["confidence"],
              "| version", item["version"] or "unknown", "| known parents", item["parents"],
              "| image ID", "observed" if item["image"] else "unavailable",
              "| method", item["owner_method"] or "unknown")
        if token in functions:
            print("  Inferred bundle functions", ", ".join(sorted(functions[token])))
        print("  Source", item["source"], "| profile", item["profile"], "| workload", item["workload"])
        print("  Evidence", item["method"], "| expires", item["expires"] or "unknown")
        hint = network_ranges.lookup(item["ip"])
        if hint:
            print("  At review only |", hint.describe(network_ranges.today()))
        for field in CONTEXT:
            print(" ", field, item[field] or "unknown")
    if pin or baseline:
        if baseline:
            from pin_review import revise
            return revise(baseline, reference, list(pinned()), choices, pin, aggregate)
        with private_file(pin, frozen=True) as f:
            if reference:
                print(json.dumps(reference), file=f)
            for item in pinned():
                print(json.dumps(item), file=f)
        print("Pinned read-only comparison. This grants no permissions.")
