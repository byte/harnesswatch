"""Read future Windows Filtering Platform audit decisions. Never change policy."""
from contextlib import contextmanager
import ctypes as c
import datetime as dt
import ipaddress
import re
import time
import uuid
from xml.etree import ElementTree

import engine
from flows import scoped_peer
import windowswatch as win
from windowswatch import DWORD, PTR, function, check


PROVIDER = "Microsoft-Windows-Security-Auditing"
QUERY = f"*[System[Provider[@Name='{PROVIDER}'] and (EventID=5156 or EventID=5157)]]"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
CONNECTION = uuid.UUID("0cce9226-69ae-11d9-bed3-505054503030").bytes_le
EPOCH = dt.datetime(1601, 1, 1)
MAX_XML = 65536
OUTCOMES = {"5156": "permitted", "5157": "blocked"}


class Policy(c.Structure):
    _fields_ = [("subcategory", DWORD * 4), ("flags", DWORD), ("category", DWORD * 4)]


class Audit(win.Tables):
    def __init__(self):
        super().__init__()
        log = c.WinDLL("wevtapi", use_last_error=True)
        self.policy = function(self.security, "AuditQuerySystemPolicy", c.c_ubyte, PTR, DWORD, PTR)
        self.release = function(self.security, "AuditFree", None, PTR)
        self.event = function(self.kernel, "CreateEventW", PTR, PTR, c.c_int, c.c_int, c.c_wchar_p)
        self.subscribe = function(log, "EvtSubscribe", PTR, PTR, PTR, c.c_wchar_p, c.c_wchar_p,
                                  PTR, PTR, PTR, DWORD)
        self.next = function(log, "EvtNext", c.c_int, PTR, DWORD, PTR, DWORD, DWORD, PTR)
        self.render = function(log, "EvtRender", c.c_int, PTR, PTR, DWORD, DWORD, PTR, PTR, PTR)
        self.dispose = function(log, "EvtClose", c.c_int, PTR)

    def enabled(self):
        guid = (DWORD * 4).from_buffer_copy(CONNECTION)
        result = c.POINTER(Policy)()
        check(self.policy(c.byref(guid), 1, c.byref(result)))
        try:
            if not result or bytes(result.contents.subcategory) != CONNECTION:
                raise engine.Unavailable("Windows connection audit policy unavailable")
            flags = result.contents.flags
            if not flags & 1 or flags & ~3:
                raise engine.Unavailable("Windows connection success auditing unavailable or disabled")
            return bool(flags & 2)
        finally:
            if result:
                self.release(result)

    @contextmanager
    def future(self):
        signal = self.event(None, False, False, None)
        check(signal)
        try:
            # EvtSubscribeToFutureEvents | EvtSubscribeStrict, local Security log only.
            handle = self.subscribe(None, signal, "Security", QUERY, None, None, None, 0x10001)
            check(handle)
            try:
                yield signal, handle
            finally:
                self.dispose(handle)
        finally:
            self.close(signal)

    def batch(self, handle, include_local):
        events = (PTR * 64)()
        size = DWORD()
        if not self.next(handle, len(events), events, 0, 0, c.byref(size)):
            error = c.get_last_error()
            if error in (259, 1460):  # no more items, timeout
                return []
            raise c.WinError(error)
        rows = []
        try:
            # Consume and discard XML on this thread. Queue only redacted results.
            for event in events[:size.value]:
                data = c.create_unicode_buffer(MAX_XML // c.sizeof(c.c_wchar))
                used, properties = DWORD(), DWORD()
                if not self.render(None, event, 1, MAX_XML, data, c.byref(used), c.byref(properties)):
                    error = c.get_last_error()
                    if error == 122:
                        rows.append(dict(kind="gap", reason="malformed"))
                        continue
                    raise c.WinError(error)
                rows.append(decode(data.value, self.owner, include_local))
        finally:
            for event in events[:size.value]:
                self.dispose(event)
        return rows


def timestamp(value):
    # Event XML may carry nine fractional digits. Round down to FILETIME ticks.
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", value)
    if not match:
        raise ValueError
    elapsed = dt.datetime.fromisoformat(match[1]) - EPOCH
    return ((elapsed.days * 86400 + elapsed.seconds) * 10_000_000
            + int(((match[2] or "") + "0000000")[:7]))


def decode(xml, owner, include_local=False):
    try:
        if len(xml) > MAX_XML // 2 or "<!" in xml:
            raise ValueError
        item = ElementTree.fromstring(xml)
        system = item.find(NS + "System")
        if (item.tag != NS + "Event" or system is None
                or system.findtext(NS + "Channel") != "Security"
                or system.find(NS + "Provider").get("Name") != PROVIDER):
            raise ValueError
        outcome = OUTCOMES[system.findtext(NS + "EventID")]
        fields = {}
        for field in item.findall(NS + "EventData/" + NS + "Data"):
            name = field.get("Name")
            if not name or name in fields:
                raise ValueError
            fields[name] = field.text or ""
        image = fields["Application"]
        app = win.identify(image)
        if not app or fields["Direction"] == "%%14592":
            return
        if fields["Direction"] != "%%14593":
            raise ValueError
        protocol = {"6": "tcp", "17": "udp"}.get(fields["Protocol"])
        if not protocol:
            return
        raw = fields["ProcessID"]
        if not re.fullmatch(r"(?:0[xX][a-fA-F0-9]{1,8}|[0-9]{1,10})", raw):
            raise ValueError
        pid = int(raw, 16 if raw.lower().startswith("0x") else 10)
        at = system.find(NS + "TimeCreated").attrib["SystemTime"]
        ticks = timestamp(at)
        addr = fields["DestAddress"]
        port = int(fields["DestPort"])
        local = int(fields["SourcePort"])
        if ("%" in addr or not 0 < port <= 65535 or not 0 <= local <= 65535
                or not 0 < pid < 2**32 or ticks <= 0):
            raise ValueError
        peer = scoped_peer(addr, port, include_local)
        if peer is None:
            return
        match = owner(pid, ticks, expected_image=image)
        if match is None:  # another user
            return
        family, created, shared = match
        if family != app or not 0 < created < ticks:
            raise ProcessLookupError
        return dict(kind="decision", app=app, lifetime=(pid, created), shared=shared,
                    protocol=protocol + str(ipaddress.ip_address(peer[0]).version),
                    ip=peer[0], port=port, local_port=local if include_local else None,
                    at=(EPOCH + dt.timedelta(microseconds=ticks // 10)).isoformat() + "Z",
                    ticks=ticks, outcome=outcome)
    except PermissionError:
        return dict(kind="gap", reason="access denied")
    except OSError:
        return dict(kind="gap", reason="unresolved")
    except (KeyError, AttributeError, ValueError, OverflowError, ElementTree.ParseError):
        return dict(kind="gap", reason="malformed")


def coverage(observed=(), ready=False, failure=None):
    caps = engine.capabilities("events", ready=ready, diagnostics=False)
    def cell(state, reason):
        return dict(status=state, reason=reason)
    def seen(key, reason):
        return cell("verified" if key in observed else "untested", reason)

    caps["collector"] = cell("verified" if ready else "untested",
                             "future Windows Security connection decisions only")
    caps["owner"] = seen("owner", "live current-user process, NT image and lifetime, family inferred")
    caps["direction"] = seen("owner", "outbound WFP decisions only")
    for proto in ("tcp4", "tcp6", "udp4", "udp6"):
        caps[proto] = seen(proto, "decision target, delivery unknown")
    for feature in ("open", "close", "bytes", "diagnostics"):
        caps[feature] = cell("unavailable", "not measured by Windows connection auditing")
    caps["permitted"] = seen("permitted", "Windows event 5156")
    caps["blocked"] = (cell("unavailable", "failure auditing disabled") if failure is False
                       else seen("blocked", "Windows event 5157"))
    return caps


def feed(seconds, stopping, include_local):
    try:
        api = Audit()
        failure = api.enabled()
        start = None
        clock = engine.WatchClock()
        recovering = False
        while True:
            minimum = api.timestamp()
            clock.sample()
            with api.future() as (signal, handle):
                pulse = policy = time.monotonic()
                if start is None:
                    start = pulse
                wall = minimum
                cutoff = drain_until = None
                yield dict(kind="ready", failure=failure, heartbeat=clock.wall,
                           sleep_clock=bool(clock.timers))
                while True:
                    now = time.monotonic()
                    if now - policy >= 5:
                        if api.enabled() != failure:
                            raise engine.Unavailable("Windows connection audit policy changed")
                        policy = now
                    gap = clock.sample()
                    if gap:
                        break
                    if now - pulse >= 1:
                        ticks = api.timestamp()
                        if now - pulse > 5 or abs((ticks - wall) / 10_000_000 - (now - pulse)) > 2:
                            gap = dict(reason="Windows audit clock or heartbeat interrupted",
                                       heartbeat_age_ms=round((now - pulse) * 1000))
                            break
                        pulse, wall = now, ticks
                        recovering = False
                        yield dict(kind="pulse", heartbeat=clock.wall, sleep_clock=bool(clock.timers))
                    if cutoff is None and (stopping() or (seconds and now - start >= seconds)):
                        # Let delayed decisions arrive without including later activity.
                        cutoff, drain_until = api.timestamp(), now + 0.75
                    if cutoff is not None and now >= drain_until + 1.25:
                        raise engine.Unavailable("Windows audit drain timed out, coverage incomplete")
                    batch = api.batch(handle, include_local)
                    if not batch:
                        # The grace period can expire with pre-stop records
                        # still queued behind a full EvtNext batch.
                        if cutoff is not None and now >= drain_until:
                            gap = clock.sample()
                            if gap:
                                break
                            if api.enabled() != failure:
                                raise engine.Unavailable("Windows connection audit policy changed")
                            return
                        if api.wait(signal, 100) not in (0, 258):
                            raise engine.Unavailable("Windows audit subscription wait failed")
                        continue
                    latest = api.timestamp()
                    # A clock jump inside EvtNext or owner lookup invalidates the
                    # batch's time comparisons, even before the next heartbeat.
                    gap = clock.sample()
                    if gap:
                        break
                    for item in batch:
                        if not item:
                            continue
                        if item["kind"] == "decision":
                            if not minimum <= item["ticks"] <= latest:
                                yield dict(kind="gap", reason="event outside watch")
                                continue
                            if cutoff is not None and item["ticks"] > cutoff:
                                continue
                            item["delay_ms"] = (latest - item.pop("ticks")) // 10000
                        yield item
            # Never consume queued records from the old time interval again.
            yield dict(kind="interval", **gap)
            if cutoff is not None or stopping() or (seconds and now - start >= seconds):
                raise engine.Unavailable("Windows audit interrupted at stop")
            if recovering:
                raise engine.Unavailable("Windows audit recovery clock unstable")
            if api.enabled() != failure:
                raise engine.Unavailable("Windows connection audit policy changed")
            recovering = True
    except PermissionError:
        raise engine.Unavailable("Permission denied reading Windows audit policy or Security log") from None
    except (OSError, AttributeError) as exc:
        reason = ("Windows audit records lost" if getattr(exc, "winerror", None) == 15011
                  else "Windows connection audit subscription unavailable or interrupted")
        raise engine.Unavailable(reason) from None


def probe():
    source = feed(0, lambda: True, False)
    try:
        first = next(source)
        for name, cell in coverage(ready=True, failure=first["failure"]).items():
            print(f"{name:<19} {cell['status']:<14} {cell['reason']}")
        print("Subscription only. No traffic generated. Audit delivery remains untested.")
        return 0
    except engine.Unavailable as exc:
        print("Windows events unavailable |", exc, "| no settings changed")
        return 1
    finally:
        source.close()


def watch(monitor, seconds):
    ready = False
    failure = None
    observed = set()
    intervals = engine.EventIntervals(monitor)
    sleep_clock = None
    last = time.monotonic()
    delivered = 0
    delayed = False

    def status(message, final=False, failed=False):
        caps = coverage(observed, ready, failure)
        if failed:
            caps["collector"] = dict(status="unavailable", reason="Windows audit interrupted")
        fields = dict(coverage=caps, losses=dict(monitor.losses), interval=intervals.number,
                      last_heartbeat=intervals.last, sleep_clock=sleep_clock,
                      windows_block_audit=failure)
        if final or failed:
            fields.update(active=None, decisions=delivered)
        monitor.portable_status(message, **fields)

    try:
        with monitor.interrupts(lambda: ready) as stopping, engine.buffered(
                feed(seconds, stopping, monitor.include_local), timeout=5) as stream:
            for item in stream:
                kind = item["kind"]
                if kind in ("ready", "pulse"):
                    intervals.heartbeat(item)
                    monitor.pulse()
                    monitor.portable_tick()
                    sleep_clock = item.get("sleep_clock")
                if kind == "ready":
                    ready, failure = True, item["failure"]
                    scope = "permits and blocks" if failure else "permits only, block auditing disabled"
                    status(f"LIVE events | Windows Security | outbound {scope} | current user"
                           " | event delivery can lag | no socket totals, bytes or payloads"
                           " | process exits can prevent attribution")
                elif kind == "pulse":
                    if time.monotonic() - last >= 30:
                        last = time.monotonic()
                        status(f"Windows audit subscription active | {delivered} decisions")
                elif kind == "interval":
                    intervals.reset(**{key: value for key, value in item.items() if key != "kind"})
                    delayed = False
                elif kind == "gap":
                    monitor.loss(item["reason"])
                elif kind in ("lag", "caught_up"):
                    slow = kind == "lag"
                    monitor.send("GAP" if slow else "RECOVER", "Monitor",
                                 "Output delayed" if slow else "Output caught up",
                                 queue_delay_ms=round(1000 * item["seconds"]))
                elif kind == "decision":
                    app, proto, ip, port = (item[k] for k in ("app", "protocol", "ip", "port"))
                    outcome = item["outcome"]
                    if outcome == "blocked" and not failure:
                        raise engine.Unavailable("Windows audit activity conflicts with system policy")
                    observed.update(("owner", proto, outcome))
                    delivered += 1
                    if (item["delay_ms"] > 500) != delayed:
                        delayed = not delayed
                        monitor.send("GAP" if delayed else "RECOVER", "Monitor",
                                     "Audit delivery over 500 ms" if delayed else "Audit caught up",
                                     audit_delay_ms=item["delay_ms"])
                    lifetime = item["lifetime"]
                    token = intervals.process(lifetime, delivered)
                    component = "shared ChatGPT host" if item["shared"] else "Windows executable candidate"
                    owner = dict(component=component, confidence="inferred", method="Windows audit and live image",
                                 process=token, lifetime="process start time",
                                 user_scope="current user", role="shared" if item["shared"] else "process")
                    peer = (app, ip, port)
                    change = ""
                    if monitor.baseline is not None:
                        change = "KNOWN " if peer in monitor.baseline else "NEW "
                    monitor.seen.add(peer)
                    monitor.observations += 1
                    monitor.decisions[app, outcome] += 1
                    fields = dict(local_port=item["local_port"]) if monitor.include_local else {}
                    monitor.send("DECISION", app,
                                 f"{change}Windows {outcome} outbound {proto} {ip} port {port}"
                                 f" | {component} | delivery unknown",
                                 at=item["at"], protocol=proto, ip=ip, port=port, subject=owner,
                                 direction="outbound", outcome=outcome, audit_delay_ms=item["delay_ms"],
                                 time_basis="Windows Security event", interval=intervals.number, **fields)
        if not ready:
            raise engine.Unavailable("Windows audit subscription did not start")
        status(f"Windows audit ended | {delivered} decisions | trailing events may arrive after stop", True)
    except engine.Unavailable as exc:
        if ready:
            status("Windows audit interrupted", failed=True)
        monitor.send("GAP", "Monitor", f"{exc} | no settings changed", missing_flows=None,
                     interval=intervals.number, last_heartbeat=intervals.last)
        raise
