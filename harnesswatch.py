#!/usr/bin/env python3
"""Foreground network observer with optional local evidence checks. Only run --allow relays traffic."""
import argparse
import collections
from contextlib import nullcontext
import csv
import datetime as dt
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import diagnostics
import engine
from flows import scoped_peer
import localfiles
import logsignals
import network_ranges
import policy
import reports
import services
import sift_fields
import storage_keys
import versions
import volume

APPS = reports.APPS
# Historical DNS correlations only. Do not use these as identities or an allowlist.
HINTS = {
    ("Claude", "34.54.194.141"): "previous Sift address",
    ("Claude", "160.79.104.10"): "shared Anthropic address",
    ("Claude", "35.190.46.17"): "Claude downloads",
    ("Amp", "34.54.147.251"): "Amp service",
    ("Codex", "104.18.32.47"): "shared ChatGPT address",
    ("Codex", "172.64.155.209"): "shared ChatGPT address",
    ("Codex", "104.18.37.228"): "chat.openai.com",
    ("Codex", "104.18.39.21"): "ws.chatgpt.com",
    ("Codex", "104.18.43.204"): "web sandbox",
    ("Codex", "8.8.8.8"): "Google DNS address",
    ("Codex", "8.8.4.4"): "Google DNS address",
    ("Antigravity", "173.194.118.207"): "Google Storage",
    **{("Antigravity", f"172.217.{i}.4"): "shared Google API address"
       for i in range(112, 120)},
}


def now():
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def classify(exe, replay=False):
    """Match the executable, never a substring of its arguments."""
    if replay:
        # A supplied path cannot establish installation or bundle membership.
        exe = exe.rsplit("/", 1)[-1]
    for app, bundle in (("Claude", "Claude"), ("Codex", "ChatGPT"),
                        ("Codex", "Codex"), ("Codex", "Codex Computer Use"),
                        ("Antigravity", "Antigravity"),
                        ("Antigravity", "Antigravity IDE")):
        if f"/{bundle}.app/Contents/" in exe:
            return app
    name = exe.rsplit("/", 1)[-1]
    cli = {"codex": "Codex", "amp": "Amp", "agy": "Antigravity", "claude": "Claude",
           "opencode": "OpenCode", "cursor": "Cursor", "cursor-agent": "Cursor", "grok": "Grok"}
    if name in cli:
        return cli[name]
    if exe.endswith(("/Cursor.app/Contents/MacOS/Cursor", "/Cursor.app/Contents/MacOS/Electron")):
        return "Cursor"
    if (name in ("Cursor Helper", "Cursor Helper (Renderer)", "Cursor Helper (GPU)", "Cursor Helper (Plugin)")
            and exe.endswith(f"/Cursor.app/Contents/Frameworks/{name}.app/Contents/MacOS/{name}")):
        return "Cursor"
    if len(name) <= 31 and re.search(r"/\.local/share/claude/versions/[0-9]+\.[0-9]+\.[0-9]+\Z", exe):
        return "Claude"
    if exe.endswith(("/.gemini/antigravity/language_server", "/.gemini/antigravity/bin/language_server")):
        return "Antigravity"
    if replay:
        return REPLAY_NAMES.get(name)
    from portable import installed_cli
    return installed_cli(exe, "macos")


# Exact names include truncations observed in legacy nettop recordings.
REPLAY_NAMES = {
    "Claude": "Claude", "Claude Helper": "Claude", "Codex": "Codex",
    "Codex (Aperitif": "Codex", "Codex (Aperitif)": "Codex", "ChatGPT": "Codex",
    "Codex (Aperitif Renderer)": "Codex",
    "Antigravity": "Antigravity", "Antigravity Hel": "Antigravity",
    "Antigravity IDE": "Antigravity", "Antigravity Helper": "Antigravity",
    "codex-code-mode-host": "Codex", "SkyComputerUseS": "Codex", "SkyComputerUseService": "Codex",
    "Cursor": "Cursor", "Cursor Helper": "Cursor", "Cursor Helper (Renderer)": "Cursor",
    "Cursor Helper (GPU)": "Cursor", "Cursor Helper (Plugin)": "Cursor",
}


def remote(addr, include_local=False):
    # Darwin formats IPv6 as address.port or [address]:port.
    if "]:" in addr:
        ip, port = addr.split("]:", 1)
        ip = ip.lstrip("[")
    elif addr.rfind(".") > addr.rfind(":"):
        ip, port = addr.rsplit(".", 1)
    else:
        ip, port = addr.rsplit(":", 1)
    return scoped_peer(ip.split("%")[0], int(port), include_local)


class Monitor:
    def __init__(self, send, baseline=None, include_local=False):
        self.include_local = include_local
        self.send = send
        self.baseline = baseline
        self.seen = set()
        self.traffic = collections.Counter()
        self.initial = collections.Counter()
        self.initial_received = collections.Counter()
        self.discontinuities = collections.Counter()
        self.udp_missing = {}
        self.sockets = {}
        self.recent = set()
        self.observations = 0
        self.process_rows = 0
        self.missing_counters = 0
        self.received = collections.Counter()
        self.losses = collections.Counter()
        self.decisions = collections.Counter()
        self.linux = {}
        self.desktop = None
        self.diagnostic_health = None
        self.portable_readers = None

    def interrupts(self, ready):
        if self.desktop:
            return nullcontext(self.desktop.stop.is_set)
        return engine.interrupts(ready)

    def pulse(self):
        if self.desktop:
            self.desktop.pulse(self.diagnostic_health.snapshot() if self.diagnostic_health else None)

    def portable_status(self, message, **fields):
        readers = self.portable_readers
        if readers:
            coverage = fields["coverage"]
            ready = coverage["collector"]["status"] in ("sampled", "verified")
            final = "active" in fields
            if final:
                readers.close()
            checks = readers.evidence.health.snapshot(readers.unfinished)
            coverage["diagnostics"] = diagnostics.capability(checks)
            if readers.started is not None:
                fields["diagnostic_reads"] = checks
                message += " | " + diagnostics.summary(checks)
            self.send("STATUS", "Monitor", message, **fields)
            if ready and not final and readers.started is None:
                readers.start()
        else:
            self.send("STATUS", "Monitor", message, **fields)

    def portable_tick(self):
        if self.portable_readers is not None:
            self.portable_readers.check_freshness()

    def loss(self, reason, count=1):
        self.losses[reason] += count
        if self.losses[reason] == count:
            self.send("GAP", "Monitor", f"{reason} rows detected, coverage incomplete")

    def result(self):
        return int(bool(self.losses["malformed"] and not self.observations))

    def observe(self, stamp, app, pid, proto, local, peer, rx, tx, component=None,
                prior_socket=None, recorded=False, sampled_flow=None):
        ip, port = peer
        key = app, ip, port
        sock = key, pid, proto, local
        self.observations += 1
        old = self.sockets.get(sock, prior_socket)
        self.sockets[sock] = rx, tx
        self.recent.add(sock)
        # The first counter includes bytes sent before observation. Preserve
        # it separately, including sockets whose values never change.
        interrupted = False
        for i, (value, initial, growth) in enumerate((
                (rx, self.initial_received, self.received), (tx, self.initial, self.traffic))):
            if value is None or (prior_socket and prior_socket[i] is None):
                # An unknown/filtered preceding UDP peer can account for the
                # entire counter. Do not add it to a known peer's totals.
                interrupted = True
            elif old is None:
                initial[app] += value
            elif old[i] is None or value < old[i]:
                # A resumed sampled counter can include the full reading
                # from before the gap. Only rebase that direction.
                if old[i] is not None or sampled_flow is None:
                    initial[app] += value
                interrupted = True
            else:
                growth[app] += value - old[i]
        if interrupted:
            self.discontinuities[app] += 1
        if key in self.seen:
            return
        self.seen.add(key)
        status = "PEER" if self.baseline is None else (
            "KNOWN" if key in self.baseline else "NEW")
        hint = HINTS.get((app, ip)) if port == 443 else None
        if sampled_flow is not None and prior_socket == (None, None):
            # A newly seen app can inherit a socket from another image.
            rx = tx = None
        value = "unknown" if tx is None else f"{tx:,} B"
        counter = "continued socket sent counter" if prior_socket else "first sent counter"
        msg = f"{ip} port {port} {proto} | {counter} {value}"
        if component:
            confidence = "name-only" if recorded else "inferred"
            msg += f" | {component} ({confidence})"
        if hint:
            msg += f" | historical match only: {hint}"
        extra = {}
        if proto.startswith("udp"):
            extra.update(peer_may_be_cached=True, counter_scope="socket")
            msg += " | UDP address may be cached, bytes cover the socket"
        if sampled_flow is not None:
            extra["sampled_flow"] = sampled_flow
        if recorded:
            extra["subject"] = dict(component=component, confidence="name-only",
                                    role="shared" if component == "shared-host" else "candidate")
        self.send(status, app, msg, at=stamp, ip=ip, port=port, **extra,
                  protocol=proto, component=component, first_sent=tx, first_received=rx,
                  counter_continuation=prior_socket is not None)

    def send_missing_udp(self, kind, app, detail, **fields):
        # The peer totals above have a narrower scope. An unavailable address
        # might even be local, so keep these readings in their own group.
        if app not in self.udp_missing:
            self.udp_missing[app] = reports.PeerBytes()
        self.udp_missing[app].record(dict(event=kind, **fields))
        self.send(kind, app, detail, socket_peer_missing=True, **fields)

    def summary(self):
        for reason, n in self.losses.items():
            unit = "row" if n == 1 else "rows"
            self.send("GAP", "Monitor", f"{n:,} {reason} {unit}, incomplete coverage")
        for app in APPS:
            count = sum(k[0] == app for k in self.seen)
            if app in self.linux and count:
                totals = self.linux[app]
                self.send("TOTAL", app, f"{count} peers | {totals.attempts} outbound attempts"
                          f" | {totals.describe()}", peers=count, attempts=totals.attempts,
                          **(dict(tcp_tracked=totals.tracked, tcp_established=totals.established,
                                  tcp_closed=totals.closed, tcp_closed_unconfirmed=totals.unconfirmed)
                             if totals.tracked else {}),
                          tcp_written=totals.sizes.get("write"), tcp_read=totals.sizes.get("read"),
                          udp_attempted_bytes=totals.sizes.get("udp"), udp_missing_lengths=totals.missing)
            elif self.decisions and count:
                permitted, blocked = self.decisions[app, "permitted"], self.decisions[app, "blocked"]
                self.send("TOTAL", app, f"{count} decision targets | Windows permit records {permitted}"
                          f" | block records {blocked} | bytes unknown",
                          peers=count, permitted_records=permitted, blocked_records=blocked)
            elif count:
                def size(counter):
                    return f"{counter[app]:,} B" if app in counter else "unknown"

                breaks = self.discontinuities[app]
                partial = f" | {breaks:,} incomplete counter observations" if breaks else ""
                self.send("TOTAL", app, f"{count} peers | {size(self.traffic)} sent growth"
                          f" | {size(self.received)} received growth"
                          f" | {size(self.initial)} sent at first sight or reset"
                          f" | {size(self.initial_received)} received at first sight or reset{partial}",
                          peers=count, sent_growth=self.traffic.get(app),
                          received_growth=self.received.get(app), initial_sent=self.initial.get(app),
                          initial_received=self.initial_received.get(app), counter_scope="socket",
                          incomplete_counter_observations=breaks)
            else:
                self.send("STATUS", app, "No peer addresses observed in scope")
        for app, counters in sorted(self.udp_missing.items()):
            detail = " | ".join(line.strip() for line in counters.describe().splitlines())
            self.send("STATUS", app, "UDP peer unavailable | separate from peer totals | " + detail
                      + " | may include local traffic", counter_scope="socket", socket_peer_missing=True,
                      **counters.snapshot())


def source_time(raw):
    now = time.time()
    current = dt.datetime.fromtimestamp(now)
    clock = dt.time.fromisoformat(raw)
    if clock.tzinfo is not None:
        raise ValueError("expected local nettop time")
    stamp = dt.datetime.combine(current.date(), clock)
    if stamp - current > dt.timedelta(hours=12):
        stamp -= dt.timedelta(days=1)
    # A time-only sample can fall on either side of a daylight-saving rollback.
    # Compare elapsed time, including delayed rows crossing the transition.
    other = stamp.replace(fold=1)
    if abs(other.timestamp() - now) < abs(stamp.timestamp() - now):
        stamp = other
    return stamp.astimezone()


def sampled_counter(raw):
    # nettop can retain a valid endpoint but omit either byte column.
    if not raw:
        return None
    if not raw.isascii() or not raw.isdigit() or len(raw) > 20 or int(raw) >= 2**64:
        raise ValueError("invalid nettop counter")
    return int(raw)


def parse_nettop(stream, monitor, tick, samples=None):
    columns = {}
    owner = None
    headers = 0
    previous = monitor.process_rows
    candidate = False
    label_col = 0
    for row in csv.reader(stream):
        if not row:
            continue
        if "bytes_out" in row and row[0] in ("time", ""):
            columns = {k: i for i, k in enumerate(row)}
            if "bytes_in" not in columns or "" not in columns:
                raise ValueError("nettop missing byte counters or process column")
            label_col = row.index("")
            if headers and previous == monitor.process_rows:
                monitor.loss("empty sample")
            if samples:
                samples.complete()
            previous = monitor.process_rows
            headers += 1
            stamp = now()
            pids = tick()
            if samples:
                samples.begin()
            owner = None
            candidate = False
            continue
        if not columns or len(row) <= label_col:
            monitor.loss("malformed")
            continue
        label = row[label_col].strip()
        if "<->" not in label:
            owner = None
            candidate = False
            name, _, pid = label.rpartition(".")
            if not pid.isascii() or not pid.isdigit():
                monitor.loss("malformed")
                continue
            monitor.process_rows += 1
            # A missing executable can leave just a numeric version. Warn, never attribute.
            candidate = (classify(name, replay=True) or name == "language_server"
                         or (len(name) <= 31 and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", name)))
            if isinstance(pids, dict):
                owner = pids.get(int(pid))
            else:
                try:
                    sample = source_time(row[0])
                except ValueError:
                    monitor.loss("malformed")
                    continue
                stamp = sample.isoformat()
                owner = pids.lookup(int(pid), sample.timestamp(), candidate)
            continue
        if "*" in label:
            continue
        if not owner and not candidate:
            continue
        try:
            proto, conn = label.split(None, 1)
            local, dest = conn.split("<->")
            if proto not in ("tcp4", "udp4", "tcp6", "udp6"):
                continue
            peer = remote(dest, monitor.include_local)
            if peer:
                if not owner:
                    monitor.loss("unresolved")
                    continue
                rx, tx = (sampled_counter(row[columns[k]]) for k in ("bytes_in", "bytes_out"))
                if rx is None or tx is None:
                    monitor.missing_counters += 1
                    if monitor.missing_counters == 1:
                        monitor.send("STATUS", "Monitor", "Some sampled byte counts unavailable. "
                                     "Peer sightings retained.")
                app = getattr(owner, "app", owner)
                token = (pid, getattr(owner, "start", None))
                fields = {}
                if samples and hasattr(owner, "identity"):
                    fields["process_identity"] = owner.identity or (None, None)
                if samples and getattr(owner, "function", None):
                    fields["function"] = owner.function
                if samples and monitor.include_local:
                    # Keep a valid peer even if nettop omits the local address.
                    port = re.split(r"[.:]", local)[-1]
                    if port.isascii() and port.isdigit() and len(port) <= 5 and 0 < int(port) <= 65535:
                        fields["local_port"] = int(port)
                (samples or monitor).observe(stamp, app, token, proto, local, peer, rx, tx,
                                             getattr(owner, "component", None), **fields)
        except (ValueError, IndexError):
            monitor.loss("malformed")
    if not headers or not monitor.process_rows:
        raise ValueError("no nettop process rows, check permissions or format")
    if samples:
        if previous == monitor.process_rows:
            monitor.loss("empty sample")
        samples.complete()


def replay(paths, monitor):
    for path in paths:
        monitor.sockets.clear()
        with reports.regular_input(path) as src:
            for n, line in enumerate(iter(lambda: src.readline(65537), b""), 1):
                try:
                    if len(line) > 65536:
                        raise ValueError
                    item = json.loads(line)
                    if not isinstance(item, list):
                        raise ValueError
                    stamp, proc, proto, local, ip, port, rx, tx = item
                    if not all(isinstance(v, str) for v in (stamp, proc, proto, ip)):
                        raise ValueError
                    for v in (local, port, rx, tx):
                        if type(v) is not int and not (isinstance(v, str) and v.isascii() and v.isdigit()):
                            raise ValueError
                    if not (0 <= int(local) <= 65535 and 0 <= int(port) <= 65535
                            and 0 <= int(rx) < 2**64 and 0 <= int(tx) < 2**64):
                        raise ValueError
                    if stamp.endswith("Z"):
                        stamp = stamp[:-1] + "+00:00"
                    stamp = dt.datetime.fromisoformat(stamp).isoformat()
                    name, _, pid = proc.rpartition(".")
                    if not pid.isascii() or not pid.isdigit() or not 0 < int(pid) < 2**31:
                        raise ValueError
                    app = classify(name, replay=True)
                    if not app and name.rsplit("/", 1)[-1] == "language_server":
                        monitor.loss("unresolved")
                    if not app or proto not in ("tcp4", "tcp6", "udp4", "udp6"):
                        continue
                    peer = remote(f"[{ip}]:{port}")
                    if peer:
                        component = ("shared-host" if name.rsplit("/", 1)[-1] == "ChatGPT"
                                     else "recorded name")
                        monitor.observe(stamp, app, int(pid), proto, int(local),
                                        peer, int(rx), int(tx), component, recorded=True)
                except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
                    raise ValueError(f"invalid recording row {n}") from None


CACHE_MAGIC = bytes.fromhex("305c72a71b6dfbfc")


GENERIC_TITLES = frozenset(("Claude", "New session - Claude", "Your library - Claude",
                            "Design - Claude", "Sign in or create an account | Claude.ai"))


def describe_fields(query, reveal=False, detailed=False):
    values = parse_qs(query, keep_blank_values=True, max_num_fields=512)
    if not all(any(values.get(k, [])) for k in ("bk", "v", "u")):
        return None
    groups, names = [], []
    known = {"t"}
    for label, keys in sift_fields.SIGNALS:
        keys = keys.split()
        known.update(keys)
        present = [k for k in keys if any(values.get(k, []))]
        if present:
            groups.append(label)
            if detailed:
                names.extend(present)
    other = len(set(values) - known)
    empty = sum(not any(v) for k, v in values.items() if k != "t")
    titles = values.get("t", [])
    display = None
    if not titles:
        title = "absent"
    elif not any(titles):
        title = "empty"
    elif len(titles) == 1 and titles[0] in GENERIC_TITLES:
        title, display = "generic", titles[0]
    else:
        title = "sensitive"
        if reveal:
            # Escape terminal controls, newlines, bidi overrides and non-ASCII.
            display = json.dumps([t[:200] for t in titles[:4]], ensure_ascii=True)
    summary = sift_fields.Summary(tuple(groups), tuple(names), title, other, empty)
    return len(values), sift_fields.render(summary._asdict()), display, summary


# Chrome may partition resource keys by top-level and frame sites. Allow
# only Claude partitions, or an unpartitioned key with a Claude page URL.
_CHROME_TARGET = re.compile(
    rb"(?:[01]/0/)?(?:_dk_https://claude\.ai (?:https://claude\.ai )?)?"
    rb"(https://s-cdn\.anthropic\.com/images/)")


_DESKTOP_TARGET = re.compile(rb"(?:[0-9]+/[0-9]+/)?(https://s-cdn\.anthropic\.com/images/)")
_PIXEL_PATH = re.compile(rb"[0-9]+\.gif\?[^\x00-\x20\x7f]+")


def pixel_key(read, browser):
    # Cache key length excludes the 24-byte header. Do not read a response
    # or the rest of an unrelated key to decide if it belongs to Claude.
    head = read(24)
    if len(head) != 24 or head[:8] != CACHE_MAGIC:
        return
    size = int.from_bytes(head[12:16], "little")
    if not 0 < size <= 65536:
        return
    prefix = read(min(size, 88))
    match = (_CHROME_TARGET if browser else _DESKTOP_TARGET).match(prefix)
    if not match:
        return
    key = prefix + read(size - len(prefix))
    if len(key) == size and _PIXEL_PATH.fullmatch(key, match.end()):
        return key[match.start(1):]


def sift(f, reveal=False, detailed=False, browser=False):
    """Inspect only a validated cache key and response metadata."""
    key = pixel_key(f.read, browser)
    if key:
        return pixel_response(f, key, reveal, detailed, browser)


def pixel_response(f, key, reveal, detailed, browser):
    url = urlsplit(key.decode("ascii"))
    if browser:
        page = parse_qs(url.query, keep_blank_values=True, max_num_fields=512).get("u", [])
        if len(page) != 1 or not re.fullmatch(r"https://claude\.ai(?:[/?#][^\s]*)?", page[0]):
            return
    fields = describe_fields(url.query, reveal and not browser, detailed)
    if fields is None:
        return
    key_end = f.tell()
    gif = f.read(10) in (b"GIF89a\x01\x00\x01\x00", b"GIF87a\x01\x00\x01\x00")
    f.seek(-24, 2)
    end = f.read(24)
    length = int.from_bytes(end[16:20], "little")
    if end[:8] != bytes.fromhex("d8410d97456ffaf4") or not (
            0 < length <= 262144 and f.tell() >= length + 56 + key_end):
        return
    f.seek(-length - 56, 2)
    meta = f.read(length)
    ok = gif and b"HTTP/1.1 200\x00" in meta and b"Sift Science, Inc." in meta
    return ("HTTP 200 + pixel + Sift certificate" if ok else "pixel key only", *fields)


def varint(data, pos):
    value = 0
    for shift in range(0, 70, 7):
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError("bad LevelDB integer")


def snappy(data):
    """Decode one bounded raw Snappy block, without loading a database engine."""
    size, pos = varint(data, 0)
    if size > 8_388_608:
        raise ValueError("oversized block")
    out = bytearray()
    while pos < len(data):
        tag = data[pos]
        pos += 1
        kind, length = tag & 3, tag >> 2
        if not kind:
            if length >= 60:
                n = length - 59
                length = int.from_bytes(data[pos:pos+n], "little")
                pos += n
            length += 1
            if length > len(data) - pos:
                raise ValueError("short literal")
            out.extend(data[pos:pos+length])
            pos += length
        else:
            n = (1, 2, 4)[kind-1]
            offset = int.from_bytes(data[pos:pos+n], "little")
            pos += n
            if kind == 1:
                offset |= (length & 56) << 5
                length = (length & 7) + 4
            else:
                length += 1
            if not 0 < offset <= len(out):
                raise ValueError("invalid copy")
            start = len(out) - offset
            chunk = out[start:start+length]
            out.extend((chunk * ((length+offset-1)//offset))[:length])
        if len(out) > size:
            raise ValueError("block overflow")
    if pos != len(data) or len(out) != size:
        raise ValueError("incomplete block")
    return out


def table_keys(data):
    """Recover prefix-compressed keys only, including stale or deleted records."""
    if len(data) < 48 or data[-8:] != bytes.fromhex("57fb808b247547db"):
        raise ValueError("unsupported table")

    budget = 64 * 1024 * 1024
    records = 250_000

    def block(handle):
        nonlocal budget, records
        start, pos = varint(handle, 0)
        size, _ = varint(handle, pos)
        if start + size + 5 > len(data)-48 or size > 8_388_608:
            raise ValueError("invalid block")
        expected = int.from_bytes(data[start+size+1:start+size+5], "little")
        if storage_keys.checksum(memoryview(data)[start:start+size+1]) != expected:
            raise ValueError("damaged table block")
        buf = data[start:start+size]
        codec = data[start+size]
        if codec == 1:
            buf = snappy(buf)
        elif codec:
            raise ValueError("unsupported compression")
        budget -= len(buf)
        if budget < 0 or len(buf) < 8:
            raise ValueError("invalid table size")
        restarts = int.from_bytes(buf[-4:], "little")
        end = len(buf) - 4 * (1 + restarts)
        if not restarts or end < 0 or buf[end:end+4] != bytes(4):
            raise ValueError("invalid restart table")
        restart = 1
        next_offset = int.from_bytes(buf[end+4:end+8], "little") if restarts > 1 else end
        pos, key = 0, b""
        while pos < end:
            if pos > next_offset:
                raise ValueError("misaligned restart")
            at_restart = pos == next_offset
            if at_restart:
                restart += 1
                offset = end + 4 * restart
                next_offset = int.from_bytes(buf[offset:offset+4], "little") if restart < restarts else end
            prefix, pos = varint(buf, pos)
            if at_restart and prefix:
                raise ValueError("nonzero restart prefix")
            n, pos = varint(buf, pos)
            v, pos = varint(buf, pos)
            records -= 1
            budget -= prefix
            if records < 0 or budget < 0 or prefix > len(key) or pos+n+v > end:
                raise ValueError("invalid record")
            key = key[:prefix] + bytes(buf[pos:pos+n])
            yield key, memoryview(buf)[pos+n:pos+n+v]
            pos += n + v
        if pos != end or restart != restarts:
            raise ValueError("invalid block end")

    _, pos = varint(data, len(data)-48)
    _, pos = varint(data, pos)
    index = data[pos:len(data)-8]
    limit, _ = varint(index, 0)
    previous = 0
    for _, handle in block(index):
        start, offset = varint(handle, 0)
        size, end = varint(handle, offset)
        if start < previous or start+size+5 > limit or end != len(handle):
            raise ValueError("invalid data block order")
        previous = start + size + 5
        for key, _ in block(handle):
            yield key


def signature(st):
    return st.st_mtime_ns, st.st_size, st.st_ino


def cache_index(directory, chunks=None, previous=None):
    if sys.platform == "darwin":
        import macos
        try:
            return macos.cache_index(directory, chunks, previous)
        except (AttributeError, OSError, ValueError):
            if chunks is not None:
                chunks.clear()
            # A partial enumeration must not be interpreted as deletions.
            os.lseek(directory, 0, os.SEEK_SET)
    result = {}
    with os.scandir(directory) as files:
        for entry in files:
            if entry.name.endswith("_0") and entry.is_file(follow_symlinks=False):
                try:
                    result[entry.name] = signature(entry.stat(follow_symlinks=False))
                except FileNotFoundError:
                    continue
    return result


class PixelCache:
    """Keep signatures only. Prefer new files while draining the initial inventory."""
    def __init__(self):
        self.checked = {}
        self.pending = {}
        self.chunks = {}
        self.progress = None

    def scan(self, directory, history, read, stop):
        # Stage metadata until this scan completes. A failed or deferred
        # read must never make a later pass skip unchecked files.
        chunks = self.chunks.copy()
        current = cache_index(directory, chunks, None if self.pending else self.checked)
        if current is self.checked:
            return collections.Counter(), {}, 0, 0
        checked = {}
        waiting = {}
        work = []
        for name, sig in current.items():
            if self.checked.get(name) == sig:
                checked[name] = sig
                continue
            prior = self.pending.get(name)
            if prior and prior[0] == sig:
                _, old, retry = prior
            else:
                old, retry = history, False
            waiting[name] = (sig, old, retry)
            # Newly observed changes first, newest modification within each class.
            work.append((retry, old, -sig[0], name))
        work.sort()
        found = collections.Counter()
        ranges = {}
        failed = deferred = 0
        deadline = time.monotonic() + 3
        for i, (_, old, _, name) in enumerate(work):
            if stop is not None and (stop.is_set() or (i and time.monotonic() >= deadline)):
                deferred = len(work) - i
                break
            sig = current[name]
            try:
                result = read(directory, name, sig)
            except (OSError, ValueError):
                failed += 1
                waiting[name] = (sig, old, True)
                continue
            del waiting[name]
            checked[name] = sig
            if result:
                key = old, result
                found[key] += 1
                low, high = ranges.get(key, (sig[0], sig[0]))
                ranges[key] = min(low, sig[0]), max(high, sig[0])
        self.chunks = chunks
        self.pending = waiting
        self.checked = checked
        return found, ranges, failed, deferred


class Evidence:
    """Track changes only while running. Historical records never count as live packets."""
    def __init__(self, home, send, reveal=False, detailed=False, chrome_default=False, *, opencode_only=False,
                 scan=False):
        self.opencode_only = opencode_only
        self.optional_sources = not (scan or opencode_only)
        self.absent = set()
        self.log_identities = {}
        self.unknown_formats = set()
        self.reveal = reveal
        self.detailed = detailed
        self.home = home
        self.send = send
        self.claude = home / "Library/Application Support/Claude"
        self.desktop = PixelCache()
        self.chrome = PixelCache() if chrome_default else None
        self.live_stop = None
        self.tables = {}
        self.offsets = {}
        self.log_secret = os.urandom(16)
        self.handles = {}
        self.markers = {}
        self.gaps = {}
        self.denied = set()
        self.health = diagnostics.Health(chrome_default, opencode_only)
        self.ready = set()
        self.db_id = self.db_identity = None
        self.db_worker = None

    def close(self):
        if self.db_worker is not None:
            self.db_worker.close()
        for handle in self.handles.values():
            handle.close()
        self.handles.clear()

    def __del__(self):
        self.close()

    def missing(self, source, error):
        # Absence on discovery says nothing about installation. Losing a known
        # source, or failing an explicit request, is still a coverage gap.
        if (self.optional_sources and isinstance(error, FileNotFoundError)
                and source not in self.ready and source not in self.gaps):
            self.absent.add(source)
            return True
        return False

    def gap(self, item, source=None, error=None, **fields):
        source = source or item
        self.absent.discard(source)
        if isinstance(error, PermissionError):
            self.denied.add(source)
        else:
            self.denied.discard(source)
        if source not in self.gaps:
            self.gaps[source] = item
            self.send("GAP", "Monitor", item, gap_scope="evidence", **fields)

    def recover(self, source):
        historical = source not in self.ready or source in self.gaps
        self.ready.add(source)
        self.absent.discard(source)
        self.denied.discard(source)
        if source in self.gaps:
            self.send("RECOVER", "Monitor", f"{source} readable again")
            del self.gaps[source]
        return historical

    @property
    def cache(self):
        return self.desktop.checked

    @property
    def cache_chunks(self):
        return self.desktop.chunks

    def read_pixel(self, directory, name, sig, browser=False):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        fd = os.open(name, flags, dir_fd=directory)
        try:
            current = localfiles.regular(os.fstat(fd))
            if current.st_nlink != 1 or signature(current) != sig:
                raise ValueError("shared or replaced cache entry")
            # Only build a seekable stream for a matching Sift key.
            key = pixel_key(lambda size: os.read(fd, size), browser)
            result = None
            if key:
                with open(fd, "rb", buffering=0, closefd=False) as f:
                    result = pixel_response(f, key, self.reveal, self.detailed, browser)
            after = os.fstat(fd)
            if after.st_nlink != 1 or signature(after) != sig:
                raise ValueError("cache entry changed")
            return result
        finally:
            os.close(fd)

    def pixels(self):
        folder = self.claude / "Cache/Cache_Data"
        return self.scan_cache(self.desktop, folder, "Claude desktop cache", "Claude cache entries")

    def chrome_pixels(self):
        folder = self.home / "Library/Caches/Google/Chrome/Default/Cache/Cache_Data"
        return self.scan_cache(self.chrome, folder, "Chrome Default Claude cache",
                               "Chrome Default Claude entries")

    def scan_cache(self, state, folder, source, entries):
        browser = state is self.chrome
        label = "Chrome Default | Sift" if browser else "Sift"
        signal = "sift-chrome" if browser else "sift-cache"
        directory = None
        try:
            # Only the desktop cache accepts the known relative sibling link.
            cache = folder.parent
            if not browser and cache.is_symlink() and os.readlink(cache) == "Cache.noindex":
                folder = self.claude / "Cache.noindex/Cache_Data"
            directory = localfiles.directory(self.home, folder)
            try:
                history = source not in self.ready or source in self.gaps
                def read(directory, name, sig):
                    return self.read_pixel(directory, name, sig, browser)
                found, ranges, failed, deferred = state.scan(
                    directory, history, read, self.live_stop)
            finally:
                os.close(directory)
        except OSError as exc:
            if not browser and directory is None and self.missing(source, exc):
                return
            self.gap(source + " unavailable", source, exc)
            return
        self.recover(source)
        if failed:
            self.gap(source + " entry unreadable", entries)
        elif not deferred:
            self.recover(entries)
        for (historical, result), count in found.items():
            status, n, groups, display, summary = result
            oldest, newest = (dt.datetime.fromtimestamp(t / 1e9).astimezone().isoformat(timespec="seconds")
                              for t in ranges[historical, result])
            self.send("HISTORY" if historical else "CACHE", "Claude",
                      f"{label} | s-cdn.anthropic.com | {status} | {count} "
                      f"{'entry' if count == 1 else 'entries'} | {n} fields | {groups}"
                      f" | cache file modification times {oldest} through {newest}",
                      evidence="sift", signal=signal, entries=count, fields=n, status=status,
                      field_summary=summary._asdict(), oldest_file=oldest, newest_file=newest,
                      local_title=display)
        if deferred:
            now = time.monotonic()
            if state.progress is None or now - state.progress >= 10:
                self.send("STATUS", "Monitor", f"{source} | {deferred:,} files pending",
                          pending_files=deferred)
                state.progress = now
            return False
        state.progress = None

    def poll_log(self, app, path=None, label=None):
        source = f"{app} log"
        prior = self.log_identities.get(source)
        previous = self.handles.pop(source, None)
        handle = None
        try:
            # Always reopen the fixed path. Only a successful replacement
            # permits a final bounded read on the previously pinned file.
            if app == "OpenCode":
                handle, identity = localfiles.opencode_log(self.home)
            else:
                handle, identity = localfiles.open_log(self.home, path)
            if prior is not None and prior != identity:
                warning = "earlier writes may be missing"
                if previous is not None:
                    try:
                        if localfiles.log_identity(previous) != prior:
                            raise OSError("changed log identity")
                        self.read_log(previous, source, app, label, False)
                        warning = "later old-file writes may be missed"
                    except (OSError, ValueError):
                        warning = "old log could not be drained safely"
                self.send("GAP", "Monitor", f"{source} rotated, {warning}", gap_scope="evidence")
                self.offsets.pop(source, None)
            historical = prior != identity or source in self.gaps
            self.log_identities[source] = identity
            self.read_log(handle, source, app, label, historical)
            self.recover(source)
            self.handles[source] = handle
            handle = None
        except logsignals.UnknownLogFormat:
            self.unknown_formats.add(source)
            self.gap(f"{source} format unrecognized", f"{source} records")
            self.recover(source)
        except (OSError, ValueError) as exc:
            if handle is None and self.missing(source, exc):
                return
            self.gap(f"{source} unavailable", source, exc)
        finally:
            if previous is not None:
                previous.close()
            if handle is not None:
                handle.close()

    def logs(self):
        if self.opencode_only:
            return self.poll_log("OpenCode")
        roots = self.home / "Library/Logs"
        jobs = (
            ("Claude", roots / "Claude/main.log", "Umber Finch worker started"),
            ("Antigravity", roots / "Antigravity/language_server.log", "Clearcut HTTP"),
            ("Amp", self.home / ".cache/amp/logs/cli.log", "telemetry send failed"),
        )
        for app, path, label in jobs:
            self.poll_log(app, path, label)
        self.poll_log("OpenCode")

    def read_log(self, handle, path, app, label, historical):
        dates, metrics = {}, {}
        prior = self.offsets.get(path)
        try:
            cursor, matches, reset, omitted, skipped = logsignals.read(
                handle, app, prior, self.log_secret, dates, check_format=True, metrics=metrics)
        except logsignals.UnknownLogFormat as exc:
            self.offsets[path] = exc.cursor
            self.log_coverage(app, exc.reset, exc.omitted)
            raise
        self.offsets[path] = cursor
        historical = historical or bool(reset) or path in self.unknown_formats
        self.log_coverage(app, reset, omitted)
        start = 0 if reset or not prior else prior[0]
        if skipped:
            self.gap(f"{app} log skipped {skipped:,} malformed or oversized candidates",
                     f"{app} log records", skipped_candidates=skipped)
        elif cursor[0] > start + omitted:
            self.unknown_formats.discard(path)
            self.recover(f"{app} log records")
        for code, n in matches.items():
            timing = {}
            if app == "OpenCode" or (app == "Amp" and code):
                signal, status = code, None
                if code in metrics:
                    timing["amp_metrics"] = metrics[code]
                description = reports.signal_summary(dict(signal=code, **timing))
                first, last = dates[code]
                span = first if first == last else f"{first} through {last}"
                description += f" | logged {span}"
                timing.update(earliest_record=first, latest_record=last)
            else:
                signal = {"Amp": "telemetry-failure", "Claude": "finch-worker",
                          "Antigravity": "clearcut-response"}[app]
                status = int(code) if code else None
                description = f"{label} {code}".rstrip()
            self.send("HISTORY" if historical else "LOG", app,
                      f"{description} | {n} log records",
                      signal=signal, response_status=status, entries=n, **timing)

    def log_coverage(self, app, reset, omitted):
        if reset:
            self.send("GAP", "Monitor", f"{app} log {reset}, earlier records may be missing",
                      log_change=reset, gap_scope="evidence")
        if omitted:
            self.send("GAP", "Monitor", f"{app} log scan limited to last 8 MiB, "
                      f"{omitted:,} bytes skipped", skipped_bytes=omitted,
                      gap_scope="evidence", log_app=app)

    def statsig(self):
        import statsig
        path = self.home / ".codex/logs_2.sqlite"
        source = "Codex Statsig database"
        st = None
        try:
            st = localfiles.metadata(self.home, path)
            identity = (st.st_dev, st.st_ino)
            prior = self.db_id if self.db_identity == identity else None
            if self.db_worker is None:
                self.db_worker = statsig.Worker()
            top, rows = statsig.read(path, prior, self.db_worker)
            check = localfiles.metadata(self.home, path)
            if (check.st_dev, check.st_ino) != identity:
                raise ValueError("database replaced during read")
        except (sqlite3.Error, subprocess.SubprocessError, OSError, ValueError) as exc:
            if st is None and self.missing(source, exc):
                return
            self.gap(source + " unavailable, busy or unsafe to read. Freshness unknown", source, exc)
            return
        historical = self.recover(source) or prior is None or top < prior
        for label, count, earliest, latest, undated in rows:
            dates = f"{earliest} through {latest}" if earliest and latest else "unknown"
            if undated:
                dates += f" | {undated} undated"
            self.send("HISTORY" if historical else "LOG", "Codex",
                      f"{label} | {count} records | diagnostic timestamps {dates}",
                      signal=reports.STATSIG[label], entries=count, undated=undated,
                      earliest_record=earliest, latest_record=latest)
        self.db_id, self.db_identity = top, identity


    def summit(self):
        folder = self.claude / "Local Storage/leveldb"
        source = "Claude local storage"
        directory = None
        try:
            directory = localfiles.directory(self.home, folder)
            try:
                files = [folder / name for name in os.listdir(directory)]
            finally:
                os.close(directory)
        except OSError as exc:
            if directory is None and self.missing(source, exc):
                return
            self.gap("Claude local storage unavailable", source, exc)
            return
        historical = self.recover(source)
        incomplete = False
        for path in files:
            if path.suffix not in (".log", ".ldb"):
                continue
            try:
                info = localfiles.metadata(self.home, path)
                sig = info.st_ino, info.st_mtime_ns, info.st_size
                if self.tables.get(path) == sig:
                    continue
                if info.st_size > 16_777_216:
                    incomplete = True
                    continue
                with localfiles.reader(self.home, path, info) as f:
                    data = f.read(16_777_217)
                    after = os.fstat(f.fileno())
                if len(data) != info.st_size or signature(after) != signature(info):
                    raise ValueError("changed during scan")
                table = path.suffix == ".ldb"
                keys = table_keys(data) if table else storage_keys.log_keys(data)
                counts = collections.Counter(marker for key in keys
                                             if (marker := storage_keys.marker(key, table)))
                previous = self.markers.get(path, {})
                for marker, count in counts.items():
                    if count > previous.get(marker, 0):
                        self.send("HISTORY" if historical else "MARKER", "Claude",
                                  f"Glistening Summit .{marker} key | may be deleted | delivery unverified",
                                  signal="summit-" + marker)
                self.markers[path] = counts
                self.tables[path] = sig
            except (OSError, ValueError, IndexError):
                incomplete = True
        if incomplete:
            self.gap("Claude storage scan incomplete (unreadable, unsupported or over limit)", "Claude tables")
        else:
            self.recover("Claude tables")

    def worker_markers(self):
        for name in diagnostics.MARKERS:
            path = self.claude / name
            try:
                st = localfiles.metadata(self.home, path)
            except FileNotFoundError:
                self.markers.pop(path, None)
                self.recover(name)
                continue
            except OSError as exc:
                self.gap(f"{name} unavailable", name, exc)
                continue
            historical = self.recover(name)
            sig = st.st_ino, st.st_mtime_ns, st.st_size
            if self.markers.get(path) != sig:
                self.markers[path] = sig
                self.send("HISTORY" if historical else "MARKER", "Claude",
                          f"Found {name} | delivery unverified", signal="finch-record")

    def readers(self):
        readers = [self.logs] if self.opencode_only else [
            self.logs, self.statsig, self.worker_markers, self.summit, self.pixels]
        if self.chrome is not None:
            readers.append(self.chrome_pixels)
        return tuple(self.health.wrap(reader, self.gaps, self.denied, self.absent) for reader in readers)

    def poll(self):
        for reader in self.readers():
            try:
                reader()
            except (OSError, IndexError, ValueError, OverflowError, sqlite3.Error):
                self.gap(f"{reader.__name__} scan failed", reader.__name__)
            else:
                self.recover(reader.__name__)


def live(monitor, evidence, seconds):
    from macos import Lifetimes, feed
    start = last_header = last_status = time.monotonic()
    last_wall = cadence_ms = None
    stop = threading.Event()
    stale = False
    headers = 0
    index = Lifetimes(classify, monitor.send)
    clock = engine.Continuity()
    samples = engine.SampledFlows(monitor)
    worker = threading.Thread(target=index.run, args=(stop,), daemon=True)
    readers = engine.Readers(evidence, monitor.send)

    def heartbeat():
        nonlocal stale
        if monitor.desktop and monitor.desktop.stop.is_set():
            raise KeyboardInterrupt
        readers.check_freshness()
        delay = time.monotonic() - last_header
        if delay >= 3 and not stale:
            monitor.send("GAP", "Monitor", "No nettop sample for three seconds",
                         last_sample=last_wall, sample_age_ms=round(delay * 1000), missing_flows=None)
            stale = True
        if delay >= 10:
            raise ValueError("nettop stalled")
        if not worker.is_alive():
            raise ValueError("process collector stopped")

    def tick():
        nonlocal last_header, last_status, stale, headers, last_wall, cadence_ms
        monitor.pulse()
        previous_header = last_header
        before = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        last_header = time.monotonic()
        wall = time.time()
        after = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        gap = clock.check(wall, after / 1e6, last_header * 1000, (after - before) / 1e6)
        if headers:
            cadence_ms = round((last_header - previous_header) * 1000)
        if gap or stale:
            interrupted = len(samples.active)
            samples.reset()
            index.reset()
            reason = gap.pop("reason") if gap else "late socket sample"
            monitor.send("GAP", "Monitor", reason + ", starting a new coverage interval",
                         interval=samples.interval, interrupted=interrupted,
                         **(gap or {"missing_flows": None}))
        headers += 1
        if stale:
            monitor.send("RECOVER", "Monitor", "Socket sampling resumed",
                         last_sample=last_wall, recovered_at=wall, sample_interval_ms=cadence_ms)
            stale = False
        last_wall = wall
        if headers == 1:
            coverage = engine.capabilities("sampled", diagnostics=bool(evidence))
            coverage["collector"] = dict(status="sampled", reason="nettop header, awaiting process rows")
            scope = "public and local" if monitor.include_local else "public"
            monitor.send("STATUS", "Monitor", f"LIVE sampled {scope} sockets (~1s). "
                         "Short flows may be missed. TLS fields hidden. Ctrl+C stops.", coverage=coverage)
            readers.start()
        if last_header - last_status >= 60:
            monitor.send("STATUS", "Monitor", f"{monitor.observations:,} observations"
                         f" | {len(monitor.seen)} distinct app/IP/port combinations"
                         f" | last sample interval {cadence_ms} ms", last_sample=last_wall,
                         sample_interval_ms=cadence_ms, sample=headers, interval=samples.interval)
            last_status = last_header
        index.begin_sample()
        return index

    worker.start()
    stream = feed(seconds, heartbeat)
    completed = False
    try:
        parse_nettop(stream, monitor, tick, samples)
        if headers < seconds:
            raise ValueError("nettop exited before all samples arrived")
        completed = True
    except KeyboardInterrupt:
        completed = True
    finally:
        stop.set()
        stream.close()
        worker.join(timeout=1)
        readers.close()
        usable = bool(headers and monitor.process_rows and index.frames and not index.failed)
        suffix, snapshot = readers.snapshot("sampled", ready=usable)
        if not completed or not usable:
            snapshot["coverage"]["collector"] = dict(status="unavailable", reason="incomplete sample")
        monitor.send("STATUS", "Monitor", f"{monitor.observations:,} socket observations in "
                     f"{time.monotonic()-start:.1f}s{suffix}", interval=samples.interval,
                     active=len(samples.active), sample=headers, last_sample=last_wall,
                     missing_counter_rows=monitor.missing_counters,
                     losses=dict(monitor.losses),
                     sample_interval_ms=cadence_ms,
                     sample_age_ms=round((time.monotonic() - last_header) * 1000) if headers else None,
                     **snapshot)
    if not headers or not monitor.process_rows or not index.frames or index.failed:
        raise ValueError("incomplete live coverage, check process and nettop access")


def baseline(path):
    peers = set()
    if path.suffix.lower() == ".csv":
        with reports.regular_input(path, binary=False) as f:
            for row in csv.DictReader(f):
                peers.add((row["app"], row["remote_ip"], int(row["port"])))
    else:
        for item in reports.read(path):
            if "ip" in item:
                peers.add((item["app"], item["ip"], int(item["port"])))
    if not peers:
        raise ValueError("empty baseline")
    return peers


class Display:
    """Group repeat sightings on the terminal only. Journal every event."""
    def __init__(self, verbose):
        self.verbose = verbose
        self.peers = collections.OrderedDict()

    def show(self, source, kind, app, fields, clock_ns):
        if self.verbose or source not in ("sampled", "events"):
            return True
        if kind == "GAP":
            self.peers.clear()
        if kind in ("TRANSFER", "END", "CLOSED", "ATTEMPT", "CONNECTED"):
            return False
        if kind not in ("FIRST", "NEW", "KNOWN", "PEER", "DECISION", "TARGET", "TCP_IO"):
            return True
        owner = fields.get("subject", {})
        key = (app, fields["ip"], fields["port"], fields["protocol"],
               owner.get("component") or fields.get("component"), fields.get("outcome"), fields.get("operation"))
        function = reports.bundle_function(owner)
        identity = (owner.get("version"), owner.get("image"), owner.get("method"), function,
                    tuple(owner.get("parents", ())), fields.get("interval"))
        prior = self.peers.pop(key, None)
        if kind not in ("FIRST", "DECISION", "TARGET", "TCP_IO"):
            # A newly observed peer is immediately followed by FIRST.
            self.peers[key] = (clock_ns, None)
            visible = True
        else:
            visible = (not prior or clock_ns - prior[0] >= 30_000_000_000
                       or (prior[1] is None and function is not None)
                       or prior[1] not in (None, identity) or bool(fields.get("changes"))
                       or bool(fields.get("counter_continuation"))
                       or owner.get("method") not in ("kernel-path", "sampled kernel path",
                                                      "Windows audit and live image",
                                                      "Linux kernel executable name", "Linux version path",
                                                      "local tool map and live ancestry"))
            self.peers[key] = (clock_ns if visible else prior[0], identity)
        if len(self.peers) > 4096:
            self.peers.popitem(last=False)
        return visible


def main():
    if sys.argv[1:2] == ["run"]:
        import privacy
        return privacy.main(sys.argv[2:], Monitor, now)
    p = argparse.ArgumentParser(description=__doc__, epilog="For launch-only privacy controls: run --help")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--scan", action="store_true", help="inspect retained local evidence once")
    mode.add_argument("--replay", nargs="+", type=Path, help="read recorded socket JSONL files")
    mode.add_argument("--seconds", type=int, default=0, help="approximate live duration (default until Ctrl+C)")
    p.add_argument("--network-only", action="store_true", help="skip local evidence checks")
    p.add_argument("--tool-map", type=Path, help="dedicated local tools for one live macOS event watch")
    p.add_argument("--tray", action="store_true", help="open the dashboard with optional native status controls")
    p.add_argument("--dashboard", action="store_true", help="open the live desktop monitor (Tk 8.6+)")
    p.add_argument("--baseline", type=Path, help="compare with Destinations.csv or a prior --save output")
    p.add_argument("--save", type=Path, help="create private JSONL event report (never overwrites)")
    p.add_argument("--fields", action="store_true", help="include known Sift parameter names")
    p.add_argument("--opencode-log", action="store_true",
                   help="check only the default OpenCode CLI log alongside network activity or with --scan")
    p.add_argument("--chrome-default", action="store_true",
                   help="also check Chrome Default cache for Claude Sift keys, always redact browser titles")
    p.add_argument("--reveal-titles", action="store_true",
                   help="show private page titles on an interactive terminal (may enter scrollback)")
    p.add_argument("--backend", choices=("events", "auto", "sampled"), default="auto",
                   help="prefer native events, require events, or explicitly sample")
    p.add_argument("--include-local", action="store_true", help="include loopback and LAN peers in this live session")
    p.add_argument("--verbose", action="store_true", help="print transfer updates and closures")
    mode.add_argument("--prepare", action="store_true",
                      help="build the native event helper once in a private .build directory")
    mode.add_argument("--capabilities", action="store_true", help="probe event support and print coverage")
    mode.add_argument("--review", type=Path, help="inspect a saved report offline")
    export = p.add_mutually_exclusive_group()
    export.add_argument("--pin", type=Path, help="pin a reviewed live report as a read-only baseline")
    export.add_argument("--preview-share", dest="share", action="store_const", const=reports.PREVIEW_SHARE,
                        help="preview only the counts JSON from --review, without writing a file")
    export.add_argument("--share", type=Path, help="write event counts only, never upload")
    p.add_argument("--opensnitch", metavar="EXECUTABLE", help="preview disabled deny proposals from a Linux --review")
    export.add_argument("--export-deny", nargs=2, metavar=("ID", "FILE.json.disabled"),
                        help="with --opensnitch, save one reviewed proposal without installing")
    p.add_argument("--accept-change", action="append", default=[], metavar="ID",
                   help="with --review and --baseline, include a previewed change in a new --pin")
    p.add_argument("--workload", default="unspecified", help="short workload label without paths")
    p.add_argument("--profile", default="unspecified", help="short network profile name")
    mode.add_argument("--preview-catalog", type=Path, help="validate and preview an offline service catalog")
    p.add_argument("--upload-alert", type=int, metavar="BYTES",
                   help="alert once per harness on TCP sent growth or writes during a watch or --review")
    p.add_argument("--preview-rules", type=Path, help="simulate a local rule set against live or --review records")
    p.add_argument("--compare-rules", type=Path, help="reference policy for --preview-rules (default allow)")
    p.add_argument("--catalog", type=Path, help="apply advisory catalog labels for this watch only")
    p.add_argument("--context", type=Path, help="offline, expiring peer annotations (JSONL)")
    args = p.parse_args()
    args.dashboard |= args.tray
    if args.opensnitch is not None or args.export_deny:
        if (sys.platform != "linux" or not args.review or not args.opensnitch or args.pin or args.share
                or args.dashboard or args.baseline or args.preview_rules or args.compare_rules or args.accept_change
                or args.context or args.catalog or args.upload_alert is not None or args.tool_map or args.include_local
                or args.save or args.network_only or args.chrome_default or args.opencode_log or args.fields
                or args.reveal_titles or args.profile != "unspecified" or args.workload != "unspecified"
                or args.backend != "auto"):
            p.error("--opensnitch requires a separate Linux --review and an explicit executable")
        import opensnitch
        try:
            opensnitch.review(args.review, args.opensnitch, args.export_deny)
        except FileExistsError:
            print("Output exists. Choose another name.", file=sys.stderr)
            return 1
        except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
            print("Proposal unavailable. Check the Linux watch, executable, review ID and output.", file=sys.stderr)
            return 1
        return 0
    args.tools = None
    if args.tool_map:
        if (sys.platform != "darwin" or args.backend == "sampled" or args.review or args.replay
                or args.scan or args.prepare or args.capabilities or args.preview_catalog):
            p.error("--tool-map requires a live macOS event watch")
        import toolmap
        try:
            args.tools = toolmap.load(args.tool_map)
        except (ValueError, OSError, TypeError, RecursionError):
            p.error("invalid or inaccessible dedicated tool map")
        args.backend = "events"
    if args.upload_alert is not None and (not 1 <= args.upload_alert <= 2**63 - 1 or args.scan
            or args.replay or args.prepare or args.capabilities or args.pin or args.share or args.preview_catalog):
        p.error("--upload-alert requires a positive byte threshold on a live watch or private --review")
    if args.compare_rules and not args.preview_rules:
        p.error("--compare-rules requires --preview-rules")
    if args.preview_rules and (args.dashboard or args.preview_catalog or args.replay or args.scan or args.prepare
                               or args.capabilities or args.share or args.pin):
        p.error("--preview-rules requires a live CLI watch or a private --review")
    if args.preview_catalog:
        if (args.dashboard or args.catalog or args.save or args.pin or args.share or args.reveal_titles
                or args.baseline or args.context):
            p.error("catalog preview is a separate offline action")
        today = dt.datetime.now(dt.timezone.utc).date()
        try:
            index = services.load(args.preview_catalog, today)
        except (OSError, ValueError, TypeError, OverflowError, RecursionError):
            print("Catalog unavailable or invalid. No entries loaded.", file=sys.stderr)
            return 1
        for rule in index.values():
            print(rule.app, rule.describe(today))
        print("Preview only. Use --catalog for one watch. No changes saved.")
        return 0
    if args.catalog and (args.replay or args.review or args.prepare or args.capabilities):
        p.error("--catalog requires a live watch or local diagnostic scan")
    if args.dashboard and (args.review or args.replay or args.scan or args.capabilities
                           or args.prepare or args.reveal_titles):
        p.error("--dashboard requires a live watch with titles redacted")
    if args.opencode_log and (args.network_only or args.replay or args.prepare or args.review
                              or args.chrome_default or args.reveal_titles or args.fields or args.capabilities):
        p.error("--opencode-log requires a watch or --scan without other evidence options")
    if args.chrome_default and (args.network_only or args.replay or args.prepare
                                or args.review or args.capabilities):
        p.error("--chrome-default requires a live diagnostic watch or --scan")
    if (args.pin or args.share) and not args.review:
        p.error("--pin, --preview-share and --share require --review")
    if args.accept_change and not (args.review and args.baseline and args.pin):
        p.error("--accept-change requires --review FILE --baseline OLD --pin NEW")
    if args.review and args.baseline and (args.share or args.preview_rules or args.upload_alert
                                        or (args.pin and not args.accept_change)):
        p.error("preview with --review FILE --baseline OLD, then add --accept-change ID --pin NEW")
    if args.review and (args.save or args.context or args.reveal_titles
                        or args.network_only or args.include_local or args.capabilities or args.fields):
        p.error("review is offline and cannot collect live traffic or inspect local diagnostics")
    if args.include_local and (args.scan or args.replay or args.prepare):
        p.error("--include-local requires live observation")
    adapter = None
    audit = None
    if sys.platform != "darwin" and not (args.review or args.replay):
        if sys.platform not in ("linux", "win32"):
            p.error("live monitoring unavailable on this platform")
        if args.prepare or args.fields or args.reveal_titles or args.chrome_default:
            p.error("desktop diagnostics and native helper preparation require macOS")
        if args.scan and not args.opencode_log:
            p.error("this platform supports --scan with --opencode-log only")
        args.network_only = not args.opencode_log
        if args.backend == "events":
            if sys.platform == "linux":
                import linuxevents as audit
            else:
                import windowsaudit as audit
            if args.capabilities:
                return audit.probe()
        else:
            import portable as adapter
            args.backend = "sampled"
            if args.capabilities:
                return adapter.probe(sys.platform, args.include_local)
    if args.prepare:
        from eventsource import prepare
        try:
            prepare()
        except (engine.Unavailable, OSError) as exc:
            reason = str(exc) if isinstance(exc, engine.Unavailable) else type(exc).__name__
            print(f"Preparation failed ({reason})", file=sys.stderr)
            return 1
        print("Private event helper prepared for the current source and architecture.")
        return 0
    if args.capabilities:
        return engine.probe(args.backend, args.include_local, not args.network_only)
    if (args.fields or args.reveal_titles) and (args.network_only or args.replay):
        p.error("field inspection requires local evidence")
    if args.reveal_titles and not sys.stdout.isatty():
        p.error("--reveal-titles requires an interactive terminal")
    if args.seconds < 0 or (args.scan and (args.baseline or args.network_only)):
        p.error("use nonnegative seconds and no network options with --scan")
    os.umask(0o077)
    if args.dashboard:
        from dashboard import run
        return run(args, lambda desktop: execute(args, adapter, audit, desktop))
    return execute(args, adapter, audit)


def execute(args, adapter, audit, desktop=None):
    out = None
    evidence = None

    session = uuid.uuid4().hex
    sequence = 0
    snapshot_id = None
    source = "replay" if args.replay else "history" if args.scan else (
        "sampled" if args.backend == "sampled" else "events")
    display = Display(args.verbose)
    uploads = volume.UploadWatch(args.upload_alert) if args.upload_alert else None
    output_lock = threading.RLock()
    closed = False

    def emit(kind, app, detail, at=None, **extra):
        with output_lock:
            if not closed:
                write(kind, app, detail, at, **extra)

    def write(kind, app, detail, at, **extra):
        nonlocal sequence, snapshot_id
        sequence += 1
        if "coverage" in extra:
            snapshot_id = sequence
        received = time.monotonic_ns()
        at = at or now()
        local_title = extra.pop("local_title", None)
        if kind == "STATUS" and "coverage" in extra and source in ("events", "sampled"):
            if sys.platform in reports.PLATFORMS:
                extra["platform"] = reports.PLATFORMS[sys.platform]
        presentation = {}
        diff = comparison.annotate(source, kind, app, extra, presentation)
        if diff:
            extra["changes"] = diff
            detail += " | " + ", ".join(diff)
        visible = f" | page title = {local_title}" if local_title else ""
        if "version_context" in extra:
            visible += " | " + versions.describe(extra["version_context"])
        destination = extra.get("destination")
        if destination and destination["method"] == "local annotation":
            labels = [f"{k}={destination[k]}" for k in reports.CONTEXT if destination.get(k)]
            visible += " | unverified annotation " + ", ".join(labels)
        if kind in ("TARGET", "TCP_IO") and args.verbose and "cgroup_token" in extra["subject"]:
            owner = extra["subject"]
            visible += f" | execution {extra['interval']}/P{owner['process']}/G{owner['cgroup_token'] or '?'}"
        if kind in ("FIRST", "TARGET", "TCP_IO") and args.verbose and args.include_local:
            visible += f" | local port {extra.get('local_port') or 'unknown'}"
        if kind == "FIRST" and "pipe_read_ns" in extra:
            presented = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
            extra["cli_ready_ns"] = presented
            if args.verbose and args.include_local:
                age = extra.get("socket_age_ms")
                pipe = (extra["pipe_read_ns"] - extra["native_callback_ns"]) / 1e6
                cli = (presented - extra["pipe_read_ns"]) / 1e6
                visible += f" | ms age {age if age is not None else 'unknown'} pipe {pipe:.3f} CLI {cli:.3f}"
        notes = ()
        if kind in ("HISTORY", "CACHE", "LOG", "MARKER") or (catalog and destination):
            notes = services.describe(catalog, app, destination, extra.get("signal"))
            if notes:
                visible += " | " + " | ".join(notes)
        if presentation:
            notes = (*notes, *presentation["lines"])
            visible += " | " + " | ".join(presentation["lines"])
        verdict = None
        if simulation and kind in (*policy.EVENTS, "GAP", "UNKNOWN", "UNVERIFIED"):
            verdict = simulation.record(dict(event=kind, app=app, source=source, time=at, **extra))
            if verdict:
                visible += " | PREVIEW " + verdict.describe()
        alert = uploads.observe(kind, app, extra) if uploads else None
        if desktop is None and alert:
            print(f"{at}  ALERT    {app:<12}  {alert}", flush=True)
        if desktop is None and (verdict or display.show(source, kind, app, extra, received)):
            if destination:
                hint = network_ranges.lookup(extra["ip"])
                if hint:
                    visible += " | " + hint.describe(network_ranges.today())
            print(f"{at}  {kind:<8} {app:<12}  {detail}{visible}", flush=True)
        if desktop or (out and not out.failed):
            record = dict(schema=1, collector=reports.COLLECTOR, source=source, session=session,
                          event_id=sequence, time=at, observed=now(), received_ns=received,
                          clock_ns=time.monotonic_ns(),
                          capabilities=f"{source}-{snapshot_id}", event=kind, app=app, detail=detail, **extra)
            record.setdefault("journal", "row")
            if desktop:
                changed = (ref is not None and "ip" in record and
                           (app, record["ip"], record.get("port")) not in ref)
                desktop.record(record, changed, notes, alert, quiet=presentation.get("quiet", False))
            if out and not out.failed:
                out.write(record)

    def finish(status):
        nonlocal closed, out
        with output_lock:
            closed = True
            if out:
                if not status and not out.failed:
                    write("STATUS", "Monitor", "Report finished", None, journal="end")
                out.close()
                status = status or int(out.failed)
                out = None
        return status

    def select_mode(mode):
        nonlocal source
        if sequence and source == mode:
            return
        source = mode
        coverage = (audit.coverage() if audit and not args.scan else
                    adapter.Snapshot().coverage(sys.platform) if adapter and not args.scan else
                    engine.capabilities(source, diagnostics=not args.network_only))
        if args.opencode_log:
            coverage["diagnostics"] = dict(status="untested", reason="OpenCode CLI log only")
        emit("STATUS", "Monitor", f"Source {source}", coverage=coverage)

    try:
        simulation = None
        if args.preview_rules:
            try:
                before = policy.load(args.compare_rules) if args.compare_rules else policy.ALLOW
                simulation = policy.Simulation(policy.load(args.preview_rules), before)
            except (ValueError, TypeError, OSError, RecursionError, OverflowError):
                print("Preview rules unavailable or invalid. No policy applied.", file=sys.stderr)
                return 1
        if args.review:
            reports.review(args.review, args.pin, args.share, simulation, uploads,
                           baseline=args.baseline, choices=args.accept_change)
            return 0
        catalog = services.load(args.catalog) if args.catalog else {}
        comparison = reports.Comparison(args)
        ref = None
        if args.baseline:
            ref = baseline(args.baseline) if args.baseline.suffix.lower() == ".csv" else comparison.peers
            if not ref:
                raise ValueError("empty baseline")
        if args.save:
            writer = reports.Journal if args.replay or args.scan else reports.LiveJournal
            out = writer(args.save, on_failure=desktop.report_failure if desktop else None)
        monitor = Monitor(emit, ref, args.include_local)
        monitor.desktop = desktop
        select_mode(source)
        if args.replay:
            emit("STATUS", "Monitor", "OFFLINE replay, name-only candidates")
            replay(args.replay, monitor)
            emit("STATUS", "Monitor", f"Replayed {monitor.observations:,} observations")
        else:
            evidence = None if args.network_only else Evidence(
                Path.home(), emit, args.reveal_titles, args.fields, args.chrome_default,
                opencode_only=args.opencode_log, scan=args.scan)
            if args.scan:
                emit("STATUS", "Monitor", "Reading historical evidence locally" +
                     (" | OpenCode CLI log only" if args.opencode_log else ""))
                evidence.poll()
                checks = evidence.health.snapshot()
                coverage = engine.capabilities("history")
                coverage["diagnostics"] = diagnostics.capability(checks)
                emit("STATUS", "Monitor", "Scan complete. Missing evidence cannot exclude activity. "
                     + diagnostics.summary(checks), coverage=coverage, diagnostic_reads=checks)
                result = finish(0)
                if args.opencode_log and checks["OpenCode log"]["state"] != "checked":
                    return 1
                return result
            if desktop and evidence:
                monitor.diagnostic_health = evidence.health
            if evidence and (audit or adapter):
                monitor.portable_readers = engine.Readers(evidence, emit)
            emit("STATUS", "Monitor", "Starting live collector" +
                 (" | OpenCode CLI log only" if args.opencode_log else "") +
                 (" | local peers included, downstream identity unknown" if args.include_local else "") +
                 (" | Chrome Default Claude cache enabled" if args.chrome_default else "") +
                 (f" | {len(args.tools)} local tool declarations" if args.tools else ""))
            try:
                if audit:
                    audit.watch(monitor, args.seconds)
                elif adapter:
                    adapter.watch(monitor, sys.platform, args.seconds, now)
                else:
                    engine.watch(monitor, evidence, args, live, select_mode)
            finally:
                if monitor.portable_readers and not monitor.portable_readers.stop.is_set():
                    monitor.portable_readers.close()
                monitor.summary()
            if desktop is None:
                comparison.builds.summary.show()
                if uploads:
                    uploads.show()
            if simulation:
                simulation.show()
            return finish(monitor.result())
        monitor.summary()
        return finish(monitor.result())
    except KeyboardInterrupt:
        return 130
    except engine.Unavailable:
        return 1
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError,
            RecursionError, OverflowError, csv.Error) as exc:
        reason = type(exc).__name__
        if type(exc) is ValueError and str(exc).startswith((
                "invalid report", "invalid label", "pin requires", "invalid recording row ", "empty baseline", "nettop ", "no nettop ",
                "process collector", "incomplete live", "oversized nettop")):
            reason = str(exc)
        elif isinstance(exc, FileExistsError):
            reason = ("output already exists, choose a new filename" if args.review else
                      "report already exists, choose a new --save filename")
        print(f"Monitor stopped ({reason}). Check access and input format.", file=sys.stderr)
        return 1
    finally:
        if evidence and evidence.db_worker:
            evidence.db_worker.close()
        with output_lock:
            closed = True
            if out:
                out.close()
                out = None


if __name__ == "__main__":
    sys.exit(main())
