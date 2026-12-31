#!/usr/bin/env python3
"""Foreground macOS network and telemetry observer. No outbound requests."""
import argparse
import collections
import csv
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
from urllib.parse import urlsplit

APPS = ("Claude", "Codex", "Amp", "Antigravity")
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
    for app, bundle in (("Claude", "Claude"), ("Codex", "ChatGPT"),
                        ("Codex", "Codex"), ("Antigravity", "Antigravity"),
                        ("Antigravity", "Antigravity IDE")):
        if f"/{bundle}.app/Contents/" in exe:
            return app
    name = exe.rsplit("/", 1)[-1]
    cli = {"codex": "Codex", "amp": "Amp", "agy": "Antigravity", "claude": "Claude"}
    if name in cli:
        return cli[name]
    if "/.local/share/claude/versions/" in exe:
        return "Claude"
    if name == "language_server" and "/.gemini/antigravity" in exe:
        return "Antigravity"
    if replay:
        # The three pre-existing recordings have names and PIDs only.
        for prefix, app in (("Claude", "Claude"), ("Codex (Aperitif", "Codex"),
                            ("ChatGPT", "Codex"), ("Antigravity", "Antigravity"),
                            ("language_server", "Antigravity")):
            if name.startswith(prefix):
                return app


def processes():
    data = subprocess.check_output(["/bin/ps", "-axo", "pid,ppid,comm"],
                                   text=True, errors="replace", timeout=5)
    pids = {}
    for row in data.splitlines():
        cols = row.split(None, 2)
        if len(cols) == 3 and cols[0].isdigit():
            app = classify(cols[2])
            if app:
                pids[int(cols[0])] = app
    return pids


def remote(addr):
    # Darwin formats IPv6 as address.port or [address]:port.
    if "]:" in addr:
        ip, port = addr.split("]:", 1)
        ip = ip.lstrip("[")
    elif addr.rfind(".") > addr.rfind(":"):
        ip, port = addr.rsplit(".", 1)
    else:
        ip, port = addr.rsplit(":", 1)
    ip = ipaddress.ip_address(ip.split("%")[0])
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    port = int(port)
    if not ip.is_global or ip.is_multicast or not 0 < port <= 65535:
        return None
    return str(ip), port


class Monitor:
    def __init__(self, send, baseline=None):
        self.send = send
        self.baseline = baseline
        self.seen = set()
        self.traffic = collections.Counter()
        self.initial = collections.Counter()
        self.sockets = {}
        self.recent = set()
        self.observations = 0

    def observe(self, stamp, app, pid, proto, local, peer, rx, tx):
        ip, port = peer
        key = app, ip, port
        sock = key, pid, proto, local
        self.observations += 1
        old = self.sockets.get(sock)
        self.sockets[sock] = tx
        self.recent.add(sock)
        # The first counter includes bytes sent before observation. Preserve
        # it separately, including sockets whose values never change.
        if old is None or tx < old:
            self.initial[app] += tx
        else:
            self.traffic[app] += tx - old
        if key in self.seen:
            return
        self.seen.add(key)
        status = "PEER" if self.baseline is None else (
            "KNOWN" if key in self.baseline else "NEW")
        hint = HINTS.get((app, ip)) if port == 443 else None
        msg = f"{ip} port {port} {proto} | first sent counter {tx:,} B"
        if hint:
            msg += f" | historical match only: {hint}"
        self.send(status, app, msg, at=stamp, ip=ip, port=port,
                  protocol=proto, first_sent=tx, first_received=rx)

    def summary(self):
        for app in APPS:
            count = sum(k[0] == app for k in self.seen)
            if count:
                self.send("TOTAL", app, f"{count} peers | {self.traffic[app]:,} B sent growth"
                          f" | {self.initial[app]:,} B at first sight or reset")
            else:
                self.send("GAP", app, "No matched public sockets in sample")


def parse_nettop(stream, monitor, tick):
    columns = {}
    owner = None
    failures = headers = process_rows = 0
    for row in csv.reader(stream):
        if not row:
            continue
        label = row[0].strip()
        if not label and "bytes_out" in row:
            columns = {k: i for i, k in enumerate(row)}
            if "bytes_in" not in columns:
                raise ValueError("nettop missing byte counters")
            headers += 1
            stamp = now()
            pids = tick()
            owner = None
            continue
        if "<->" not in label:
            owner = None
            pid = label.rpartition(".")[2]
            if columns and pid.isdigit():
                process_rows += 1
                owner = pids.get(int(pid))
            continue
        if not owner or "*" in label:
            continue
        try:
            proto, conn = label.split(None, 1)
            local, dest = conn.split("<->")
            if proto not in ("tcp4", "udp4", "tcp6", "udp6"):
                continue
            peer = remote(dest)
            if peer:
                rx, tx = (int(row[columns[k]] or 0) for k in ("bytes_in", "bytes_out"))
                monitor.observe(stamp, owner, pid, proto, local, peer, rx, tx)
        except (ValueError, IndexError):
            failures += 1
    if not headers or not process_rows:
        raise ValueError("no nettop process rows; check permissions or output format")
    if failures:
        monitor.send("GAP", "Monitor", f"{failures} socket rows could not be parsed")


def replay(paths, monitor):
    for path in paths:
        monitor.sockets.clear()
        with path.open() as src:
            for n, line in enumerate(src, 1):
                try:
                    stamp, proc, proto, local, ip, port, rx, tx = json.loads(line)
                    stamp = dt.datetime.fromisoformat(stamp).isoformat()
                    name, _, pid = proc.rpartition(".")
                    app = classify(name, replay=True)
                    if not app or proto not in ("tcp4", "tcp6", "udp4", "udp6"):
                        continue
                    peer = remote(f"[{ip}]:{port}")
                    if peer:
                        monitor.observe(stamp, app, int(pid), proto, int(local),
                                        peer, int(rx), int(tx))
                except (ValueError, TypeError, AttributeError):
                    raise ValueError(f"invalid recording row {n}") from None


CACHE_MAGIC = bytes.fromhex("305c72a71b6dfbfc")


def sift(f):
    """Only inspect the Chromium key and HTTP metadata. Never emit a URL or value."""
    head = f.read(24)
    if head[:8] != CACHE_MAGIC:
        return
    size = int.from_bytes(head[12:16], "little")
    if not 0 < size <= 65536:
        return
    key = f.read(size)
    # A nested URL or a text mention in the response must not trigger.
    match = re.fullmatch(rb"(?:[0-9]+/[0-9]+/)?(https://s-cdn\.anthropic\.com/images/[0-9]+\.gif\?.+)", key)
    if not match:
        return
    url = urlsplit(match[1].decode("ascii", "ignore"))
    names = {item.split("=", 1)[0] for item in url.query.split("&") if "=" in item}
    if not {"bk", "v", "u"}.issubset(names):
        return
    gif = f.read(10) in (b"GIF89a\x01\x00\x01\x00", b"GIF87a\x01\x00\x01\x00")
    f.seek(-24, 2)
    end = f.read(24)
    length = int.from_bytes(end[16:20], "little")
    if end[:8] != bytes.fromhex("d8410d97456ffaf4") or not (
            0 < length <= 262144 and f.tell() >= length + 56 + size + 24):
        return
    f.seek(-length - 56, 2)
    meta = f.read(length)
    ok = gif and b"HTTP/1.1 200\x00" in meta and b"Sift Science, Inc." in meta
    groups = [desc for k, desc in (("ui", "user ID"), ("uu", "browser ID"),
              ("S", "session"), ("u", "page"), ("t", "title"), ("rf", "referrer"),
              ("cf", "canvas"), ("fad", "audio"), ("fvch", "GPU")) if k in names]
    return ("HTTP 200 + pixel + Sift certificate" if ok else "pixel key only",
            len(names), ", ".join(groups))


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
    if data[-8:] != bytes.fromhex("57fb808b247547db"):
        raise ValueError("unsupported table")

    def block(handle):
        start, pos = varint(handle, 0)
        size, _ = varint(handle, pos)
        if start + size + 5 > len(data) or size > 8_388_608:
            raise ValueError("invalid block")
        buf = data[start:start+size]
        codec = data[start+size]
        if codec == 1:
            buf = snappy(buf)
        elif codec:
            raise ValueError("unsupported compression")
        end = len(buf) - 4 * (1 + int.from_bytes(buf[-4:], "little"))
        pos, key = 0, b""
        while pos < end:
            prefix, pos = varint(buf, pos)
            n, pos = varint(buf, pos)
            v, pos = varint(buf, pos)
            if prefix > len(key) or pos+n+v > end:
                raise ValueError("invalid record")
            key = key[:prefix] + bytes(buf[pos:pos+n])
            yield key, memoryview(buf)[pos+n:pos+n+v]
            pos += n + v
        if pos != end:
            raise ValueError("invalid block end")

    _, pos = varint(data, len(data)-48)
    _, pos = varint(data, pos)
    for _, handle in block(data[pos:]):
        for key, _ in block(handle):
            yield key


class Evidence:
    """Track changes only while running. Historical records never count as live packets."""
    def __init__(self, home, send):
        self.home = home
        self.send = send
        self.claude = home / "Library/Application Support/Claude"
        self.cache = {}
        self.tables = {}
        self.offsets = {}
        self.markers = set()
        self.gaps = set()
        self.first = True
        self.db_id = None

    def gap(self, item):
        if item not in self.gaps:
            self.gaps.add(item)
            self.send("GAP", "Monitor", item)

    def pixels(self):
        folder = self.claude / "Cache/Cache_Data"
        found = collections.Counter()
        latest = {}
        new = {}
        try:
            with os.scandir(folder) as files:
                for entry in files:
                    if not entry.name.endswith("_0") or not entry.is_file(follow_symlinks=False):
                        continue
                    try:
                        stat = entry.stat(follow_symlinks=False)
                        sig = stat.st_mtime_ns, stat.st_size
                        if self.cache.get(entry.name) != sig:
                            with open(entry.path, "rb", buffering=0) as f:
                                result = sift(f)
                            if result:
                                found[result] += 1
                                latest[result] = max(stat.st_mtime, latest.get(result, 0))
                        new[entry.name] = sig
                    except FileNotFoundError:
                        continue
                    except (OSError, ValueError):
                        self.gap("Claude cache entry unreadable")
        except OSError:
            self.gap("Claude desktop cache unavailable")
            return
        self.cache = new
        for (status, n, groups), count in found.items():
            when = dt.datetime.fromtimestamp(latest[status, n, groups]).astimezone()
            self.send("HISTORY" if self.first else "CACHE", "Claude",
                      f"Sift | {status} | {count} entries | {n} fields | {groups}"
                      f" | newest file {when.isoformat(timespec='seconds')}",
                      evidence="sift", entries=count, fields=n, status=status)

    def logs(self):
        roots = self.home / "Library/Logs"
        jobs = (
            ("Claude", roots / "Claude/main.log",
             rb"^\d{4}-\d\d-\d\d .*?\[umber-finch\] worker forked", "Umber Finch worker started"),
            ("Antigravity", roots / "Antigravity/language_server.log",
             rb"client\.go:\d+\] Clearcut responded with HTTP code: (\d{3})", "Clearcut HTTP"),
            ("Amp", self.home / ".cache/amp/logs/cli.log",
             rb'"message"\s*:\s*"Failed to send telemetry"', "telemetry send failed"),
        )
        for app, path, pattern, label in jobs:
            try:
                with path.open("rb") as f:
                    st = os.fstat(f.fileno())
                    ino, off = self.offsets.get(path, (None, 0))
                    if st.st_ino != ino or st.st_size < off:
                        off = 0
                    if st.st_size - off > 8_388_608:
                        off = st.st_size - 8_388_608
                        self.gap(f"{app} log scan limited to last 8 MiB")
                    f.seek(off)
                    raw = f.read(8_388_608)
                    end = raw.rfind(b"\n") + 1
                    self.offsets[path] = st.st_ino, off + end
                    matches = collections.Counter(
                        m[1].decode() if m.lastindex else "" for m in
                        re.finditer(pattern, raw[:end], re.MULTILINE))
                    for code, n in matches.items():
                        self.send("HISTORY" if self.first else "LOG", app,
                                  f"{label} {code} | {n} log records")
            except OSError:
                self.gap(f"{app} log unavailable")

    def statsig(self):
        # immutable avoids creating SQLite sidecars. WAL-only changes can be delayed.
        path = self.home / ".codex/logs_2.sqlite"
        try:
            sig = path.stat().st_mtime_ns
            if self.db_id is not None and sig == self.db_sig:
                return
            db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
            try:
                top = db.execute("SELECT coalesce(max(id),0) FROM logs").fetchone()[0]
                start = self.db_id or 0
                if top < start:
                    start = 0
                # Match logger targets directly. Never inspect transcript excerpts
                # or print query parameters from the diagnostic database.
                rows = db.execute("""
                    WITH signals AS (
                      SELECT ts, CASE
                        WHEN target = :adapter AND feedback_log_body LIKE
                          'sending Statsig event logging request method=POST scheme="https" host="ab.chatgpt.com" path="/v1/rgstr"%'
                          THEN 'Statsig POST ab.chatgpt.com/v1/rgstr'
                        WHEN target = :adapter AND feedback_log_body LIKE
                          'received Statsig event logging response status=202 %'
                          THEN 'Statsig event response HTTP 202 (accepted)'
                        WHEN target = :adapter AND feedback_log_body LIKE
                          'received Statsig event logging response status=%'
                          THEN 'Statsig event response (other status)'
                        WHEN level='ERROR' AND instr(feedback_log_body,
                          'Statsig network request failed')>0 THEN 'Statsig network request failed'
                      END AS label
                      FROM logs WHERE id>:lo AND id<=:hi AND target GLOB 'statsig_client::*'
                    )
                    SELECT label, count(*), datetime(max(ts),'unixepoch','localtime')
                    FROM signals WHERE label IS NOT NULL GROUP BY label
                    """, dict(lo=start, hi=top, adapter=
                             "statsig_client::adapters::event_logging::http_event_logging_adapter"))
                for label, count, latest in rows:
                    self.send("HISTORY" if self.first else "LOG", "Codex",
                              f"{label} | {count} records | latest {latest}")
                self.db_id, self.db_sig = top, sig
            finally:
                db.close()
        except (sqlite3.Error, OSError):
            self.gap("Codex Statsig log database unavailable or incompatible")

    def summit(self):
        folder = self.claude / "Local Storage/leveldb"
        try:
            if not folder.is_dir():
                self.gap("Claude local storage unavailable")
                return
            for path in folder.iterdir():
                if path.suffix not in (".log", ".ldb") or path.is_symlink():
                    continue
                stat = path.stat()
                sig = stat.st_mtime_ns, stat.st_size
                if self.tables.get(path) == sig:
                    continue
                if stat.st_size > 16_777_216:
                    self.gap("Claude storage file over 16 MiB skipped")
                    continue
                data = path.read_bytes()
                keys = table_keys(data) if path.suffix == ".ldb" else (data,)
                for key in keys:
                    for m in re.finditer(rb"cai_glistening_summit\.(next|last)", key):
                        marker = m[1].decode()
                        if marker not in self.markers:
                            self.markers.add(marker)
                            self.send("HISTORY" if self.first else "MARKER", "Claude",
                                      f"Glistening Summit .{marker} trace | delivery unverified")
                self.tables[path] = sig
        except (OSError, ValueError, IndexError):
            self.gap("Claude storage scan incomplete")

    def poll(self):
        self.pixels()
        self.summit()
        self.logs()
        self.statsig()
        for name in ("umber-finch.json", "umber-finch-2.json", "umber-finch-3.json"):
            if name not in self.markers and (self.claude / name).is_file():
                self.markers.add(name)
                self.send("HISTORY" if self.first else "MARKER", "Claude", f"Found {name}")
        self.first = False


def live(monitor, evidence, seconds):
    cmd = ["/usr/bin/nettop", "-n", "-L", str(seconds), "-s", "1",
           "-J", "bytes_in,bytes_out,state"]
    last_poll = time.monotonic()
    active = None
    last_status = last_poll
    start = last_poll

    def tick():
        nonlocal active, last_poll, last_status
        pids = processes()
        apps = sorted(set(pids.values()))
        # Bound per-socket bookkeeping in long sessions. A socket that leaves
        # the table for a full minute returns with a new initial counter.
        if time.monotonic() - last_status >= 60:
            for sock in monitor.sockets.keys() - monitor.recent:
                del monitor.sockets[sock]
            monitor.recent.clear()
            monitor.send("STATUS", "Monitor", f"{monitor.observations:,} observations"
                         f" | {len(monitor.seen)} distinct app/IP/port combinations")
            last_status = time.monotonic()
        if apps != active:
            monitor.send("STATUS", "Monitor", "Matched processes: " + (", ".join(apps) or "none"))
            active = apps
        if evidence and time.monotonic() - last_poll >= 10:
            evidence.poll()
            last_poll = time.monotonic()
        return pids

    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, errors="replace") as proc:
        try:
            parse_nettop(proc.stdout, monitor, tick)
            if proc.wait() or not seconds:
                raise ValueError("nettop stopped unexpectedly")
        except KeyboardInterrupt:
            pass
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    if evidence:
        evidence.poll()
    monitor.send("STATUS", "Monitor", f"{monitor.observations:,} socket observations in "
                 f"{time.monotonic()-start:.1f}s")


def baseline(path):
    peers = set()
    if path.suffix.lower() == ".csv":
        with path.open() as f:
            for row in csv.DictReader(f):
                peers.add((row["app"], row["remote_ip"], int(row["port"])))
    else:
        with path.open() as f:
            for line in f:
                item = json.loads(line)
                if "ip" in item:
                    peers.add((item["app"], item["ip"], int(item["port"])))
    if not peers:
        raise ValueError("empty baseline")
    return peers


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--scan", action="store_true", help="inspect retained local evidence once")
    mode.add_argument("--replay", nargs="+", type=Path, help="read recorded socket JSONL files")
    mode.add_argument("--seconds", type=int, default=0, help="approximate live duration (default until Ctrl+C)")
    p.add_argument("--network-only", action="store_true", help="skip local evidence checks")
    p.add_argument("--baseline", type=Path, help="compare with Destinations.csv or a prior --save output")
    p.add_argument("--save", type=Path, help="create private JSONL event report (never overwrites)")
    args = p.parse_args()
    if args.seconds < 0 or (args.scan and (args.baseline or args.network_only)):
        p.error("use nonnegative seconds and no network options with --scan")
    os.umask(0o077)
    out = None

    def emit(kind, app, detail, at=None, **extra):
        at = at or now()
        print(f"{at}  {kind:<8} {app:<12}  {detail}", flush=True)
        if out:
            print(json.dumps(dict(time=at, event=kind, app=app, detail=detail, **extra)),
                  file=out, flush=True)

    try:
        ref = baseline(args.baseline) if args.baseline else None
        if args.save:
            out = args.save.open("x")
        monitor = Monitor(emit, ref)
        if args.replay:
            replay(args.replay, monitor)
            emit("STATUS", "Monitor", f"Replayed {monitor.observations:,} observations")
        else:
            evidence = None if args.network_only else Evidence(Path.home(), emit)
            if evidence:
                emit("STATUS", "Monitor", "Reading historical evidence locally")
                evidence.poll()
            if args.scan:
                emit("STATUS", "Monitor", "Scan complete. Missing evidence cannot exclude activity.")
                return 0
            emit("STATUS", "Monitor", "Watching public sockets. Ctrl+C stops. TLS bodies are hidden.")
            live(monitor, evidence, args.seconds)
        monitor.summary()
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, csv.Error) as exc:
        print(f"Monitor stopped ({type(exc).__name__}). Check access, input format and output path."
              " Live mode needs macOS ps and nettop. Use a new filename for --save.", file=sys.stderr)
        return 1
    finally:
        if out:
            out.close()


if __name__ == "__main__":
    sys.exit(main())
