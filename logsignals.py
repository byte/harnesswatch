"""Bounded recognition of specific local diagnostic records, never substring alerts."""
from collections import Counter
from datetime import datetime
import hashlib
import os
import re

import amp_signals


READ_LIMIT = 8 * 1024 * 1024
RECORD_LIMIT = 256 * 1024
MARKERS = {
    "Claude": b"[umber-finch] worker forked",
    "Antigravity": b"Clearcut responded with HTTP code:",
    "Amp": amp_signals.CANDIDATE,
    "OpenCode": b" message=",
}


class UnknownLogFormat(ValueError):
    """Keep the checked boundary so idle polls do not rescan an unknown batch."""

    def __init__(self, cursor, reset, omitted):
        super().__init__("unrecognized log format")
        self.cursor = cursor
        self.reset = reset
        self.omitted = omitted


OPENCODE_HEADER = re.compile(
    rb'^timestamp=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z level=[A-Z]{3,9} '
    rb'run=[A-Za-z0-9_-]{1,64} message=', re.MULTILINE)
CATALOG_FAILURE = re.compile(
    rb'^timestamp=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z level=ERROR run=[A-Za-z0-9_-]{1,64} '
    rb'message="Failed to fetch models\.dev" cause="Cause\(\[Fail\(HttpClientError: '
    rb'Transport error \(GET https://(models\.dev|models\.opencode\.ai)/api\.json\)')
# 1.18.30 emits an unquoted stream record before model selection. Do not
# retain or join on the session ID, or infer a request from either record.
STREAM = re.compile(
    rb'^timestamp=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z level=INFO run=[a-f0-9]{8} '
    rb'message=stream providerID=[A-Za-z0-9_.-]{1,80} modelID=[A-Za-z0-9_./:+-]{1,200} '
    rb'session\.id=ses_[a-f0-9]{12}[A-Za-z0-9]{14} '
    rb'(small=true agent=title|small=false agent=build) mode=primary')
# Installation.upgrade in 1.18.30 logs a single unquoted word after a
# successful installer exit. Do not parse stdout or infer a download host.
UPGRADED = re.compile(
    rb'^timestamp=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z level=INFO run=[a-f0-9]{8} '
    rb'message=upgraded method=(?:curl|npm|pnpm|bun|brew|choco|scoop) '
    rb'target=[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6} stdout=')
# The runtime selection log precedes the request. Match the structured
# prefix only. Never retain provider, model, session or project values.
RUNTIME = re.compile(
    rb'^timestamp=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z level=INFO run=[a-f0-9]{8} '
    rb'message="llm runtime selected" llm\.runtime=(?:ai-sdk|native) '
    rb'llm\.provider=([A-Za-z0-9_.-]{1,80}) llm\.model=[A-Za-z0-9_./:+-]{1,200}(?= |$)')
# OpenCode 1.18.30 ShareNext writes logfmt before each operation. Match
# the generated session ID shape but never return it or any trailing fields.
SHARE_RECORD = re.compile(
    rb'^timestamp=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z level=(INFO|WARN|ERROR) '
    rb'run=[a-f0-9]{8} message="([^"]{1,32})" sessionID=ses_[a-f0-9]{12}[A-Za-z0-9]{14}(?= |$)')
SHARE_ACTIONS = {
    (b"INFO", b"creating share"): "share-create",
    (b"INFO", b"full sync"): "share-sync",
    (b"INFO", b"removing share"): "share-remove",
    (b"ERROR", b"share full sync failed"): "share-sync-error",
    (b"ERROR", b"share flush failed"): "share-sync-error",
}
SHARE_HTTP = re.compile(rb" shareID=[A-Za-z0-9_-]{1,128} status=[45]\d\d(?= |$)")


def opencode_signal(line):
    if UPGRADED.match(line):
        return "upgrade-reported"
    catalog = CATALOG_FAILURE.match(line)
    if catalog:
        return ("catalog-fetch-failed" if catalog[1] == b"models.dev"
                else "opencode-catalog-fetch-failed")
    stream = STREAM.fullmatch(line)
    if stream:
        return "stream-title" if stream[1] == b"small=true agent=title" else "stream-build"
    runtime = RUNTIME.match(line)
    if runtime:
        # Match the installed build's providerID.startsWith("opencode")
        # header branch. This prefix cannot establish a remote operator.
        return ("runtime-opencode-prefix" if runtime[1].startswith(b"opencode")
                else "runtime-other-provider")
    match = SHARE_RECORD.match(line)
    if not match:
        return
    if match.groups() == (b"WARN", b"failed to sync share"):
        if SHARE_HTTP.match(line, match.end()):
            return "share-sync-http-error"
        return
    return SHARE_ACTIONS.get(match.groups())


CLAUDE_PREFIX = (rb"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:[.,]\d{1,9})? "
                 rb"\[(?:info|debug|warn|error)\] ")
GO_PREFIX = (rb"(?:ERROR: logging before [A-Za-z]{1,20}\.[A-Za-z]{1,20}: )?"
             rb"[IWEF]\d{4}[ \t]+\d\d:\d\d:\d\d\.\d{1,9}[ \t]+\d{1,10}[ \t]+")
HEADERS = {
    "Claude": re.compile(CLAUDE_PREFIX, re.I | re.M),
    "Antigravity": re.compile(rb"^" + GO_PREFIX + rb"[\w.-]{1,128}:\d{1,8}\] ", re.M),
    "Amp": re.compile(rb'^\{"@timestamp":"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z",'
                      rb'"level":"[A-Z]{3,9}","message":"', re.M),
    "OpenCode": OPENCODE_HEADER,
}
WORKER = re.compile(CLAUDE_PREFIX + rb"\[umber-finch\] worker forked(?=\s|$)", re.I)
CLEARCUT = re.compile(
    rb"^(?:" + GO_PREFIX + rb")?"
    rb"(?:[A-Za-z0-9_]{1,64}_)?client\.go:\d{1,8}\] "
    rb"Clearcut responded with HTTP code: ([1-5]\d{2})(?=\s|$)")


def signals(app, raw, start, end, dates=None, metrics=None):
    counts = Counter()
    skipped = 0
    marker = MARKERS[app]
    while start < end:
        if app == "Amp":
            found = marker.search(raw, start, end)
            if not found:
                break
            hit = found.start()
        else:
            hit = raw.find(marker, start, end)
        if hit == -1:
            break
        begin = max(start, raw.rfind(b"\n", start, hit) + 1)
        finish = raw.find(b"\n", hit, end)
        if finish == -1:
            break
        start = finish + 1
        if app == "OpenCode" and not raw.startswith(
                (b' message="', b" message=upgraded ", b" message=stream "), hit):
            continue
        if finish - begin > RECORD_LIMIT:
            skipped += 1
            continue
        line = raw[begin:finish]
        if app == "Amp":
            if not line.lstrip().startswith(b"{"):
                continue
            try:
                result = amp_signals.match(line)
                if result is None:
                    continue
                signal, stamp, values = result
                counts[signal] += 1
                if stamp and dates is not None:
                    first, last = dates.get(signal, (stamp, stamp))
                    dates[signal] = min(first, stamp), max(last, stamp)
                if values and metrics is not None:
                    amp_signals.merge(metrics.setdefault(signal, {}), values)
            except (ValueError, RecursionError):
                skipped += 1
        elif app == "OpenCode":
            signal = opencode_signal(line.removesuffix(b"\r"))
            if signal:
                # All recognizers require the same fixed-width UTC prefix.
                stamp = line[10:34].decode("ascii")
                try:
                    datetime.fromisoformat(stamp[:-1])
                except ValueError:
                    skipped += 1
                    continue
                counts[signal] += 1
                if dates is not None:
                    first, last = dates.get(signal, (stamp, stamp))
                    dates[signal] = min(first, stamp), max(last, stamp)
        elif app == "Claude":
            if WORKER.match(line):
                counts[""] += 1
        else:
            match = CLEARCUT.match(line)
            if match:
                counts[match[1].decode("ascii")] += 1
    return counts, skipped


def read_at(handle, length, offset):
    if hasattr(os, "pread"):
        return os.pread(handle.fileno(), length, offset)
    # Windows has no pread. Each unbuffered handle belongs to one reader.
    handle.seek(offset)
    return handle.read(length)


def boundary(handle, offset, secret):
    # Compare only the last committed line boundary. Never retain a log
    # fragment on the reader or write the per-session comparison tag.
    start = max(0, offset - 128)
    fragment = read_at(handle, offset - start, start)
    if len(fragment) != offset - start:
        raise OSError("log changed during read")
    return hashlib.blake2s(fragment, key=secret, digest_size=16).digest()


def read(handle, app, prior, secret, dates=None, *, check_format=False, metrics=None):
    """Return the cursor, counts and explicit coverage exceptions."""
    offset, before = prior or (0, None)
    size = os.fstat(handle.fileno()).st_size
    reset = None
    if size < offset:
        reset = "truncated"
    elif offset and boundary(handle, offset, secret) != before:
        reset = "rewritten"
    if reset:
        offset = 0
    if size == offset:
        return (offset, before), {}, reset, 0, 0

    # Discard a partial first line when entering at the 8 MiB tail. An
    # arbitrary suffix of a transcript must not become a standalone record.
    at = max(offset, size - READ_LIMIT)
    partial = at > offset and read_at(handle, 1, at - 1) != b"\n"
    handle.seek(at)
    data = handle.read(size - at)
    if len(data) != size - at:
        raise OSError("short log read")
    end = data.rfind(b"\n") + 1
    start = data.find(b"\n") + 1 if partial else 0
    counts, skipped = signals(app, data, start, end, dates, metrics)
    cursor = at + end if end else offset
    tag = boundary(handle, cursor, secret) if cursor else None
    if end and read_at(handle, min(end, 128), cursor - min(end, 128)) != data[max(0, end-128):end]:
        raise OSError("log rewritten during read")
    omitted = at - offset + start
    # A positive recognizer can also accept a shorter legacy record. Report
    # skipped candidates separately. Never treat an idle poll as format proof.
    if check_format and end > start and not counts and not skipped:
        if not HEADERS[app].search(data, start, end):
            raise UnknownLogFormat((cursor, tag), reset, omitted)
    return (cursor, tag), counts, reset, omitted, skipped
