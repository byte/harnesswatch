"""Bounded recognition of specific local diagnostic records, never substring alerts."""
from collections import Counter
import hashlib
import json
import os
import re


READ_LIMIT = 8 * 1024 * 1024
RECORD_LIMIT = 256 * 1024
MARKERS = {
    "Claude": b"[umber-finch] worker forked",
    "Antigravity": b"Clearcut responded with HTTP code:",
    "Amp": b"Failed to send telemetry",
    "OpenCode": b"Failed to fetch models.dev",
}
CATALOG_FAILURE = re.compile(
    rb'^timestamp=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z level=ERROR run=[A-Za-z0-9_-]{1,64} '
    rb'message="Failed to fetch models\.dev" cause="Cause\(\[Fail\(HttpClientError: '
    rb'Transport error \(GET https://models\.dev/api\.json\)')
WORKER = re.compile(
    rb"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:[.,]\d{1,9})? "
    rb"\[(?:info|debug|warn|error)\] \[umber-finch\] worker forked(?=\s|$)", re.I)
CLEARCUT = re.compile(
    rb"^(?:(?:ERROR: logging before [A-Za-z]{1,20}\.[A-Za-z]{1,20}: )?"
    rb"[IWEF]\d{4}[ \t]+\d\d:\d\d:\d\d\.\d{1,9}[ \t]+\d{1,10}[ \t]+)?"
    rb"(?:[A-Za-z0-9_]{1,64}_)?client\.go:\d{1,8}\] "
    rb"Clearcut responded with HTTP code: ([1-5]\d{2})(?=\s|$)")


def message_only(pairs):
    # The object_pairs_hook is invoked for nested objects too. Return only
    # a boolean so no nested value can pose as the top-level message string.
    result = None
    for name, value in pairs:
        if name == "message":
            if result is not None:
                raise ValueError("duplicate message")
            result = value == "Failed to send telemetry"
    return result is True


def signals(app, raw, start, end):
    counts = Counter()
    skipped = 0
    marker = MARKERS[app]
    while start < end:
        hit = raw.find(marker, start, end)
        if hit == -1:
            break
        begin = max(start, raw.rfind(b"\n", start, hit) + 1)
        finish = raw.find(b"\n", hit, end)
        if finish == -1:
            break
        start = finish + 1
        if finish - begin > RECORD_LIMIT:
            skipped += 1
            continue
        line = raw[begin:finish]
        if app == "Amp":
            if not line.lstrip().startswith(b"{"):
                continue
            try:
                if json.loads(line.decode("utf-8"), object_pairs_hook=message_only) is True:
                    counts[""] += 1
            except (ValueError, RecursionError):
                skipped += 1
        elif app == "OpenCode":
            if CATALOG_FAILURE.match(line):
                counts[""] += 1
        elif app == "Claude":
            if WORKER.match(line):
                counts[""] += 1
        else:
            match = CLEARCUT.match(line)
            if match:
                counts[match[1].decode("ascii")] += 1
    return counts, skipped


def boundary(handle, offset, secret):
    # Compare only the last committed line boundary. Never retain a log
    # fragment on the reader or write the per-session comparison tag.
    start = max(0, offset - 128)
    fragment = os.pread(handle.fileno(), offset - start, start)
    if len(fragment) != offset - start:
        raise OSError("log changed during read")
    return hashlib.blake2s(fragment, key=secret, digest_size=16).digest()


def read(handle, app, prior, secret):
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
    partial = at > offset and os.pread(handle.fileno(), 1, at - 1) != b"\n"
    handle.seek(at)
    data = handle.read(size - at)
    if len(data) != size - at:
        raise OSError("short log read")
    end = data.rfind(b"\n") + 1
    start = data.find(b"\n") + 1 if partial else 0
    counts, skipped = signals(app, data, start, end)
    cursor = at + end if end else offset
    tag = boundary(handle, cursor, secret) if cursor else None
    if end and os.pread(handle.fileno(), min(end, 128), cursor - min(end, 128)) != data[max(0, end-128):end]:
        raise OSError("log rewritten during read")
    return (cursor, tag), counts, reset, at - offset + start, skipped
