"""Private, explicitly opened activity file. Fixed slots, no executable content or sidecars."""
from array import array
from collections import Counter
from dataclasses import replace
import ipaddress
import os
import stat
import struct
import sys
import time
import zlib

import activity
import reports
import versions


# Frozen on-disk enums. Changing their order requires a new file format.
APPS = (None, "Claude", "Codex", "Amp", "Antigravity", "OpenCode", "Cursor", "Grok")
PROTOCOLS = (None, "tcp4", "tcp6", "udp4", "udp6")
SOURCES = ("events", "sampled")
SLOT = 256
CAPACITY = (250 * 1024 * 1024 // SLOT) - 1
HEADER = b"HarnessWatch\x00Activity\x00v1\n".ljust(SLOT, b"\0")
EMPTY = bytes(SLOT)
# Sequence, UTC receipt second, short watch tag, source, app, protocol,
# incomplete, port, numeric address, numeric version, four counts, recent IDs.
DATA = struct.Struct("<QQIBBBBH16s48sQQQQ12Q")
CRC = struct.Struct("<I")
UNKNOWN = (1 << 64) - 1


def require(ok):
    if not ok:
        raise ValueError("invalid activity file")


def private_handle(path, create):
    if sys.platform == "win32":
        from windowsfiles import open_file
        return open_file(path, binary=True, write=create, history=True)
    import fcntl
    with reports.parent_handle(path) as (parent, name):
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        if create:
            flags |= os.O_CREAT | os.O_EXCL
        else:
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            check_owner(before)
        fd = os.open(name, flags, 0o600, dir_fd=parent)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = os.fstat(fd)
        check_owner(current)
        if not create and not os.path.samestat(before, current):
            raise ValueError("changed activity file")
        return os.fdopen(fd, "r+b", buffering=0)
    except BaseException:
        os.close(fd)
        raise


def check_owner(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
        raise PermissionError("private activity file required")


def count(value):
    if value is None:
        return UNKNOWN
    require(type(value) is int and 0 <= value < UNKNOWN)
    return value


def encode(seq, row):
    app = APPS.index(row.app)
    address, port, protocol = b"", 0, 0
    if app:
        family, host, port, proto = row.peer
        ip = ipaddress.ip_address(host)
        protocol = PROTOCOLS.index(proto)
        require(family == row.app and "%" not in host and proto.endswith(str(ip.version)) and 0 < port <= 65535)
        require(proto.startswith("tcp") or row.sent is row.received is None)
        address = ip.packed
    else:
        require(row.partial and not row.peer and row.version is None and row.sent is row.received is None
                and row.flows == row.blocks == 0 and not row.recent)
    require(0 < seq < UNKNOWN and row.second > 0 and type(row.partial) is bool)
    require(row.flows is not None and len(row.recent) <= 12 and len(set(row.recent)) == len(row.recent))
    require(all(type(v) is int and 0 < v < UNKNOWN for v in row.recent))
    ids = row.recent + (0,) * (12 - len(row.recent))
    version = row.version.encode("ascii") if versions.numeric(row.version) else b""
    data = DATA.pack(seq, row.second, row.watch, SOURCES.index(row.source), app, protocol,
                     row.partial, port, address, version, count(row.sent), count(row.received),
                     count(row.flows), count(row.blocks), *ids).ljust(SLOT - CRC.size, b"\0")
    return data + CRC.pack(zlib.crc32(data))


def decode(raw):
    require(len(raw) == SLOT and CRC.unpack_from(raw, SLOT - CRC.size)[0] == zlib.crc32(raw[:-CRC.size]))
    seq, second, watch, source, app, proto, partial, port, ip, version, *fields = DATA.unpack_from(raw)
    require(app < len(APPS) and proto < len(PROTOCOLS) and source < len(SOURCES) and partial < 2)
    require(bool(app) == bool(proto))
    peer = ()
    if app:
        protocol = PROTOCOLS[proto]
        host = str(ipaddress.ip_address(ip[:4] if protocol.endswith("4") else ip))
        peer = APPS[app], host, port, protocol
    version = version.rstrip(b"\0").decode("ascii") or None
    values = [None if v == UNKNOWN else v for v in fields[:4]]
    ids = tuple(v for v in fields[4:] if v)
    row = activity.Bucket(second, APPS[app], peer, None, version, *values, ids, bool(partial), SOURCES[source], watch)
    require(encode(seq, row) == raw)
    return seq, row


CLOCK_TOLERANCE = 5


class ClockError(ValueError):
    """Wall clock stepped too far to keep saved seconds in order."""


def check_clock(latest, now):
    if latest > now + CLOCK_TOLERANCE:
        raise ClockError("Activity clock moved backwards by over 5 seconds. Check the clock and reopen the file.")


class Archive:
    """Single writer. Validate the complete file before rotation, deletion or append."""
    def __init__(self, path, *, create=False):
        self.file = private_handle(path, create)
        self.rotated = 0
        self.seq = 0
        self.oldest = 1
        self.latest = 0
        self.times = array("Q")
        self.apps = bytearray()
        self.used = 0
        try:
            if create:
                self.write(0, HEADER)
            else:
                size = os.fstat(self.file.fileno()).st_size
                require(SLOT <= size <= (CAPACITY + 1) * SLOT and size % SLOT == 0)
                require(self.file.read(SLOT) == HEADER)
                lowest = UNKNOWN
                for slot, raw in self.chunks(0, size // SLOT - 1):
                    if raw == EMPTY:
                        self.times.append(0)
                        self.apps.append(0)
                        continue
                    seq, row = decode(raw)
                    require((seq - 1) % CAPACITY == slot)
                    self.times.append(row.second)
                    self.apps.append(APPS.index(row.app))
                    lowest = min(lowest, seq)
                    self.seq = max(self.seq, seq)
                    self.used += 1
                self.oldest = max(1, self.seq - CAPACITY + 1)
                require(lowest >= self.oldest and (self.seq < CAPACITY or len(self.times) == CAPACITY))
                # Verify wrap order and time before making any changes.
                prior = 0
                for seq in range(self.oldest, self.seq + 1):
                    stamp = self.times[(seq - 1) % CAPACITY]
                    if stamp:
                        require(stamp >= prior)
                        prior = stamp
                self.latest = prior
            self.trim()
        except BaseException:
            self.file.close()
            raise

    def chunks(self, start, stop):
        self.file.seek((start + 1) * SLOT)
        for pos in range(start, stop, 1024):
            n = min(1024, stop - pos)
            data = self.file.read(n * SLOT)
            require(len(data) == n * SLOT)
            for i in range(n):
                yield pos + i, data[i*SLOT:(i+1)*SLOT]

    def write(self, offset, data):
        if sys.platform != "win32":
            check_owner(os.fstat(self.file.fileno()))
        self.file.seek(offset)
        if self.file.write(data) != len(data):
            raise OSError("short activity write")

    def erase(self, slot):
        self.write((slot + 1) * SLOT, EMPTY)
        self.times[slot] = self.apps[slot] = 0
        self.used -= 1

    def check_private(self):
        # Validate the open handle even on idle passes and cached reviews.
        if sys.platform == "win32":
            from windowsfiles import check_history
            check_history(self.file.fileno())
        else:
            check_owner(os.fstat(self.file.fileno()))

    def trim(self):
        self.check_private()
        now = int(time.time())
        check_clock(self.latest, now)
        while self.oldest <= self.seq:
            slot = (self.oldest - 1) % CAPACITY
            stamp = self.times[slot]
            if stamp > now - activity.MAX_SECONDS:
                break
            if stamp:
                self.erase(slot)
                self.rotated += 1
            self.oldest += 1
        if not self.used and self.times:
            self.clear(None)

    def append(self, rows):
        self.trim()
        now = int(time.time())
        for row in rows:
            require(row.second > now - activity.MAX_SECONDS)
            check_clock(row.second, now)
            check_clock(self.latest, row.second)
            if row.second < self.latest:
                # Preserve receipt order across a small correction without changing the caller's bucket.
                row = replace(row, second=self.latest)
            slot = self.seq % CAPACITY
            self.write((slot + 1) * SLOT, encode(self.seq + 1, row))
            if slot == len(self.times):
                self.times.append(0)
                self.apps.append(0)
            if self.times[slot]:
                self.rotated += 1
            else:
                self.used += 1
            self.latest = self.times[slot] = row.second
            self.apps[slot] = APPS.index(row.app)
            self.seq += 1
            self.oldest = max(self.oldest, self.seq - CAPACITY + 1)

    def clear(self, app):
        self.check_private()
        if app is None:
            self.file.truncate(SLOT)
            self.times = array("Q")
            self.apps.clear()
            self.used = self.seq = self.latest = 0
            self.oldest = 1
        else:
            target = APPS.index(app)
            for slot, family in enumerate(self.apps):
                if family == target:
                    self.erase(slot)
            self.latest = max(self.times, default=0)
            self.trim()
        os.fsync(self.file.fileno())

    def rows(self, since=0, app=None):
        self.check_private()
        start = (self.oldest - 1) % CAPACITY
        remaining = self.seq - self.oldest + 1
        for left, right in ((start, min(CAPACITY, start + remaining)), (0, start + remaining - CAPACITY)):
            if right <= left:
                continue
            while left < right and self.times[left] < since:
                left += 1
            for slot, raw in self.chunks(left, right):
                if (self.times[slot] < since or not self.times[slot]
                        or (self.apps[slot] and app and APPS[self.apps[slot]] != app)):
                    continue
                seq, row = decode(raw)
                require(self.oldest <= seq <= self.seq and (seq - 1) % CAPACITY == slot
                        and row.second == self.times[slot] and row.app == APPS[self.apps[slot]])
                yield row

    def graph(self, app, minutes, width):
        self.trim()
        end = max(self.latest, int(time.time()))
        since = end - minutes * 60 + 1
        gaps = {t for t, a in zip(self.times, self.apps) if not a and t >= since}
        top = Counter()
        snapshot = end, self.rows(since, app), self.rotated
        data = activity.series(snapshot, app, minutes, min(width, 160), gaps=gaps, top=top, limit=500)
        return end, data, top

    def size(self):
        return os.fstat(self.file.fileno()).st_size

    def close(self):
        try:
            os.fsync(self.file.fileno())
        finally:
            self.file.close()
