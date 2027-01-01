"""Read-only macOS process lifetimes and a line-buffered nettop feed."""
import collections
import ctypes
import errno
import hashlib
import os
import select
import struct
import subprocess
import threading
import time
import uuid
from typing import NamedTuple, Optional


# Darwin <sys/attr.h>. Request the returned mask, filename, type, modification
# timestamp, inode and data length. getattrlistbulk packs attributes in bit
# order at four-byte alignment and aligns each record to eight bytes.
_CACHE_COMMON = 0x80000000 | 1 | 8 | 0x400 | 0x02000000
_DATA_LENGTH = 0x200
_CACHE_REQUEST = struct.pack("=HH5I", 5, 0, _CACHE_COMMON, 0, 0, _DATA_LENGTH, 0)
_CACHE_ENTRY = struct.Struct("=6IiIIqqQq")


def _entries(buf, count):
    pos = 0
    for _ in range(count):
        if pos + _CACHE_ENTRY.size > len(buf):
            raise ValueError("truncated directory entry")
        size, common, _, _, attrs, _, offset, length, kind, sec, ns, ino, data_size = (
            _CACHE_ENTRY.unpack_from(buf, pos))
        end = pos + size
        if (size < _CACHE_ENTRY.size or size % 8 or end > len(buf)
                or not common & 8):
            raise ValueError("unknown directory format")
        if kind == 1:  # VREG, never follow a symlink
            start = pos + 24 + offset  # relative to the attrreference
            if (common & _CACHE_COMMON != _CACHE_COMMON or not attrs & _DATA_LENGTH
                    or start < pos + _CACHE_ENTRY.size or length < 2 or start + length > end):
                raise ValueError("incomplete directory attributes")
            name = buf[start:start + length]
            if name[-1:] != b"\0" or b"\0" in name[:-1] or b"/" in name:
                raise ValueError("invalid directory name")
            if name.endswith(b"_0\0"):
                yield os.fsdecode(name[:-1]), (sec * 1_000_000_000 + ns, data_size, ino)
        pos = end


def cache_index(fd, chunks=None, previous=None):
    """Reuse a fully checked index only after matching every metadata batch."""
    # FSOPT_PACK_INVAL_ATTRS fixes offsets even for non-regular entries.
    bulk = ctypes.CDLL(None, use_errno=True).getattrlistbulk
    bulk.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64]
    bulk.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(65536)
    # Hash each complete metadata buffer, including the entry count in the
    # key. Unused padding can cause a harmless reparse. Never skip enumeration
    # based on directory mtime, which misses in-place writes.
    decoded = {}
    # A full chunk cache may have an uncached tail. Only reuse an index
    # if the entire sequence, including the end of the directory, agrees.
    limit = 64
    reuse = previous is not None and chunks is not None and 0 < len(chunks) < limit
    expected = iter(chunks) if reuse else None
    result = {}
    while True:
        count = bulk(fd, _CACHE_REQUEST, buf, len(buf), 8)
        if count < 0:
            raise OSError(ctypes.get_errno(), "directory attributes unavailable")
        key = (count, hashlib.sha256(buf).digest()) if count and chunks is not None and len(decoded) < limit else None
        if reuse and key != next(expected, None):
            for entries in decoded.values():
                result.update(entries)
            reuse = False
        if not count:
            if reuse:
                return previous
            if chunks is not None:
                chunks.clear()
                chunks.update(decoded)
            return result
        if key is None:
            result.update(_entries(buf, count))
            continue
        entries = chunks.get(key)
        if entries is None:
            entries = dict(_entries(buf, count))
        decoded[key] = entries
        if not reuse:
            result.update(entries)


CODEX_HELPERS = ("codex", "Codex", "codex-code-mode-host",
                 "Codex (Aperitif)", "Codex (Aperitif Renderer)")


class Owner(NamedTuple):
    app: str
    start: float
    component: str
    function: Optional[str] = None
    identity: Optional[tuple] = None


def process_identity(lib, pid):
    # PROC_PIDUNIQIDENTIFIERINFO. A zero UUID conveys no image evidence.
    # Older systems can still fall back to the checked path and start time.
    info = (ctypes.c_uint64 * 7)()
    size = ctypes.sizeof(info)
    if lib.proc_pidinfo(pid, 17, ctypes.c_uint64(0), info, size) != size or not info[2]:
        return None
    image = uuid.UUID(bytes=bytes(info)[:16])
    return info[2], str(image).upper() if image.int else None


def processes(classify, only=None):
    # Read executable paths directly from libproc. Only retain matching apps.
    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    if only is None:
        buffer = (ctypes.c_int * 32768)()
        count = lib.proc_listallpids(buffer, ctypes.sizeof(buffer))
        if count <= 0 or count >= len(buffer):
            raise OSError("incomplete process list")
        pids = buffer[:count]
    else:
        pids = (only,)
    path = ctypes.create_string_buffer(4096)
    # Darwin sys/proc_info.h, PROC_PIDTBSDINFO (3). Last two uint64s
    # are the start time in seconds and microseconds. Reject a changed ABI.
    info = (ctypes.c_uint64 * 17)()
    result = {}
    uid = os.getuid()

    def read_start(pid):
        if lib.proc_pidinfo(pid, 3, ctypes.c_uint64(0), info, ctypes.sizeof(info)) != 136:
            return None
        # proc_bsdinfo contains PID followed by PPID and effective/real IDs.
        actual, _, effective, _, real = struct.unpack_from("=5I", info, 12)
        if actual != pid or effective != uid or real != uid:
            return None
        return info[-2] + info[-1] / 1e6

    for pid in pids:
        if pid <= 0 or lib.proc_pidpath(pid, path, len(path)) <= 0:
            continue
        exe = os.fsdecode(path.value)
        app = classify(exe)
        if not app:
            continue
        start = read_start(pid)
        if start is None or start <= 0 or start > time.time():
            continue
        before = path.value
        identity = process_identity(lib, pid)
        if (lib.proc_pidpath(pid, path, len(path)) <= 0 or path.value != before
                or read_start(pid) != start or process_identity(lib, pid) != identity):
            continue
        role = "language server candidate" if exe.endswith("/language_server") else "CLI candidate"
        function = None
        if ".app/Contents/" in exe:
            role = "bundle component"
            if app == "Antigravity" and exe.endswith("/Antigravity.app/Contents/Resources/bin/language_server"):
                function = "Language server"
            if app == "Codex" and exe.endswith("/Codex Computer Use.app/Contents/MacOS/SkyComputerUseService"):
                function = "Computer use helper"
        if "/ChatGPT.app/Contents/" in exe:
            role = "Codex helper" if os.path.basename(exe) in CODEX_HELPERS else "shared ChatGPT host"
        result[pid] = Owner(app, start, role, function, identity)
    return result


class Lifetimes:
    """Keep only recent, relevant process identities, never ps arguments."""
    def __init__(self, classify, send):
        self.classify = classify
        self.send = send
        self.frames = collections.deque(maxlen=24)
        self.lock = threading.Condition()
        self.failed = False
        self.deadline = 0.0
        self.generation = 0

    def reset(self):
        with self.lock:
            self.generation += 1
            self.frames.clear()

    def run(self, stop):
        last = None
        while not stop.is_set():
            with self.lock:
                generation = self.generation
            when = time.time()
            try:
                frame = processes(self.classify)
            except (OSError, AttributeError):
                if not self.failed:
                    self.send("GAP", "Monitor", "Process snapshot unavailable, retrying")
                self.failed = True
            else:
                with self.lock:
                    if self.generation != generation:
                        continue
                    self.frames.append((when, frame))
                    self.lock.notify_all()
                if self.failed:
                    self.send("RECOVER", "Monitor", "Process snapshots resumed")
                self.failed = False
                apps = sorted({owner.app for owner in frame.values()})
                if apps != last:
                    self.send("STATUS", "Monitor", "Path matches: " + (", ".join(apps) or "none"))
                    last = apps
            stop.wait(0.5)

    def begin_sample(self):
        # Share one wait budget across the batch. Some process timestamps
        # follow the header, so wait for a covering frame only on demand.
        self.deadline = time.monotonic() + 0.15

    def lookup(self, pid, sampled, candidate=False):
        with self.lock:
            if not self.frames or self.frames[-1][0] < sampled:
                self.lock.wait_for(lambda: self.frames and self.frames[-1][0] >= sampled,
                                   max(0, self.deadline - time.monotonic()))
            # A snapshot after the source time can establish that an exited
            # process was alive then. Never extrapolate a retired PID forward.
            for when, frame in self.frames:
                if when >= sampled:
                    owner = frame.get(pid)
                    return owner if owner and owner.start <= sampled else None
            known = bool(self.frames and pid in self.frames[-1][1])
        # Busy machines can lag a full process sweep. Re-read just this PID.
        # The display label permits a lookup but never establishes an owner.
        if (candidate or known) and sampled <= time.time():
            try:
                owner = processes(self.classify, only=pid).get(pid)
            except (OSError, AttributeError):
                return None
            if owner and owner.start <= sampled:
                return owner
        return None


def feed(seconds, heartbeat):
    # Portable parser tests import this module without Unix terminal support.
    import pty
    import tty
    # A terminal forces line buffering even on a nearly idle machine.
    master, slave = pty.openpty()
    proc = None
    try:
        tty.setraw(slave)
        proc = subprocess.Popen(["/usr/bin/nettop", "-n", "-L", str(seconds),
                                 "-s", "1", "-J", "time,state,bytes_in,bytes_out"],
                                stdout=slave)
        os.close(slave)
        slave = None
        pending = b""
        while True:
            heartbeat()
            if not select.select([master], [], [], 0.5)[0]:
                continue
            try:
                chunk = os.read(master, 65536)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                break
            lines = (pending + chunk).split(b"\n")
            pending = lines.pop()
            if len(pending) > 1048576:
                raise ValueError("oversized nettop row")
            for line in lines:
                yield line.decode("utf-8", "replace")
        if pending or proc.wait(timeout=2) or not seconds:
            raise ValueError("nettop stopped unexpectedly")
    finally:
        if slave is not None:
            os.close(slave)
        os.close(master)
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
