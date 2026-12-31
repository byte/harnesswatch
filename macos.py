"""Read-only macOS process lifetimes and a line-buffered nettop feed."""
import collections
import ctypes
import errno
import os
import pty
import select
import subprocess
import threading
import time
import tty
from typing import NamedTuple


class Owner(NamedTuple):
    app: str
    start: float
    component: str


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
    for pid in pids:
        if pid <= 0 or lib.proc_pidpath(pid, path, len(path)) <= 0:
            continue
        exe = os.fsdecode(path.value)
        app = classify(exe)
        if not app:
            continue
        if lib.proc_pidinfo(pid, 3, ctypes.c_uint64(0), info, ctypes.sizeof(info)) != 136:
            continue
        start = info[-2] + info[-1] / 1e6
        if start <= 0 or start > time.time():
            continue
        before = path.value
        if lib.proc_pidpath(pid, path, len(path)) <= 0 or path.value != before:
            continue
        role = "CLI candidate"
        if ".app/Contents/" in exe:
            role = "bundle component"
        if "/ChatGPT.app/Contents/" in exe:
            role = "Codex helper" if "codex" in exe.lower() else "shared ChatGPT host"
        result[pid] = Owner(app, start, role)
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

    def run(self, stop):
        last = None
        while not stop.is_set():
            when = time.time()
            try:
                frame = processes(self.classify)
            except (OSError, AttributeError):
                if not self.failed:
                    self.send("GAP", "Monitor", "Process snapshot unavailable, retrying")
                self.failed = True
            else:
                with self.lock:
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
