"""Build and supervise a one-session, unprivileged macOS socket event source."""
from contextlib import contextmanager
import hashlib
import json
import stat
import os
from pathlib import Path
import queue
import select
import threading
import subprocess
import sys
import tempfile
import time


class Unavailable(RuntimeError):
    pass


BUILD_FLAGS = ("-O2", "-fobjc-arc", "-framework", "Foundation")


def artifact():
    source = Path(__file__).resolve().with_name("native.m")
    recipe = "\0".join((os.uname().machine, *BUILD_FLAGS)).encode()
    identity = hashlib.sha256(source.read_bytes() + recipe).hexdigest()[:24]
    return source.parent / ".build" / ("events-" + identity)


def usable(binary):
    try:
        folder = binary.parent.lstat()
        info = binary.lstat()
    except FileNotFoundError:
        return False
    return (stat.S_ISDIR(folder.st_mode) and stat.S_ISREG(info.st_mode)
            and folder.st_uid == info.st_uid == os.getuid()
            and not (folder.st_mode & 0o077 or info.st_mode & 0o077)
            and bool(info.st_mode & stat.S_IXUSR))


def build(binary):
    try:
        subprocess.run(["/usr/bin/xcode-select", "-p"], capture_output=True,
                       check=True, timeout=5)
        subprocess.run(["/usr/bin/clang", *BUILD_FLAGS,
                        str(Path(__file__).resolve().with_name("native.m")), "-o", str(binary)],
                       capture_output=True, check=True, timeout=60)
        binary.chmod(0o500)
    except subprocess.TimeoutExpired as exc:
        raise Unavailable("native build timed out, retry --prepare when load falls") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise Unavailable("native build failed, check Apple command line tools") from exc


def prepare():
    if sys.platform != "darwin":
        raise Unavailable("macOS event provider unavailable")
    binary = artifact()
    if usable(binary):
        return
    binary.parent.mkdir(mode=0o700, exist_ok=True)
    info = binary.parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077):
        raise Unavailable("use a private, owner-only .build directory")
    with tempfile.TemporaryDirectory(dir=binary.parent) as tmp:
        built = Path(tmp) / "events"
        build(built)
        os.link(built, binary)
    if not usable(binary):
        raise Unavailable("prepared helper failed permission checks")


@contextmanager
def helper(test=False, tools=None):
    if sys.platform != "darwin":
        raise Unavailable("macOS event provider unavailable")
    with tempfile.TemporaryDirectory(prefix="harnesswatch-") as tmp:
        binary = artifact()
        if not usable(binary):
            binary = Path(tmp) / "events"
            build(binary)
        try:
            args = [binary] + (["--loopback-test"] if test else [])
            # The CLI coordinates Ctrl+C and drains the pipe before terminating us.
            if tools:
                args.append("--tools")
            proc = subprocess.Popen(args, stdin=subprocess.PIPE if tools else subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    start_new_session=True)
        except OSError as exc:
            raise Unavailable("could not execute the native helper") from exc
        try:
            if tools:
                with proc.stdin:
                    proc.stdin.write(json.dumps(tools).encode("ascii"))
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            proc.stdout.close()


@contextmanager
def buffered(events, capacity=4096, timeout=None):
    """Drain the native pipe independently of terminal, report and scan I/O."""
    pending = queue.Queue(maxsize=capacity)
    stopping = threading.Event()
    error = []

    def offer(item):
        while not stopping.is_set():
            try:
                pending.put(item, timeout=0.1)
                return
            except queue.Full:
                # Apply backpressure at the limit. Any actual pipe loss
                # remains visible through the producer sequence numbers.
                continue

    def drain():
        try:
            for item in events:
                if stopping.is_set():
                    break
                offer((time.monotonic(), item))
        except Exception as exc:
            error.append(exc)
        finally:
            offer(None)

    def consume():
        slow = False
        while True:
            try:
                value = pending.get(timeout=timeout)
            except queue.Empty:
                raise Unavailable("Event reader heartbeat stopped") from None
            if value is None:
                if error:
                    raise error[0]
                return
            received, item = value
            lag = time.monotonic() - received
            if lag >= 0.5 and not slow:
                slow = True
                yield dict(kind="lag", seconds=lag, pending=pending.qsize())
            elif slow and lag < 0.1:
                slow = False
                yield dict(kind="caught_up", seconds=lag, pending=pending.qsize())
            yield item

    thread = threading.Thread(target=drain, name="event-pipe", daemon=True)
    thread.start()
    try:
        yield consume()
    finally:
        stopping.set()
        thread.join(timeout=1)


def stream(proc, seconds=0, stopping=None):
    refresh_after = deadline = None
    pending = b""
    sequence = 0
    last = time.monotonic()
    stop = None
    delayed_since = None
    last_at = drain_until = None

    def late_heartbeat(now, queued=0):
        nonlocal delayed_since
        # A pause can start inside select/read, after the watchdog check.
        # At startup the oldest queued pulse may even predate the reader.
        since = min(last, now - queued)
        if delayed_since is None and now - since > 5:
            delayed_since = since
            return dict(kind="gap", reason="late native heartbeat", count=1,
                        last_heartbeat=last_at, heartbeat_age_ms=round((now - since) * 1000))
        return None

    armed = False
    while True:
        current = time.monotonic()
        if deadline is not None:
            if current >= deadline:
                raise Unavailable("final counter refresh timed out, coverage incomplete")
        elif (stop and current >= stop) or (armed and stopping and stopping()):
            if stopping is None:
                return  # Direct probes have their own observation windows.
            # Completion time alone could be from a refresh already in flight.
            refresh_after = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
            deadline = current + 4
        notice = late_heartbeat(current)
        if notice:
            yield notice
        if current - last > (30 if armed else 15):
            # A descheduled reader can wake up past the watchdog with a
            # full pipe. Drain only immediately readable data, for at most
            # four extra seconds, without waiting on a dead provider.
            if drain_until is None:
                drain_until = current + 4
            if current >= drain_until or not select.select([proc.stdout], [], [], 0)[0]:
                raise Unavailable("event heartbeat did not recover")
        elif not select.select([proc.stdout], [], [], 0.25)[0]:
            continue
        chunk = os.read(proc.stdout.fileno(), 65536)
        received_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        if not chunk:
            raise Unavailable("event provider exited, check permissions and OS compatibility")
        lines = (pending + chunk).split(b"\n")
        pending = lines.pop()
        if len(pending) > 4096:
            raise Unavailable("event frame exceeds limit")
        for line in lines:
            try:
                item = json.loads(line)
                if "callbackNs" in item:
                    if type(item["callbackNs"]) is not int or not 0 < item["callbackNs"] <= received_ns:
                        raise ValueError("invalid callback clock")
                    item["pipeNs"] = received_ns
                seq = item["seq"]
                if seq != sequence + 1:
                    yield dict(kind="gap", reason="sequence", count=max(1, seq - sequence - 1))
                sequence = seq
                if item["kind"] == "pulse":
                    if not item["sources"]:
                        raise Unavailable("no observable kernel socket sources")
                    arrival = time.monotonic()
                    queued_ns = received_ns - item.get("callbackNs", received_ns)
                    notice = late_heartbeat(arrival, queued_ns / 1e9)
                    if notice:
                        yield notice
                    if queued_ns > 5_000_000_000:
                        # Preserve the diagnostic counters. An old pulse
                        # cannot demonstrate that the provider recovered.
                        yield dict(item, kind="stale_pulse")
                        continue
                    drain_until = None
                    if delayed_since is not None:
                        yield dict(kind="resumed", at=item["at"], last_heartbeat=last_at,
                                   heartbeat_age_ms=round((arrival - delayed_since) * 1000))
                        delayed_since = None
                    last, last_at = arrival, item.get("at")
                    armed = True
                    if seconds and not stop:
                        stop = last + seconds
                yield item
                if (refresh_after is not None and item["kind"] == "pulse"
                        and item["refreshBeganNs"] >= refresh_after):
                    return
            except (KeyError, TypeError, ValueError) as exc:
                raise Unavailable("invalid native event frame") from exc
