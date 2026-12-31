"""Build and supervise a one-session, unprivileged macOS socket event source."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time


class Unavailable(RuntimeError):
    pass


@contextmanager
def helper(test=False):
    if sys.platform != "darwin":
        raise Unavailable("macOS event provider unavailable")
    with tempfile.TemporaryDirectory(prefix="harnesswatch-") as tmp:
        binary = str(Path(tmp) / "events")
        try:
            subprocess.run(["/usr/bin/xcode-select", "-p"], capture_output=True,
                           check=True, timeout=3)
            subprocess.run(["/usr/bin/clang", "-fobjc-arc", "-framework", "Foundation",
                            str(Path(__file__).with_name("native.m")), "-o", binary],
                           capture_output=True, check=True, timeout=25)
            args = [binary] + (["--loopback-test"] if test else [])
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Unavailable("native build failed, check Apple command line tools") from exc
        try:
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


def stream(proc, seconds=0):
    pending = b""
    sequence = 0
    last = time.monotonic()
    stop = None
    while True:
        current = time.monotonic()
        if stop and current >= stop:
            return
        if current - last > 5:
            raise Unavailable("event heartbeat lost for five seconds")
        if not select.select([proc.stdout], [], [], 0.25)[0]:
            continue
        chunk = os.read(proc.stdout.fileno(), 65536)
        if not chunk:
            raise Unavailable("event provider exited, check permissions and OS compatibility")
        lines = (pending + chunk).split(b"\n")
        pending = lines.pop()
        if len(pending) > 4096:
            raise Unavailable("event frame exceeds limit")
        for line in lines:
            try:
                item = json.loads(line)
                seq = item["seq"]
                if seq != sequence + 1:
                    yield dict(kind="gap", reason="sequence", count=max(1, seq - sequence - 1))
                sequence = seq
                if item["kind"] == "pulse":
                    if not item["sources"]:
                        raise Unavailable("no observable kernel socket sources")
                    last = time.monotonic()
                    if seconds and not stop:
                        stop = last + seconds
                yield item
            except (KeyError, TypeError, ValueError) as exc:
                raise Unavailable("invalid native event frame") from exc
