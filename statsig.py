"""Return only allowlisted Statsig aggregates from a consistent read transaction."""
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
import threading
import time


def aggregate(path, previous):
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.25)
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        top = db.execute("SELECT coalesce(max(id),0) FROM logs").fetchone()[0]
        start = previous if previous is not None and previous <= top else 0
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
        return top, list(rows)
    finally:
        db.close()


PROFILE = '(version 1)(allow default)(deny file-write* (subpath "/"))(deny network*)'


class Worker:
    """One restricted process per watch. Each query opens and closes its own DB."""

    def __init__(self):
        self.proc = None
        self.path = None
        self.lock = threading.Lock()
        self.stopping = False

    def close(self):
        with self.lock:
            self.stopping = True
            self._discard()

    def _discard(self):
        proc, self.proc = self.proc, None
        if proc is None:
            return
        proc.stdin.close()
        try:
            proc.wait(timeout=0.25)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        finally:
            proc.stdout.close()

    def query(self, path, previous):
        with self.lock:
            if self.stopping:
                raise OSError("database reader stopped")
            if self.path != path or self.proc is None or self.proc.poll() is not None:
                self._discard()
                self.path = path
                self.proc = subprocess.Popen(
                    ["/usr/bin/sandbox-exec", "-p", PROFILE, sys.executable, "-IBS",
                     str(Path(__file__).resolve()), str(path), "--worker"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    bufsize=0)
            proc = self.proc
        try:
            proc.stdin.write(f"{int(previous or 0)}\n".encode("ascii"))
            deadline = time.monotonic() + 10
            reply = bytearray()
            while not reply.endswith(b"\n"):
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
                    raise TimeoutError("database reader stalled")
                part = os.read(proc.stdout.fileno(), 4096)
                if not part or len(reply) + len(part) > 4096:
                    raise ValueError("invalid database reader response")
                reply.extend(part)
            return json.loads(reply)
        except (OSError, ValueError):
            with self.lock:
                if self.proc is proc:
                    self._discard()
            raise


def read(path, previous, worker=None):
    # Read-only SQLite can still create or update auxiliary files in WAL mode.
    # An OS write denial covers check/open races and shared-memory writes.
    with path.open("rb") as src:
        header = src.read(20)
    if header[18:20] == b"\x01\x01":
        return aggregate(path, previous)
    if header[18:20] != b"\x02\x02":
        raise ValueError("unknown SQLite format")
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(path) + suffix)
        if not sidecar.is_file() or sidecar.is_symlink():
            raise ValueError("missing WAL sidecar")
    if worker is not None:
        return worker.query(path, previous)
    one_shot = Worker()
    try:
        return one_shot.query(path, previous)
    finally:
        one_shot.close()


if __name__ == "__main__":
    path = Path(sys.argv[1])
    if sys.argv[2] == "--worker":
        # Only a numeric cursor crosses stdin. EOF closes the worker on
        # parent exit. No persistent SQLite connection or read lock.
        while line := sys.stdin.buffer.readline(32):
            if not line.endswith(b"\n") or not line.strip().isdigit():
                raise SystemExit(2)
            print(json.dumps(aggregate(path, int(line))), flush=True)
    else:
        print(json.dumps(aggregate(path, int(sys.argv[2]))))
