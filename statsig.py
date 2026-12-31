"""Return only allowlisted Statsig aggregates from a consistent read transaction."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys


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


def read(path, previous):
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
    profile = '(version 1)(allow default)(deny file-write* (subpath "/"))(deny network*)'
    result = subprocess.run(
        ["/usr/bin/sandbox-exec", "-p", profile, sys.executable, "-IBS",
         str(Path(__file__).resolve()), str(path), str(previous or 0)],
        capture_output=True, check=True, timeout=10)
    return json.loads(result.stdout)


if __name__ == "__main__":
    print(json.dumps(aggregate(Path(sys.argv[1]), int(sys.argv[2]))))
