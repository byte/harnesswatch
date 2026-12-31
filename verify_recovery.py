"""Exercise real macOS report and collector failures in disposable CLI sessions."""
import json
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile

import engine
import eventsource
import harnesswatch


def child(fault, path):
    if fault == "write":
        # Limit files created by this test process only. Leave stdout on a pipe.
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
    else:
        original = engine.stream

        def interrupted(process, seconds, stopping):
            for row in original(process, seconds, stopping):
                yield row
                if row["kind"] == "pulse":
                    # The actual child of this invocation, after a real heartbeat.
                    process.terminate()
                    process.wait(timeout=5)

        engine.stream = interrupted
    sys.argv = ["harnesswatch.py", "--network-only", "--seconds", "5", "--save", path]
    return harnesswatch.main()


def verify(fault, path):
    result = subprocess.run([sys.executable, "-B", __file__, fault, str(path)],
                            capture_output=True, timeout=30)
    output = result.stdout
    if (result.returncode != 1 or b"LIVE events" not in output or result.stderr
            or b"Falling back" in output or path.name.encode() in output):
        raise RuntimeError("Expected a live session and a clean unsuccessful exit")
    warning = b"Report incomplete" if fault == "write" else b"event provider exited"
    if output.count(warning) != 1 or b"observed flows" not in output.partition(warning)[2]:
        raise RuntimeError("Missing warning or subsequent totals")
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    if not rows or any(r["event_id"] != i or r["journal"] != "row"
                       for i, r in enumerate(rows, 1)):
        raise RuntimeError("Damaged prefix or misleading completion marker")
    if fault == "collector":
        snapshots = [r for r in rows if "coverage" in r]
        if (snapshots[-1]["coverage"]["collector"]["status"] != "unavailable"
                or rows[-1]["capabilities"] != "events-" + str(snapshots[-1]["event_id"])):
            raise RuntimeError("Interrupted monitor still claims a healthy collector")
    for flag in ([], ["--pin", str(path) + ".pin"], ["--share", str(path) + ".share"]):
        review = subprocess.run([sys.executable, "-B", harnesswatch.__file__,
                                 "--review", str(path), *flag], capture_output=True, timeout=10)
        if (review.returncode != int(bool(flag)) or
                b"ncomplete session" not in (review.stdout + review.stderr)):
            raise RuntimeError("Expected preview only")
    print(f"{fault} failure | warning and totals | {len(rows)} complete rows | preview only")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("write", "collector"):
        sys.exit(child(*sys.argv[1:]))
    if not eventsource.usable(eventsource.artifact()):
        sys.exit("Run ./harnesswatch.py --prepare first.")
    with tempfile.TemporaryDirectory() as directory:
        for scenario in ("write", "collector"):
            verify(scenario, Path(directory) / ("PRIVATE-CANARY-" + scenario))
