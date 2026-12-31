"""Real macOS CLI baseline checks using a disposable client and receiver."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import plistlib
import socket
import subprocess
import sys
import tempfile

import harnesswatch
import reports
from verify_display import CLIENT


CLI = [sys.executable, "-B", harnesswatch.__file__]


def build(executable, byte):
    executable.parent.mkdir(parents=True, exist_ok=True)
    source = CLIENT.replace('"H"', f'"{byte}"')
    subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", executable],
                   input=source.encode(), capture_output=True, check=True, timeout=30)


def listener(stack):
    sock = stack.enter_context(socket.socket())
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    sock.settimeout(5)
    return sock


def run(folder, selective=False, desktop=False):
    contents = folder / "Probe.app/Contents"
    executable = contents / "MacOS/amp"
    build(executable, "H")
    expires = datetime.now(timezone.utc) + timedelta(hours=1)
    baseline = folder / "reference"
    context = folder / "labels"
    with ExitStack() as stack:
        first, second = listener(stack), listener(stack)

        def sample(name, expected, receiver=first, version="1", byte="H", pin=baseline, **labels):
            # The annotation is test input only. No name lookups or connections
            # outside the local listener are made by the test.
            port = receiver.getsockname()[1]
            address = dict(app="Amp", ip="127.0.0.1", protocol="tcp4", port=port)
            annotation = dict(host="one.example", operator="Example", purpose="test",
                              expires=expires.isoformat(), **address)
            annotation.update(labels)
            context.write_text(json.dumps(annotation) + "\n")
            (contents / "Info.plist").write_bytes(plistlib.dumps(
                {"CFBundleShortVersionString": version}))
            report = folder / name
            cmd = CLI + ["--backend", "events", "--network-only", "--seconds", "3",
                         "--include-local", "--context", context, "--save", report]
            if pin.exists():
                cmd.extend(["--baseline", pin])
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as watch:
                if not any(b" LIVE events |" in line for line in watch.stdout):
                    raise RuntimeError("collector unavailable")
                with subprocess.Popen([executable], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE) as client:
                    try:
                        client.stdin.write(f"{port}\n".encode())
                        client.stdin.flush()
                        with receiver.accept()[0] as conn:
                            conn.settimeout(3)
                            if conn.recv(1) != byte.encode():
                                raise RuntimeError("receiver mismatch")
                        console, _ = watch.communicate(timeout=15)
                    finally:
                        client.stdin.close()
                    if watch.returncode or client.wait(timeout=5):
                        raise RuntimeError("watch or client failed")
            if name == "snooze":
                assert b"Receiver check" in console and b"snoozed through" in console
                assert b"Receiver check" not in report.read_bytes()
            rows = [r for r in reports.read(report) if r["event"] == "FIRST" and
                    all(r.get(k) == v for k, v in address.items())]
            if len(rows) != 1 or rows[0].get("changes", []) != expected:
                raise RuntimeError(f"{name} comparison failed")
            if rows[0]["subject"]["version"] != version or not rows[0]["subject"]["image"]:
                raise RuntimeError("missing test executable metadata")
            transition = rows[0].get("version_context")
            if version == "2":
                if (not transition or transition.get("previous") != "1" or transition.get("current") != "2"
                        or (receiver == second and "destination" not in transition["categories"])):
                    raise RuntimeError("missing version comparison")
                review = subprocess.run(CLI + ["--review", report], check=True, capture_output=True,
                                        timeout=10, text=True)
                if "Amp Version transition 1 → 2" not in review.stdout:
                    raise RuntimeError("missing version summary")
            elif transition and transition["state"] == "Version transition":
                raise RuntimeError("unexpected transition")
            print(name, expected or "no change")
            return report

        original = sample("original", [])
        subprocess.run(CLI + ["--review", original, "--pin", baseline],
                       check=True, capture_output=True, timeout=10)
        prior = baseline.read_bytes()
        if not selective:
            sample("repeat", [])
        changed = sample("version", ["version changed"], version="2")
        revised = folder / "revised"
        compare = CLI + ["--review", changed, "--baseline"]
        preview = subprocess.run([*compare, baseline], check=True, capture_output=True, timeout=10, text=True)
        address = f"Amp tcp4 127.0.0.1 port {first.getsockname()[1]} | version changed"
        token, = [line.split()[1] for line in preview.stdout.splitlines()
                  if line.startswith("Change ") and address in line and "replace one variant" in line]
        subprocess.run([*compare, baseline, "--accept-change", token, "--pin", revised],
                       check=True, capture_output=True, timeout=10)
        preview = subprocess.run([*compare, revised], check=True, capture_output=True, timeout=10, text=True)
        if any(line.startswith("Change ") and address in line for line in preview.stdout.splitlines()):
            raise RuntimeError("selected version still differs")
        old = [r for r in reports.read(baseline) if r["event"] == "PIN"]
        new = [r for r in reports.read(revised) if r["event"] == "PIN"]
        differences = [(a, b) for a, b in zip(old, new) if a != b]
        if (len(old) != len(new) or len(differences) != 1 or differences[0][0]["version"] != "1"
                or differences[0][1]["version"] != "2" or differences[0][1]["app"] != "Amp"
                or baseline.read_bytes() != prior or revised.stat().st_mode & 0o777 != 0o400):
            raise RuntimeError("unexpected pin changes")
        print("Selected version accepted, all other variants and original pin unchanged")
        if desktop:
            from verify_pin_window import exercise
            quiet = exercise(folder, changed, baseline, revised, first.getsockname()[1])
            sample("snooze", ["version changed"], version="2", pin=quiet)
        if selective:
            return
        sample("version-port", ["new port"], version="2", receiver=second)
        sample("host", ["host changed"], host="two.example")
        sample("operator", ["operator changed"], operator="Other")
        sample("purpose", ["purpose changed"], purpose="sync")
        sample("port", ["new port"], receiver=second)
        sample("rollback", [])
        build(executable, "I")
        sample("image", ["image changed"], byte="I")
        if baseline.read_bytes() != prior or baseline.stat().st_mode & 0o777 != 0o400:
            raise RuntimeError("baseline modified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--selective", action="store_true", help="only run the two watches needed for selective pinning")
    parser.add_argument("--desktop", action="store_true", help="also verify desktop selection on the same reports")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        run(Path(temporary), args.selective, args.desktop)
