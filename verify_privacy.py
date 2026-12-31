"""macOS-only outbound isolation checks. Report aggregates, never raw CLI output."""
import errno
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


PROFILE = "(version 1)(allow default)(deny network-outbound (remote ip))"
SANDBOX = ["/usr/bin/sandbox-exec", "-p", PROFILE]
PYTHON = [sys.executable, "-B"]


def audited_cli():
    attempts = []

    def refuse_socket(event, args):
        if event.startswith("socket."):
            attempts.append(event)
            raise PermissionError("socket event in audited process")

    sys.addaudithook(refuse_socket)
    try:
        socket.getaddrinfo("127.0.0.1", 0, flags=socket.AI_NUMERICHOST)
    except PermissionError:
        pass
    if attempts != ["socket.getaddrinfo"]:
        return 89
    attempts.clear()
    import harnesswatch
    sys.argv = [harnesswatch.__file__, *sys.argv[2:]]
    result = harnesswatch.main()
    if attempts:
        return 90
    return result


def check_controls():
    # Never generate traffic outside the local machine, even if the profile
    # fails. Include unconnected UDP, which need not call connect().
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(family, kind) as target:
                target.bind((host, 0))
                if kind == socket.SOCK_STREAM:
                    target.listen()
                address = target.getsockname()
                for method in (["connect"] if kind == socket.SOCK_STREAM else ["connect", "sendto"]):
                    code = ("import socket,sys\n"
                            f"s=socket.socket({int(family)}, {int(kind)})\n"
                            f"try: s.{method}(" + ("b'X'," if method == "sendto" else "")
                            + f"{address!r})\nexcept OSError as e: sys.exit(e.errno+10)\n")
                    control = subprocess.run(SANDBOX + PYTHON + ["-c", code],
                                             capture_output=True, timeout=5)
                    if control.returncode not in (errno.EPERM + 10, errno.EACCES + 10):
                        raise RuntimeError("outbound denial control failed")
    print("Loopback controls denied | TCP, UDP connect and UDP sendto | IPv4 and IPv6")


def check(folder):
    def invoke(*args, expected=0, isolated=True):
        cmd = (SANDBOX if isolated else []) + PYTHON + [__file__, "--audited", *args]
        result = subprocess.run(cmd, capture_output=True, timeout=90)
        if result.returncode != expected or b"CANARY" in result.stdout + result.stderr:
            raise RuntimeError(f"unexpected result for {args[0]} (exit {result.returncode})")
        return result.stdout

    private, counts, pin = (folder / name for name in ("private", "counts", "pin"))
    live = invoke("--backend", "events", "--network-only", "--verbose", "--seconds", "6", "--save", private)
    if b"LIVE events" not in live or not live.count(b" FIRST "):
        raise RuntimeError("no independent live activity to evaluate")
    invoke("--review", private, "--pin", pin)
    invoke("--review", private, "--share", counts)
    aggregate = json.loads(counts.read_bytes())
    if (set(aggregate) != {"schema", "counts"} or aggregate["counts"]["FIRST"] != live.count(b" FIRST ")
            or any(path.stat().st_mode & 0o777 != mode for path, mode in
                   ((private, 0o600), (pin, 0o400), (counts, 0o600)))):
        raise RuntimeError("private output or export failed")
    damaged = folder / "CANARY"
    damaged.write_text('["Authorization: CANARY", "?value=CANARY"]\n')
    invoke("--replay", damaged, expected=1)
    invoke("--review", private, "--share", counts, expected=1)
    print("IP-restricted CLI | live first sightings", aggregate["counts"]["FIRST"],
          "| pin, share, overwrite refusal and malformed replay checked")

    # On macOS the SQLite worker needs a separate sandbox. Do not nest it
    # inside the IP test profile. The Python audit hook remains active.
    scan = invoke("--scan", "--fields", isolated=False)
    print("Audited CLI scan | history events", scan.count(b" HISTORY "),
          "| coverage notices", scan.count(b" GAP "))
    if b"Scan complete" not in scan or b"Statsig database unavailable" in scan:
        return 2
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--audited"]:
        raise SystemExit(audited_cli())
    check_controls()
    with tempfile.TemporaryDirectory() as tmp:
        raise SystemExit(check(Path(tmp)))
