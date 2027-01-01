"""Disposable Windows check. Only --apply authorizes temporary loopback WFP filters."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


BUILD = Path(__file__).resolve().parent / ".build"
GUARD = BUILD / "windowsguard.exe"
PROBE = BUILD / "windowsguard-probe.exe"
WSAEACCES = 10013


def preview(client):
    args = [client, "127.0.0.1", "443", "10"]
    result = subprocess.run([GUARD, *args], capture_output=True, text=True, timeout=10)
    if result.returncode or "PREVIEW only" not in result.stdout or str(client) not in result.stdout:
        raise RuntimeError(f"preview failed: {result}")

    runtime = client.with_name("node.exe")
    shutil.copyfile(PROBE, runtime)
    invalid = client.with_name("claude.exe")
    invalid.write_bytes(b"not a program")
    alias = client.with_name("amp.exe")
    shutil.copyfile(PROBE, alias)
    os.link(alias, alias.with_suffix(".alias"))
    for index, bad in [
        (0, [runtime, invalid, alias, client.name, client.with_name("codex.exe"),
             str(client.parent) + r"\.\opencode.exe", r"%TEMP%\opencode.exe",
             r"\\server\share\opencode.exe", "\\\\?\\" + str(client)]),
        (1, ["localhost", "127.1", "127.0.0.1/32", "0.0.0.0", "224.0.0.1", "::",
             "fe80::1%1", "::ffff:127.0.0.1", "ff02::1"]),
        (2, ["0", "65536", "-1", "0443", "443 "]),
        (3, ["0", "61", "+1", "1s", "99999999999999999999"]),
        (4, ["--apply-now", "--apply "]),
    ]:
        for value in bad:
            command = [GUARD, *args[:index], value, *args[index + 1:]]
            result = subprocess.run(command, capture_output=True, timeout=10)
            if result.returncode != 2 or result.stdout:
                raise RuntimeError(f"invalid scope was not refused: {result}")
    print("Preview and unsupported executable, path, destination, duration and option checks passed.")


def attempt(client, receiver, *, deny=False, recovering=False):
    address, port = receiver.getsockname()[:2]
    udp = receiver.type == socket.SOCK_DGRAM
    deadline = time.monotonic() + 5
    while True:
        result = subprocess.run([client, address, str(port), "udp" if udp else "tcp"],
                                capture_output=True, timeout=5)
        if not (recovering and result.returncode == WSAEACCES and time.monotonic() < deadline):
            break
        time.sleep(.1)  # BFE may still be closing the terminated process's session.
    if deny:
        if result.returncode != WSAEACCES or select.select([receiver], [], [], .15)[0]:
            raise RuntimeError(f"expected WSAEACCES and no connection at receiver: {result}")
        return
    result.check_returncode()
    if udp:
        data = receiver.recv(8)
    else:
        with receiver.accept()[0] as connection:
            connection.settimeout(3)
            data = connection.recv(8)
    if data != b"H":
        raise RuntimeError(f"test payload not received at {address} port {port}")


def trial(client, control, ip, crash):
    with ExitStack() as stack:
        def listen(address, port=0, kind=socket.SOCK_STREAM):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            receiver = stack.enter_context(socket.socket(family, kind))
            receiver.settimeout(3)
            receiver.bind((address, port))
            if kind == socket.SOCK_STREAM:
                receiver.listen()
            return receiver

        target = listen(ip)
        port = target.getsockname()[1]
        other = listen(ip)
        alternate = listen("127.0.0.2", port) if ip == "127.0.0.1" else None
        udp = listen(ip, port, socket.SOCK_DGRAM)
        attempt(client, target)
        seconds = 30 if crash else 8
        command = [GUARD, client, ip, str(port), str(seconds), "--apply"]
        start = time.monotonic()
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True) as proc:
            watchdog = threading.Timer(15, proc.kill)
            watchdog.start()
            try:
                for line in proc.stdout:
                    print(line, end="", flush=True)
                    if line.startswith("ACTIVE "):
                        break
                else:
                    if proc.wait(timeout=3) == 77:
                        print("SKIP: existing WFP access or Base Filtering Engine unavailable.")
                        return 77
                    raise RuntimeError(f"no active filter (exit {proc.returncode})")
                watchdog.cancel()
                attempt(client, target, deny=True)
                attempt(client, other)
                if alternate:
                    attempt(client, alternate)
                attempt(client, udp)
                attempt(control, target)  # Same bytes and basename, different absolute path.
                attempt(client, target, deny=True)
                if proc.poll() is not None:
                    raise RuntimeError("guard exited before controls completed")
                if crash:
                    proc.kill()  # TerminateProcess, without running the guard's cleanup.
                code = proc.wait(timeout=seconds + 3)
                if crash and not code:
                    raise RuntimeError("guard exited normally instead of forced termination")
                if not crash and (code or time.monotonic() - start < seconds - .1 or
                                  "REMOVED " not in proc.stdout.read()):
                    raise RuntimeError(f"dynamic session did not close cleanly: {code}")
            finally:
                watchdog.cancel()
                watchdog.join()
                if proc.poll() is None:
                    proc.kill()
        attempt(client, target, recovering=crash)
        print(ip, "two denials, no accepts; controls delivered; delivery restored after",
              "forced termination" if crash else "expiry")
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--apply", action="store_true",
                        help="authorize temporary filters for the copied test sender on loopback")
    args = parser.parse_args()
    if sys.platform != "win32":
        print("SKIP: requires native Windows.")
        return 77
    with tempfile.TemporaryDirectory(dir=BUILD, prefix="guard test ") as temp:
        client = Path(temp) / "opencode.exe"
        control = client.parent / "control" / client.name
        control.parent.mkdir()
        for path in (client, control):
            shutil.copyfile(PROBE, path)
        preview(client)
        if not args.apply:
            print("No filters requested. Use --apply only on a disposable Windows runner.")
            return 0
        for ip, crash in [("127.0.0.1", False), ("::1", True)]:
            if trial(client, control, ip, crash):
                return 77
    return 0


if __name__ == "__main__":
    sys.exit(main())
