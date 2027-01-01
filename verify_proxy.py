"""Exercise shared hosts, unrelated processes and proxy boundaries on loopback."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

from eventsource import buffered, helper, stream
from flows import Flows
from harnesswatch import Monitor, classify
from macos import processes
from verify_apps import identity
from verify_baselines import listener
from verify_display import CLIENT


def run(directory):
    # A parent folder name is deliberately misleading. No real vendor app,
    # shell or system proxy is invoked or configured.
    host = directory / "codex-work/ChatGPT.app/Contents/MacOS"
    cases = (
        (host / "ChatGPT", "shared-host", "shared ChatGPT host"),
        (host / "Codex (Aperitif)", "bundle", "Codex helper"),
        (host / "Codex (Aperitif Renderer)", "bundle", "Codex helper"),
        (host / "CodexNotes", "shared-host", "shared ChatGPT host"),
        (directory / "claude", "cli", "CLI candidate"),
        (directory / "ClaudeNotes", None, None),
        (directory / "sh", None, None),
        (directory / "language_server", None, None),
        (directory / ".gemini/antigravity-notes/bin/language_server", None, None),
        (directory / ".gemini/antigravity/scratch/project/language_server", None, None),
        (directory / ".gemini/antigravity/bin/language_server",
         "language server candidate", "language server candidate"),
    )
    claude = directory / "Claude.app/Contents"
    helper_name = "Claude Helper (Renderer)"
    helper_path = claude / "Frameworks" / (helper_name + ".app") / "Contents/MacOS"
    cursor = directory / "Cursor.app/Contents"
    renderer = cursor / "Frameworks/Cursor Helper (Renderer).app/Contents/MacOS/Cursor Helper (Renderer)"
    downloads = directory / ".grok/downloads"
    versions = directory / ".local/share/cursor-agent/versions"
    codex = host.parent / "Frameworks/Codex Framework.framework/Versions/159.0/Helpers"
    aperitif = "Codex (Aperitif)"
    server = directory / "Antigravity.app/Contents/Resources/bin/language_server"
    functions = {
        server: "Language server",
        claude / "MacOS/Claude": "Desktop",
        helper_path / helper_name: "Bundled helper",
        cursor / "MacOS/Electron": "Desktop",
        cursor / "MacOS/Cursor": "Desktop",
        renderer: "Bundled helper",
        codex / (aperitif + ".app") / "Contents/MacOS" / aperitif: "Bundled helper",
        host.parent / "Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex": "Bundled CLI",
        host.parent / "Frameworks/Sparkle.framework/Versions/B/Updater.app/Contents/MacOS/Updater": "Updater",
    }
    cases += (
        (server, "bundle", "bundle component"),
        (server.parent.parent / "other/language_server", "bundle", "bundle component"),
        (claude / "MacOS/Claude", "bundle", "bundle component"),
        (helper_path / helper_name, "bundle", "bundle component"),
        (helper_path / "Claude Helper (Renderer)Notes", "bundle", "bundle component"),
        (cursor / "MacOS/Electron", "bundle", "bundle component"),
        (cursor / "MacOS/Cursor", "bundle", "bundle component"),
        (renderer, "bundle", "bundle component"),
        (renderer.parent / "Cursor Helper (GPU)", None, None),
        (cursor / "Resources/node", None, None),
        (directory / "OtherCursor.app/Contents/MacOS/Electron", None, None),
        (directory / "cursor", "cli", "CLI candidate"),
        (directory / "cursor-agent", "cli", "CLI candidate"),
        (directory / "grok", "cli", "CLI candidate"),
        (directory / "agent", None, None),
        (directory / "cursor-agent-old", None, None),
        (directory / "agent-host-1.2.3-macos-aarch64", None, None),
        (downloads / "grok-macos-x86_64", "cli", "CLI candidate"),
        (downloads / "agent-host-1.2.3-macos-aarch64", "cli", "CLI candidate"),
        (downloads / "grok-macos-aarch64.bak", None, None),
        (versions / "2026.12.29-c9d2c23/node", "cli", "CLI candidate"),
        (versions / "other/node", None, None),
        (codex / (aperitif + ".app") / "Contents/MacOS" / aperitif, "bundle", "Codex helper"),
        (host.parent / "Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex", "bundle", "Codex helper"),
        (host.parent / "Frameworks/Sparkle.framework/Versions/B/Updater.app/Contents/MacOS/Updater",
         "shared-host", "shared ChatGPT host"),
        (host / "Updater", "shared-host", "shared ChatGPT host"),
    )
    template = directory / "client"
    subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", template],
                   input=CLIENT.encode(), check=True, capture_output=True, timeout=60)
    expected = {}
    failures = Counter()
    with ExitStack() as stack:
        proxy, downstream = listener(stack), listener(stack)
        proxy.settimeout(4)
        downstream.settimeout(4)
        port = proxy.getsockname()[1]
        final = downstream.getsockname()[1]
        children = []
        for path, component, role in cases:
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(template, path)
            path.chmod(0o500)
            child = stack.enter_context(subprocess.Popen(
                [path, "codex", "mcp", "cursor-agent", "grok"], stdin=subprocess.PIPE, stdout=subprocess.PIPE))
            stack.callback(child.stdin.close)
            pid = child.pid
            lifetime, _ = identity(pid)
            children.append((child, lifetime, classify(str(path)), component, functions.get(path)))
            owner = processes(classify, only=pid).get(pid)
            if (owner.component if owner else None) != role:
                failures["sampled role"] += 1
            if (owner.function if owner else None) != ("Language server" if path == server else None):
                failures["sampled server function"] += 1

        def relay_bytes():
            for client, lifetime, app, component, function in children:
                client.stdin.write(f"{port}\n".encode())
                client.stdin.flush()
                with proxy.accept()[0] as incoming:
                    incoming.settimeout(3)
                    data = incoming.recv(1)
                    if data != b"H":
                        raise RuntimeError("client mismatch")
                    if component:
                        expected[lifetime] = (incoming.getpeername()[1], app, component, function)
                    with socket.create_connection(("127.0.0.1", final), timeout=3) as relay:
                        relay.sendall(data)
                        with downstream.accept()[0] as dest:
                            dest.settimeout(3)
                            if dest.recv(1) != data:
                                raise RuntimeError("proxy mismatch")
            return time.monotonic()

        workers = stack.enter_context(ThreadPoolExecutor(1))
        found = {}
        seen = {}
        tracked = set()
        first = []
        monitor = Monitor(lambda kind, app, detail, **fields:
                          first.append(fields["subject"]) if kind == "FIRST" else None)
        flows = Flows(monitor, include_local=True)
        proc = stack.enter_context(helper())
        events = stack.enter_context(buffered(stream(proc, 10)))
        sent = None
        for event in events:
            if event["kind"] == "pulse":
                if sent is None:
                    sent = workers.submit(relay_bytes)
                elif sent.done() and time.monotonic() - sent.result() > 1.5:
                    break
                continue
            if event["kind"] in ("gap", "lag"):
                failures["delivery warning"] += 1
            if event["kind"] == "flow" and event["ip"] == "127.0.0.1":
                if event["port"] == final:
                    failures["incorrect downstream attribution"] += 1
                if event["port"] == port:
                    tracked.add(event["id"])
                    owner = event["owner"]
                    found[owner["process"]] = (event["local"], owner["app"], owner["component"],
                                               owner.get("function") or None)
                    seen[event["id"]] = event["tx"]
            if event.get("id") in tracked:
                flows.accept(event)
        if sent is None:
            raise RuntimeError("missing heartbeat")
        sent.result(timeout=5)
        if found != expected or len(tracked) != len(expected):
            failures["event owner or role"] += 1
        if Counter(s.get("function") for s in first if "function" in s) != Counter(functions.values()):
            failures["bundle function"] += 1
        if sum(s["role"] == "shared" for s in first) != 4:
            failures["shared ambiguity"] += 1
        if (flows.active or len(first) != len(expected)
                or list(seen.values()) != [1] * len(expected)):
            failures["flow accounting"] += 1
    print("clients", len(cases), "expected owners", len(expected),
          "observed", len(found), "issues", dict(failures))
    return int(bool(failures))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        raise SystemExit(run(Path(tmp)))
