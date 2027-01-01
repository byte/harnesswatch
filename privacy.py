"""Launch one CLI with documented opt-outs and an optional CONNECT allowlist."""
import argparse
import asyncio
from contextlib import AsyncExitStack, nullcontext
import os
import shutil
import subprocess
import sys
import threading
import time

import engine
import portable
import tunnel


COMMANDS = ("claude", "codex", "amp", "agy", "opencode", "cursor-agent", "grok")
SETTINGS = {
    "claude": {"DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
               "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"},
    "grok": {"GROK_TELEMETRY_ENABLED": "0", "GROK_TELEMETRY_TRACE_UPLOAD": "0",
             "GROK_TELEMETRY_MIXPANEL_ENABLED": "0", "GROK_EXTERNAL_OTEL": "0"},
    "opencode": {"OTEL_EXPORTER_OTLP_ENDPOINT": None},
}
CODEX = ("analytics.enabled=false", "feedback.enabled=false", 'otel.exporter="none"',
         'otel.metrics_exporter="none"', 'otel.trace_exporter="none"')


def notice(message):
    print("HarnessWatch:", message, file=sys.stderr, flush=True)


async def launch(command, env, family, allowed, monitor_type, now):
    ready = threading.Event()
    stop = threading.Event()
    port = None
    seen = gap = False

    def observe(kind, app, detail, **fields):
        nonlocal seen, gap
        if kind == "STATUS" and detail.startswith("LIVE "):
            ready.set()
        elif kind == "GAP" and not gap:
            notice("Observation gap. Some sockets may be missing.")
            gap = True
        elif kind == "FIRST" and app == family:
            seen = True
            if (fields["ip"], fields["port"], fields["protocol"]) == ("127.0.0.1", port, "tcp4"):
                return
            label = "possible proxy bypass" if port else "observed peer"
            notice(f"{family} {label}: {fields['protocol']} {fields['ip']} port {fields['port']}")

    def watch():
        monitor = monitor_type(observe, include_local=True)
        monitor.interrupts = lambda ready: nullcontext(stop.is_set)
        try:
            if sys.platform == "darwin":
                args = argparse.Namespace(backend="events", seconds=0, include_local=True)
                engine.watch(monitor, None, args, None, None)
            else:
                portable.watch(monitor, sys.platform, 0, now)
        except (engine.Unavailable, OSError, ValueError):
            pass
        finally:
            if not stop.is_set():
                notice("Socket observer stopped. Coverage unavailable.")

    worker = threading.Thread(target=watch, daemon=True)
    stack = AsyncExitStack()
    try:
        if allowed:
            url, port = await stack.enter_async_context(tunnel.proxy(allowed))
            for key in list(env):
                if key.lower() in ("no_proxy", "all_proxy", "http_proxy", "https_proxy"):
                    del env[key]
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                env[key] = url
        worker.start()
        deadline = time.monotonic() + 30
        while not ready.is_set() and worker.is_alive() and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        if not ready.is_set() or not worker.is_alive():
            notice("Not launching without a live observer.")
            return 1
        notice(f"Watching {family} family sockets, including local peers. Other sessions may appear.")
        child = subprocess.Popen(command, env=env)
        try:
            while child.poll() is None:
                await asyncio.sleep(0.1)
            return child.returncode if child.returncode >= 0 else 128 - child.returncode
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
    finally:
        stop.set()
        await stack.aclose()
        if worker.is_alive():
            worker.join(timeout=4)
        if ready.is_set() and not seen:
            notice("No matching socket observed. This does not establish silence.")


def main(argv, monitor_type, now):
    parser = argparse.ArgumentParser(prog="harnesswatch run", description=__doc__, allow_abbrev=False,
                                     epilog="Separate the CLI's own arguments with --.")
    parser.add_argument("cli", choices=COMMANDS)
    parser.add_argument("--privacy", choices=["strict"], default="strict",
                        help="request known opt-outs for this child only (default: strict)")
    parser.add_argument("--allow", action="append", type=tunnel.endpoint, default=[], metavar="HOST:PORT",
                        help="enable a local proxy accepting CONNECT only to these exact targets; repeatable")
    parser.add_argument("--preview", action="store_true", help="show controls without watching or launching")
    split = argv.index("--") if "--" in argv else len(argv)
    args = parser.parse_args(argv[:split])
    child_args = argv[split + 1:]
    env = os.environ.copy()
    if args.cli == "codex":
        if any(arg.startswith("-c") or arg.split("=", 1)[0] == "--config" for arg in child_args):
            parser.error("Codex config overrides conflict with launch controls")
        child_args = [part for setting in CODEX for part in ("-c", setting)] + child_args
        notice("Codex launch overrides: " + ", ".join(CODEX))
    elif args.cli in SETTINGS:
        for name, value in SETTINGS[args.cli].items():
            if value is None:
                env.pop(name, None)
                notice(f"Unset {name} (export endpoint only)")
            else:
                env[name] = value
                notice(f"{name}={value}")
    else:
        notice("No verified launch opt-out for this CLI.")
    notice("CONNECT allowlist only. Direct sockets can bypass it." if args.allow else "No traffic blocking.")
    for host, port in args.allow:
        notice(f"Allow CONNECT to {host} port {port}")
    if args.preview:
        return 0
    if args.allow and any(value and key.lower() in ("http_proxy", "https_proxy", "all_proxy")
                          for key, value in env.items()):
        parser.error("refusing to replace an existing proxy environment")
    # Avoid implicit working-directory searches and Windows shell shims.
    name = args.cli + (".exe" if os.name == "nt" else "")
    for folder in os.get_exec_path():
        if not os.path.isabs(folder):
            continue
        executable = shutil.which(os.path.join(folder, name))
        if executable and (os.name != "nt" or executable.lower().endswith(".exe")):
            break
    else:
        notice("CLI executable not found on PATH (Windows requires a native .exe).")
        return 127
    try:
        return asyncio.run(launch([executable, *child_args], env, portable.NAMES[args.cli],
                                  set(args.allow), monitor_type, now))
    except KeyboardInterrupt:
        return 130
    except OSError:
        notice("Could not start the listener or CLI. Check access.")
        return 1
