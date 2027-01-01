"""Opt-in macOS Aqua menu exercise with a real event watch. No system input automation."""
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import dashboard
import harnesswatch
import tray
from verify_display import CLIENT


def exercise(client, fallback):
    original = dashboard.Dashboard.__init__
    errors = []
    stages = []
    start = time.monotonic()
    port = None
    active = []
    expected = 100

    def setup(ui, root, *args):
        nonlocal port
        original(ui, root, *args)
        active.append(ui)
        ui.choose("OpenCode")
        ui.search.set("127.0.0.1")

        def check():
            nonlocal port
            state = ui.session.status()["state"]
            if time.monotonic() - start > 15:
                raise TimeoutError(state, stages)
            if not stages and state in ("Live", "Degraded") and ui.session.ready:
                if fallback:
                    assert ui.launcher.unavailable and "Tray unavailable" in ui.footer.cget("text")
                    ui.quick()
                    stages.append("fallback")
                else:
                    assert ui.launcher.icon, "Mac status item unavailable"
                    root.iconify()
                    stages.append("minimize")
            elif stages[-1:] == ["minimize"] and root.state() == "iconic":
                assert ui.launcher.icon.api.HWTrayPress() == 1
                stages.append("native")
            elif stages[-1:] in (["native"], ["fallback"]) and ui.controls and ui.controls.window.winfo_ismapped():
                panel = ui.controls
                assert panel.show.winfo_ismapped() and panel.stop.winfo_ismapped()
                assert "test" in panel.scope.cget("text")
                assert ui.session.status()["pulse_at"]
                for app in ("Cursor", "Grok"):
                    button = panel.mutes[app][1]
                    assert button.winfo_ismapped()
                    button.invoke()
                    assert ui.session.quick_snapshot()["muted"] == {app}
                    button.invoke()
                panel.mutes["OpenCode"][1].invoke()
                assert ui.session.quick_snapshot()["muted"] == {"OpenCode"}
                if fallback:
                    stages.append("done")
                    return panel.stop.invoke()
                with socket.socket() as server:
                    server.bind(("127.0.0.1", 0))
                    server.listen()
                    server.settimeout(2)
                    port = server.getsockname()[1]
                    for _ in range(expected):
                        proc.stdin.write(f"{port}\n".encode())
                        proc.stdin.flush()
                        with server.accept()[0] as connection:
                            connection.settimeout(2)
                            assert connection.recv(1) == b"H"
                        assert proc.stdout.read(1) == b"S"
                stages.append("sent")
            elif stages[-1:] == ["sent"]:
                peers = [p for p in ui.session.snapshot()["peers"] if p.key == ("OpenCode", "127.0.0.1", port, "tcp4")]
                if peers and peers[0].flows == expected:
                    panel = ui.controls
                    assert "127.0.0.1" not in panel.changes.cget("text")
                    print("Confirmed flows", peers[0].flows, "panel", panel.window.winfo_geometry())
                    assert root.state() == "iconic" and not any(p.key == peers[0].key for p in ui.snapshot["peers"])
                    panel.inbox.invoke()
                    assert ui.view == "Inbox" and any(p.key == peers[0].key for p in ui.snapshot["peers"])
                    ui.choose("OpenCode")
                    ui.quick()
                    panel.pause.invoke()
                    stages.append("pause")
            elif stages[-1:] == ["pause"] and state == "Paused" and ui.controls.pause.cget("text") == "New watch":
                assert not ui.worker.is_alive()
                ui.controls.pause.invoke()
                assert not ui.session.quick_snapshot()["muted"]
                stages.append("restart")
            elif stages[-1:] == ["restart"] and ui.session.ready and state in ("Live", "Degraded"):
                stages.append("done")
                return ui.controls.stop.invoke()
            root.after(100, check)

        def failed(kind, exc, trace):
            errors.append(exc)
            ui.close()
            root.after(2500, root.quit)

        root.report_callback_exception = failed
        root.after(500, check)

    argv = ["hw", "--tray", "--profile", "test", "--network-only", "--include-local", "--backend", "events"]
    with patch.object(sys, "argv", argv), patch.object(dashboard.Dashboard, "__init__", setup):
        with subprocess.Popen([client], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                result = harnesswatch.main()
            finally:
                proc.stdin.close()
    if errors:
        raise errors[0]
    assert result == 0 and stages[-1:] == ["done"], (result, stages)
    assert not active[0].worker.is_alive() and active[0].launcher.icon is None
    assert tray.aqua_bridge().HWTrayPress() == 0
    print(*stages)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        client = Path(tmp) / "opencode"
        subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", client], input=CLIENT.encode(), check=True)
        exercise(client, False)
        with patch.object(tray, "native", side_effect=RuntimeError):
            exercise(client, True)
