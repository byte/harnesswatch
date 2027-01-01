"""macOS Activity file exercise with controlled, receiver-verified loopback traffic only."""
from contextlib import ExitStack, closing
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import activity_archive
import dashboard
import harnesswatch
from verify_display import CLIENT


def exercise(folder):
    path = folder / "controlled.hwa"
    bad = folder / "bad.hwa"
    bad.write_bytes(b"private canary")
    bad.chmod(0o600)
    clients = {}
    first = folder / "opencode"
    subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", first], input=CLIENT.encode(), check=True)
    before = dashboard.Dashboard.__init__
    original_record = dashboard.Session.record
    allowed = set()
    errors = []
    phases = []
    start = time.monotonic()

    def controlled(session, row, *args, **kwargs):
        # Never include ambient application traffic in a test recording.
        ref = row["app"], row.get("flow")
        if row["event"] == "FIRST" and row["app"] in clients and (
                row["ip"], row["port"]) == ("127.0.0.1", port):
            allowed.add(ref)
        if row["event"] in ("STATUS", "GAP", "RECOVER") or ref in allowed:
            original_record(session, row, *args, **kwargs)

    def send(app, n):
        proc = clients[app]
        for _ in range(n):
            proc.stdin.write(f"{port}\n".encode())
            proc.stdin.flush()
            with receiver.accept()[0] as connection:
                connection.settimeout(2)
                assert connection.recv(1) == b"H"
            assert proc.stdout.read(1) == b"S"

    def setup(ui, root, *params):
        before(ui, root, *params)
        ui.choose("OpenCode")

        def check():
            if time.monotonic() - start > 20:
                raise TimeoutError(phases)
            phase = phases[-1] if phases else "wait"
            chart = ui.chart
            if chart:
                chart.draw()
                state, stats, result, failure = chart.job.status() if chart.job else (None,)*4
                # The worker can publish a new graph between draw and status.
                if state == "Review" and result and not chart.bins:
                    return root.after(50, check)
                if failure and phase not in ("invalid", "permission"):
                    raise RuntimeError(failure)
            if phase == "wait" and ui.session.ready:
                ui.activity.invoke()
                chart = ui.chart
                chart.window.geometry("740x530")
                with patch("tkinter.filedialog.asksaveasfilename", return_value=str(path)):
                    with patch("tkinter.messagebox.askokcancel", return_value=False):
                        chart.actions["Save history…"].invoke()
                        assert not path.exists() and not chart.job
                    chart.actions["Save history…"].invoke()
                phases.append("start")
            elif phase == "start" and state == "Recording":
                send("OpenCode", 60)
                send("Amp", 40)
                phases.append("sent")
            elif phase == "sent":
                peers = ui.session.snapshot()["peers"]
                if sum(p.flows for p in peers) == 100 and sum((p.initial_sent or 0) + (p.sent or 0) for p in peers) == 100:
                    chart.actions["Stop saving"].invoke()
                    phases.append("saved")
            elif phase == "saved" and result:
                count = sum(c.get("flows", 0) for c in chart.bins)
                assert count == 60, (count, stats, chart.app.get())
                chart.actions["Close file"].invoke()
                with closing(activity_archive.Archive(path)) as file:
                    rows = list(file.rows())
                    assert all(not r.app or r.peer[1:3] == ("127.0.0.1", port) for r in rows)
                    assert sum(r.flows for r in rows) == 100
                    sent = sum(r.sent or 0 for r in rows)
                    assert sent == sum(p.sent or 0 for p in ui.session.snapshot()["peers"])
                    print("100 flows and bytes received, archived growth", sent, "bytes, size", file.size())
                with patch("tkinter.filedialog.askopenfilename", return_value=str(path)):
                    chart.actions["Open history…"].invoke()
                phases.append("reopen")
            elif phase == "reopen" and result:
                assert state == "Review" and not ui.session.history.sink
                root.update_idletasks()
                assert chart.file_label.winfo_ismapped() and chart.note.winfo_ismapped()
                assert chart.detail.winfo_height() > 32 and chart.actions["Record here"].winfo_ismapped()
                assert "offline" in chart.file_label.cget("text")
                assert sum(c.get("flows", 0) for c in chart.bins) == 60
                chart.move(-1)
                assert "events watch" in chart.detail.get("1.0", "end")
                with patch("tkinter.messagebox.askyesno", return_value=False):
                    chart.clear.invoke()
                    assert chart.job.status()[0] == "Review" and chart.bins
                chart.clear.invoke()
                assert not chart.bins
                phases.append("cleared")
            elif phase == "cleared" and result:
                assert not any(chart.bins)
                chart.app.set("Amp")
                chart.reset()
                phases.append("retained")
            elif phase == "retained" and result:
                assert sum(c.get("flows", 0) for c in chart.bins) == 40
                chart.actions["Record here"].invoke()
                send("Amp", 10)
                phases.append("resume")
            elif phase == "resume":
                peer = next(p for p in ui.session.snapshot()["peers"] if p.key[0] == "Amp")
                if peer.flows == 50 and (peer.sent or 0) + (peer.initial_sent or 0) == 50:
                    chart.actions["Stop saving"].invoke()
                    phases.append("stop")
            elif phase == "stop" and result:
                assert sum(c.get("flows", 0) for c in chart.bins) == 50
                path.chmod(0o400)
                phases.append("permission")
            elif phase == "permission" and state == "Failed":
                chart.draw()
                assert failure == "PermissionError" and result is None
                assert not chart.bins and not chart.detail.get("1.0", "end").strip()
                assert "unavailable" in chart.caption.cget("text")
                assert not ui.session.stop.is_set()
                chart.actions["Close file"].invoke()
                path.chmod(0o600)
                with patch("tkinter.filedialog.askopenfilename", return_value=str(path)):
                    chart.actions["Open history…"].invoke()
                phases.append("recover")
            elif phase == "recover" and result:
                assert sum(c.get("flows", 0) for c in chart.bins) == 50
                chart.clear_all.invoke()
                phases.append("erase")
            elif phase == "erase" and result:
                assert not any(chart.bins) and stats[:2] == (activity_archive.SLOT, 0)
                chart.actions["Close file"].invoke()
                assert path.read_bytes() == activity_archive.HEADER
                with patch("tkinter.filedialog.askopenfilename", return_value=str(bad)):
                    chart.actions["Open history…"].invoke()
                phases.append("invalid")
            elif phase == "invalid" and state == "Failed":
                assert "unavailable" in chart.caption.cget("text")
                assert bad.read_bytes() == b"private canary"
                assert "canary" not in chart.note.cget("text")
                chart.close()
                ui.pause.invoke()
                phases.append("pause")
            elif phase == "pause" and ui.session.status()["state"] == "Paused":
                ui.activity.invoke()
                chart = ui.chart
                assert not chart.actions["Save history…"].winfo_manager()
                with patch("tkinter.filedialog.askopenfilename", return_value=str(path)):
                    chart.actions["Open history…"].invoke()
                phases.append("offline")
            elif phase == "offline" and result:
                assert not chart.actions["Record here"].winfo_manager()
                assert state == "Review" and not any(chart.bins)
                chart.close()
                phases.append("done")
                return ui.close()
            root.after(60, check)

        def failed(kind, error, trace):
            errors.append(error)
            ui.close()
            root.after(2000, root.quit)

        root.report_callback_exception = failed
        root.after(60, check)

    with ExitStack() as stack:
        receiver = stack.enter_context(socket.socket())
        receiver.bind(("127.0.0.1", 0))
        receiver.listen()
        receiver.settimeout(2)
        port = receiver.getsockname()[1]
        for app in ("OpenCode", "Amp"):
            exe = folder / app.lower()
            if exe != first:
                shutil.copy(first, exe)
            proc = stack.enter_context(subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE))
            stack.callback(proc.stdin.close)
            clients[app] = proc
        stack.enter_context(patch.object(dashboard.Session, "record", controlled))
        stack.enter_context(patch.object(dashboard.Dashboard, "__init__", setup))
        stack.enter_context(patch("tkinter.messagebox.askokcancel", return_value=True))
        stack.enter_context(patch("tkinter.messagebox.askyesno", return_value=True))
        stack.enter_context(patch.object(sys, "argv", ["hw", "--dashboard", "--network-only",
                                                       "--backend", "events", "--include-local"]))
        code = harnesswatch.main()
    if errors:
        raise errors[0]
    assert code == 0 and phases[-1] == "done", phases
    print(*phases)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
