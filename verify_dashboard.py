"""Opt-in macOS desktop smoke test using real loopback sockets and a controlled executable."""
import contextlib
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import dashboard
import harnesswatch
from verify_display import CLIENT


def exercise(client, failure=False, tools=None):
    original = dashboard.Dashboard.__init__
    errors = []
    stages = []
    start = time.monotonic()
    ports = set()
    args = ["harnesswatch", "--dashboard", "--network-only", "--backend", "events", "--include-local"]
    if tools:
        args.extend(["--tool-map", str(tools)])
    if failure:
        args.extend(["--baseline", str(client.parent / "missing.jsonl")])
    else:
        baseline = client.parent / "reference.jsonl"
        baseline.write_text('{"app":"OpenCode","ip":"127.0.0.1","port":1}\n')
        args.extend(["--baseline", str(baseline), "--upload-alert", "1"])

    def setup(ui, root, *params):
        original(ui, root, *params)
        ui.choose("OpenCode")
        ui.search.set("127.0.0.1")

        def keyboard(expected):
            ui.search_box.focus_force()
            root.update()
            for before, after in ((ui.search_box, ui.table), (ui.table, ui.text)):
                before.event_generate("<F6>")
                root.update()
                assert root.focus_get() == after
            snapshot = ui.text.get("1.0", "end")
            assert "Reading snapshot" in snapshot and expected in snapshot
            ui.refresh()
            assert ui.text.get("1.0", "end") == snapshot
            ui.text.event_generate("<Escape>")
            root.update()
            assert root.focus_get() == ui.table and "Reading snapshot" not in ui.text.get("1.0", "end")
            ui.table.event_generate("<Command-i>" if sys.platform == "darwin" else "<Control-i>")
            root.update()
            assert root.focus_get() == ui.text
            ui.text.event_generate("<Tab>")
            root.update()
            assert root.focus_get() != ui.text and ui.reading is None
            print("Keyboard reading and exit", expected)

        def check():
            state = ui.session.status()["state"]
            if time.monotonic() - start > 12:
                raise TimeoutError(state, stages)
            if failure:
                if state == "Unavailable" and ui.footer.cget("text").startswith("Check"):
                    assert str(client.parent) not in ui.footer.cget("text")
                    keyboard("Unavailable")
                    stages.append("unavailable")
                    return ui.close()
            elif not stages and state in ("Live", "Degraded") and ui.session.ready:
                ui.activity.invoke()
                with socket.socket() as server:
                    server.bind(("127.0.0.1", 0))
                    server.listen()
                    server.settimeout(1)
                    port = server.getsockname()[1]
                    ports.add(port)
                    for i in range(100):
                        proc = clients[i % 2]
                        proc.stdin.write(f"{port}\n".encode())
                        proc.stdin.flush()
                        with server.accept()[0] as connection:
                            connection.settimeout(1)
                            assert connection.recv(1) == b"H"
                        assert proc.stdout.read(1) == b"S"
                stages.append("sent")
            elif stages == ["sent"]:
                for item, (key, detail) in ui.details.items():
                    if key[2] in ports:
                        peer = next(p for p in ui.snapshot["peers"] if p.key == key)
                        total = (peer.initial_sent or 0) + (peer.sent or 0)
                        if total < 100 or peer.flows < 100:
                            break
                        assert ui.table.bbox(item) and ui.text.winfo_ismapped()
                        assert "Latest owner" in ui.text.get("1.0", "end")
                        assert peer.flows == total == 100
                        keyboard("Latest owner")
                        print(peer.flows, "flows,", total, "bytes, state", state,
                              "geometry", root.winfo_geometry(), "row", ui.table.bbox(item))
                        chart = ui.chart
                        chart.draw()
                        assert chart.graph.winfo_ismapped()
                        records = [r for cell in chart.bins for r in cell.get("rows", ()) if r.peer == key]
                        assert sum(r.flows for r in records) == 100
                        assert sum(r.sent or 0 for r in records) == (peer.sent or 0)
                        chart.move(-1)
                        assert "recent flow IDs" in chart.detail.get("1.0", "end")
                        chart.minutes.set("0")
                        chart.draw()
                        assert not chart.bins
                        chart.minutes.set("60")
                        chart.clear.invoke()
                        assert all(r.app != "OpenCode" for r in ui.session.history_snapshot()[1])
                        chart.close()
                        assert ui.session.history is None
                        ui.table.focus_force()
                        root.update()
                        ui.table.event_generate("<Return>")
                        assert ui.grouped() and ui.search.get() == f"=127.0.0.1:{key[2]}"
                        root.geometry("900x585")
                        root.update_idletasks()
                        assert ui.footer.winfo_ismapped() and ui.text.winfo_ismapped()
                        assert ui.find_label.winfo_width() >= ui.find_label.winfo_reqwidth()
                        assert ui.table.winfo_height() >= 102
                        groups = [ui.snapshot["groups"][k] for k, _ in ui.details.values()]
                        assert len(groups) == len({p.process_label for p in groups}) == 2
                        assert all(p.flows == 50 and (p.sent or 0) + (p.initial_sent or 0) == 50 for p in groups)
                        assert "Observed path" in ui.text.get("1.0", "end")
                        assert all(box.winfo_ismapped() for box in ui.selectors)
                        print("Two owners, 50 flows and 50 bytes each")
                        assert set(ui.selectors[0].cget("values")[1:]) == {p.process_label for p in groups}
                        ui.selectors[0].set(groups[0].process_label)
                        ui.refresh()
                        assert len(ui.details) == 1
                        ui.upgrade_box.invoke()
                        assert not ui.details
                        ui.upgrade_box.invoke()
                        if tools:
                            ui.selectors[0].current(0)
                            box = ui.selectors[1]
                            for component in ("MCP docs", "MCP docs via bridge"):
                                assert component in box.cget("values")
                                box.set(component)
                                ui.refresh()
                                assert len(ui.details) == 1 and ui.preview_button.instate(["disabled"])
                                ui.show_preview()
                                assert not ui.preview
                                lines = ui.text.get("1.0", "end")
                                assert "Rule preview unavailable" in lines
                                assert ("Tool child bridge → MCP docs" in lines) == ("via" in component)
                            stages.append("done")
                            print("Direct and runner filters, preview disabled")
                            return ui.close()
                        ui.preview_button.invoke()
                        preview = ui.preview
                        root.update_idletasks()
                        assert preview.window.winfo_ismapped()
                        assert preview.peer.process_label == groups[0].process_label
                        ui.group_button.invoke()
                        assert len(ui.details) == 1
                        assert preview.document["rules"][0]["port"] == key[2]
                        assert "100 in address" in preview.totals.cget("text")
                        assert "Would deny" in preview.detail.get("1.0", "end")
                        preview.port.set("0")
                        assert preview.document is None and preview.save_button.instate(["disabled"])
                        preview.refresh()
                        assert "Invalid scope" in preview.totals.cget("text")
                        preview.port.set(str(key[2]))
                        preview.broaden.invoke()
                        preview.refresh()
                        assert "component" not in preview.document["rules"][0]
                        path = client.parent / "preview.json"
                        with patch("tkinter.filedialog.asksaveasfilename", return_value=str(path)):
                            preview.save_button.invoke()
                            assert path.stat().st_mode & 0o777 == 0o600
                            preview.save_button.invoke()
                            assert "Save failed" in preview.notice.cget("text")
                        ui.clear_preview()
                        ui.protocol.set("UDP")
                        assert not ui.details
                        ui.protocol.set("TCP")
                        assert ui.details
                        ui.tabs["Inbox"].invoke()
                        alerts = [a for a in ui.snapshot["alerts"]
                                  if a.app == "OpenCode" and a.reason == "TCP upload threshold"]
                        assert peer.sent and len(alerts) == 1 and alerts[0].important
                        print("TCP growth", peer.sent, "bytes, upload alerts", len(alerts))
                        ui.search.set(f"127.0.0.1:{key[2]}")
                        assert len(ui.details) == 1
                        assert "100 records" in ui.text.get("1.0", "end")
                        ui.table.focus_force()
                        root.update()
                        ui.table.event_generate("<Return>")
                        root.update()
                        assert ui.grouped() and ui.app == "OpenCode" and len(ui.details) == 2
                        assert ui.search.get() == f"=127.0.0.1:{key[2]}" and ui.protocol.get() == "TCP"
                        ui.tabs["Inbox"].invoke()
                        ui.mute_button.invoke()
                        assert "OpenCode" in ui.snapshot["muted"]
                        ui.read_button.invoke()
                        assert ui.snapshot["badges"] == 0
                        ui.tabs["Evidence"].invoke()
                        assert not ui.details
                        ui.tabs["Coverage"].invoke()
                        assert ui.details
                        ui.tabs["Connections"].invoke()
                        ui.pause.invoke()
                        stages.append("pause")
                        break
            elif stages[-1:] == ["pause"] and state == "Paused" and ui.pause.cget("text") == "New watch":
                ui.pause.invoke()
                assert not ui.details and not ui.session.snapshot()["muted"]
                stages.append("restart")
            elif stages[-1:] == ["restart"] and ui.session.ready and state in ("Live", "Degraded"):
                stages.append("done")
                return ui.close()
            root.after(100, check)

        def failed(kind, error, trace):
            errors.append(error)
            ui.close()
            root.after(2000, root.quit)

        root.report_callback_exception = failed
        root.after(100, check)

    with patch.object(sys, "argv", args), patch.object(dashboard.Dashboard, "__init__", setup):
        with contextlib.ExitStack() as stack:
            clients = []
            for i in range(2):
                command = [client]
                if tools:
                    if i:
                        command.append(client.parent / "canary-runner")
                    command.append(client.parent / "canary-service")
                proc = stack.enter_context(subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE))
                stack.callback(proc.stdin.close)
                clients.append(proc)
            result = harnesswatch.main()
    if errors:
        raise errors[0]
    assert stages[-1] == ("unavailable" if failure else "done"), stages
    assert result == int(failure), result
    print(*stages)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        client = Path(tmp) / "opencode"
        subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", client], input=CLIENT.encode(), check=True)
        exercise(client)
        exercise(client, failure=True)
