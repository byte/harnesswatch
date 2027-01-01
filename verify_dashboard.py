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


def exercise(client, failure=False, tools=None, share_log=False, report_failure=False):
    original = dashboard.Dashboard.__init__
    errors = []
    stages = []
    start = time.monotonic()
    ports = set()
    args = ["harnesswatch", "--dashboard", "--network-only", "--backend", "events", "--include-local"]
    if report_failure:
        args.extend(["--save", str(client.parent.resolve() / "PRIVATE-CANARY.jsonl")])
    if share_log:
        # Exercise an append during the real watch without opening a user's log.
        args[args.index("--network-only")] = "--opencode-log"
        log = client.parent.resolve() / ".local/share/opencode/log/opencode.log"
        log.parent.mkdir(parents=True)
        line = (b'timestamp=2026-12-31T00:00:00.123Z level=INFO run=abcdef12 '
                b'message="full sync" sessionID=ses_000000123456CANARY12345678\n')
        log.write_bytes(b"omitted prefix\n" + line)
        log.chmod(0o600)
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
            if time.monotonic() - start > (22 if share_log else 12):
                raise TimeoutError(state, stages)
            if failure:
                if state == "Unavailable" and ui.footer.cget("text").startswith("Check"):
                    assert str(client.parent) not in ui.footer.cget("text")
                    keyboard("Unavailable")
                    stages.append("unavailable")
                    return ui.close()
            elif not stages and state in ("Live", "Degraded") and ui.session.ready:
                if report_failure:
                    if "Report incomplete" not in ui.footer.cget("text"):
                        root.after(100, check)
                        return
                    assert state == "Degraded" and "Report incomplete" in ui.rail_note.cget("text")
                    alerts = [a for a in ui.snapshot["alerts"] if a.reason == "Report incomplete"]
                    assert len(alerts) == 1 and alerts[0].important and alerts[0].badge
                    assert "PRIVATE-CANARY" not in repr(ui.snapshot)
                    ui.tabs["Coverage"].invoke()
                    assert any("Check free space" in " ".join(lines()) for _, lines in ui.details.values())
                    ui.tabs["Connections"].invoke()
                    ui.choose("OpenCode")
                    ui.search.set("127.0.0.1")
                if share_log:
                    if "Local source checked" not in ui.note.cget("text"):
                        root.after(100, check)
                        return
                    assert "Partial log 0 new, 1 historical" in ui.note.cget("text")
                    if not any(p.key[0] == "OpenCode" for p in ui.snapshot["peers"]):
                        root.update_idletasks()
                        assert "cannot confirm delivery" in ui.empty.cget("text")
                        assert ui.empty.winfo_ismapped()
                        print("History without a visible OpenCode destination")
                    assert not any(a.app == "OpenCode" for a in ui.snapshot["alerts"])
                    # The new share record exists only on the old file.
                    old = log.rename(log.with_suffix(".old"))
                    with old.open("ab") as f:
                        f.write(line)
                    log.touch(mode=0o600)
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
                        summary = ui.text.get("1.0", "end")
                        assert peer.attempts == peer.connected == 100
                        assert "attempts 100" in summary and "established 100" in summary
                        assert f"Last 24 of {peer.events:,}" in summary
                        print("TCP attempts", peer.attempts, "established", peer.connected,
                              "closed states", peer.closed, "recent rows", len(peer.recent))
                        assert ui.table.set(item, "Range hint") == "—"
                        assert ui.table.bbox(item, "Range hint")
                        # Check range presentation on other live sockets if present.
                        # The controlled clients use only loopback, never a public service.
                        matches = [p for p in ui.snapshot["peers"] if p.network]
                        if matches:
                            ui.choose(dashboard.ALL)
                            ui.search.set("Network hint")
                            assert len(ui.details) == len(matches)
                            for entry, (_, detail) in ui.details.items():
                                assert ui.table.set(entry, "Range hint") != "—"
                                assert "recipient unverified" in " ".join(detail())
                            ui.choose("OpenCode")
                            ui.search.set("127.0.0.1")
                            root.update_idletasks()
                            item = next(i for i, (row_key, _) in ui.details.items() if row_key == key)
                        print("Live range matches", len(matches), "unmatched controlled peer OK")
                        if not share_log:
                            assert "Network only" in ui.note.cget("text")
                        keyboard("Latest owner")
                        print(peer.flows, "flows,", total, "bytes, state", state,
                              "geometry", root.winfo_geometry(), "row", ui.table.bbox(item))
                        if report_failure:
                            assert ui.session.status()["report_incomplete"]
                            stages.append("done")
                            return ui.close()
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
                        assert all(ui.filters[a].winfo_ismapped() for a in ("Cursor", "Grok"))
                        assert ui.rail_note.winfo_height() >= ui.rail_note.winfo_reqheight()
                        assert ui.find_label.winfo_width() >= ui.find_label.winfo_reqwidth()
                        assert ui.search_box.winfo_width() >= 60
                        assert ui.table.winfo_height() >= 102
                        group_item = next(iter(ui.details))
                        assert ui.table.bbox(group_item, "Range hint")
                        assert ui.table.bbox(group_item, "Process")
                        assert ui.table.bbox(group_item, "Destination")[2] >= 140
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
                        assert not ui.details and "filters" in ui.empty.cget("text")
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
                        assert not ui.details and "filters" in ui.empty.cget("text")
                        ui.protocol.set("TCP")
                        assert ui.details
                        ui.tabs["Inbox"].invoke()
                        alerts = [a for a in ui.snapshot["alerts"]
                                  if a.app == "OpenCode" and a.reason == "TCP upload threshold"]
                        assert peer.sent and len(alerts) == 1 and alerts[0].important
                        print("TCP growth", peer.sent, "bytes, upload alerts", len(alerts))
                        ui.search.set(f"127.0.0.1:{key[2]}")
                        assert len(ui.details) == 1
                        notice = ui.text.get("1.0", "end")
                        assert "100 records" in notice and "100 observed flows" in notice
                        assert "All OpenCode owners at this endpoint" in notice
                        assert f"↑ {dashboard.size(peer.sent)}" in notice
                        assert f"First readings   Sent {dashboard.size(peer.initial_sent)}" in notice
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
                        if share_log:
                            stages.append("sharing")
                            break
                        ui.tabs["Evidence"].invoke()
                        assert not ui.details and "checks are off" in ui.empty.cget("text")
                        assert not ui.reveal_button.winfo_manager()
                        ui.tabs["Coverage"].invoke()
                        assert ui.details
                        ui.tabs["Connections"].invoke()
                        ui.pause.invoke()
                        stages.append("pause")
                        break
            elif stages[-1:] == ["sharing"]:
                alerts = [a for a in ui.snapshot["alerts"] if a.reason == "Share sync attempt"]
                if alerts:
                    alert, = alerts
                    assert alert.badge and alert.important and "OpenCode" in ui.snapshot["muted"]
                    assert "Share log" in ui.tabs["Evidence"].cget("text")
                    ui.table.selection_set(next(i for i, (k, _) in ui.details.items() if k == alert.number))
                    ui.table.focus_force()
                    root.update()
                    ui.table.event_generate("<Return>")
                    root.update()
                    assert ui.view == "Evidence" and len(ui.details) == 2
                    text = ui.text.get("1.0", "end")
                    assert "New record" in text and "delivery unknown" in text and "CANARY" not in text
                    ui.choose("Claude")
                    ui.changes.set(True)
                    ui.search.set("no-match")
                    root.update()
                    assert not ui.details and "Only the OpenCode log" in ui.empty.cget("text")
                    assert ui.reveal_button.winfo_ismapped()
                    assert ui.reveal_button.winfo_width() >= ui.reveal_button.winfo_reqwidth()
                    assert ui.reveal_button.cget("text") == "Reveal 2 hidden flags"
                    with patch("tkinter.messagebox.showinfo") as dialog:
                        ui.read_selection()
                        assert "2 hidden flags" in dialog.call_args.kwargs["detail"]
                    ui.reveal_button.invoke()
                    root.update()
                    assert ui.app == dashboard.ALL and not ui.search.get() and not ui.changes.get()
                    assert not ui.reveal_button.winfo_ismapped() and root.focus_get() == ui.table
                    assert len(ui.details) == 2 and ui.table.selection()[0] == ui.table.get_children()[0]
                    text = ui.text.get("1.0", "end")
                    assert "New record" in text and "CANARY" not in text
                    ui.search.set("History")
                    root.update()
                    assert len(ui.details) == 1 and ui.reveal_button.cget("text") == "Reveal 1 hidden flag"
                    ui.reveal_button.invoke()
                    assert "New record" in ui.text.get("1.0", "end")
                    ui.choose("OpenCode")
                    ui.by_process.set(False)
                    ui.switch("Connections")
                    root.update_idletasks()
                    assert "1 new, 1 historical" in ui.note.cget("text")
                    assert "2 in local checks" in ui.footer.cget("text")
                    assert ui.footer.winfo_width() >= ui.footer.winfo_reqwidth()
                    assert ui.note.winfo_width() >= ui.note.winfo_reqwidth()
                    print("Fixture only: rotated share log alert, muted badge, exact jump and history separation")
                    stages.append("done")
                    return ui.close()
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
            if share_log:
                stack.enter_context(patch.object(Path, "home", return_value=client.parent.resolve()))
                stack.enter_context(patch("logsignals.READ_LIMIT", len(line)))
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
    assert result == int(failure or report_failure), result
    print(*stages)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        client = Path(tmp) / "opencode"
        subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", client], input=CLIENT.encode(), check=True)
        if sys.argv[1:] == ["--report-failure"]:
            import eventsource
            import resource
            import signal
            if not eventsource.usable(eventsource.artifact()):
                sys.exit("Run ./harnesswatch.py --prepare first.")
            # Only this disposable verifier and its children inherit the limit.
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
            exercise(client, report_failure=True)
        elif sys.argv[1:] == ["--share-log"]:
            exercise(client, share_log=True)
        else:
            exercise(client)
            exercise(client, failure=True)
