"""Exercise the real dashboard against two completed macOS watches from verify_baselines."""
from datetime import date
import sys
import time
from unittest.mock import patch

import dashboard
import harnesswatch
import reports


def exercise(folder, changed, baseline, revised, port):
    first = folder / "first-desktop"
    saved = folder / "updated-desktop"
    quiet = folder / "quiet"
    prior = baseline.read_bytes()
    original = dashboard.Dashboard.__init__
    start = time.monotonic()
    steps, errors = [], []

    def setup(ui, root, *args):
        original(ui, root, *args)

        def choose(button, path):
            with patch("tkinter.filedialog.askopenfilename", return_value=str(path)):
                button.invoke()

        def save(panel, path, accept=True):
            with patch("tkinter.filedialog.asksaveasfilename", return_value=str(path)), \
                    patch("tkinter.messagebox.askokcancel", return_value=accept):
                panel.save.invoke()

        def check():
            if time.monotonic() - start > 20:
                raise TimeoutError(steps)
            panel = ui.pins
            phase = steps[-1] if steps else "waiting"
            if phase == "waiting" and ui.session.ready:
                ui.quick()
                ui.controls.pins.invoke()
                panel = ui.pins
                panel.window.geometry("740x540")
                assert panel.save.instate(["disabled"])
                choose(panel.open_report, changed)
                steps.append("open")
            elif panel and not panel.worker:
                if phase in ("open", "compare"):
                    assert panel.plan and not panel.selected
                    panel.find.set(f"Amp tcp4 127.0.0.1 port {port}")
                    assert len(panel.matches) == 1
                    panel.table.focus_force()
                    root.update()
                    assert panel.table.winfo_ismapped() and panel.detail.winfo_height() > 45
                    assert panel.save.winfo_ismapped() and panel.open_report.winfo_ismapped()
                    panel.table.event_generate("<space>")
                    assert len(panel.selected) == 1
                    if phase == "open":
                        save(panel, first, False)
                        assert not first.exists()
                        save(panel, first)
                        steps.append("first")
                    else:
                        detail = panel.detail.get("1.0", "end")
                        assert "version=1" in detail and "version=2" in detail
                        panel.find.set("no-match")
                        assert not panel.matches and len(panel.selected) == 1
                        save(panel, baseline)
                        steps.append("collision")
                elif phase == "first":
                    header, peer = reports.read(first)
                    assert header["pin_count"] == 1 and peer["version"] == "2" and peer["port"] == port
                    choose(panel.compare, baseline)
                    steps.append("compare")
                elif phase == "collision":
                    assert "already exists" in panel.notice.cget("text") and baseline.read_bytes() == prior
                    save(panel, saved)
                    steps.append("revision")
                elif phase == "revision":
                    assert saved.read_bytes() == revised.read_bytes() and not panel.selected
                    panel.find.set(f"Amp tcp4 127.0.0.1 port {port}")
                    root.update_idletasks()
                    assert panel.edit.winfo_ismapped() and panel.edit.instate(["!disabled"])
                    assert panel.total.winfo_width() >= panel.total.winfo_reqwidth()
                    from pin_window import EditNote

                    def edit():
                        dialog, = [child for child in panel.window.winfo_children() if isinstance(child, EditNote)]
                        dialog.note.insert(0, "Receiver check")
                        dialog.through.insert(0, "2000-01-01")
                        dialog.ok()
                        assert "YYYY-MM-DD" in dialog.error.cget("text")
                        dialog.through.delete(0, "end")
                        dialog.through.insert(0, date.today().isoformat())
                        dialog.ok()

                    root.after(150, edit)
                    panel.edit.invoke()
                    panel.include()
                    assert len(panel.edits) == 1 and not panel.selected
                    assert "Receiver check" in panel.detail.get("1.0", "end")
                    save(panel, quiet)
                    steps.append("edited")
                elif phase == "edited":
                    assert list(reports.read(quiet))[1:] == list(reports.read(baseline))[1:]
                    choose(panel.compare, quiet)
                    steps.append("reopen")
                elif phase == "reopen":
                    panel.find.set(f"Amp tcp4 127.0.0.1 port {port}")
                    assert "snoozed through" in panel.detail.get("1.0", "end")
                    assert not panel.edits and not panel.selected and panel.save.instate(["disabled"])
                    choose(panel.open_report, folder / "missing-canary")
                    steps.append("invalid")
                elif phase == "invalid":
                    assert panel.plan is None and panel.save.instate(["disabled"])
                    assert "canary" not in panel.notice.cget("text") + panel.detail.get("1.0", "end")
                    panel.close()
                    assert ui.pins is None
                    steps.append("done")
                    return ui.close()
            root.after(60, check)

        def failed(kind, error, trace):
            errors.append(error)
            ui.close()
            root.after(2000, root.quit)

        root.report_callback_exception = failed
        root.after(60, check)

    with patch.object(dashboard.Dashboard, "__init__", setup), patch.object(
            sys, "argv", ["hw", "--dashboard", "--network-only", "--backend", "events"]):
        result = harnesswatch.main()
    if errors:
        raise errors[0]
    assert not result and steps[-1] == "done"
    print("Desktop", *steps)
    return quiet
