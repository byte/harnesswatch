"""Keyboard-accessible watch controls shared by the dashboard and native launchers."""
import tkinter as tk
from tkinter import ttk

from reports import APPS, label
from tray import recent


class Controls:
    def __init__(self, parent):
        self.parent = parent
        self.window = win = tk.Toplevel(parent.root)
        win.title("HarnessWatch · Quick controls")
        win.configure(bg="white")
        win.protocol("WM_DELETE_WINDOW", win.withdraw)
        win.bind("<Escape>", lambda _: win.withdraw())
        top = tk.Frame(win, bg="#112c3c", padx=18, pady=13)
        top.pack(fill="x")
        self.state = parent.label(top, "HarnessWatch", "#95ead3", "#112c3c", 18, True)
        self.state.pack(anchor="w")
        self.heartbeat = parent.label(top, "", "#d9e7ed", "#112c3c", 12)
        self.heartbeat.pack(anchor="w", pady=(5, 0))
        body = tk.Frame(win, bg="white", padx=18, pady=14)
        body.pack(fill="both", expand=True)
        self.scope = parent.label(body, "", justify="left", wraplength=380)
        self.scope.pack(anchor="w")
        parent.label(body, "Observe only   ·   No prompts, inspection or blocking", size=12).pack(
            anchor="w", pady=(4, 12))
        actions = tk.Frame(body, bg="white")
        actions.pack(fill="x")
        self.show = ttk.Button(actions, text="Dashboard", command=self.dashboard, style="Selected.TButton")
        self.show.pack(side="left")
        self.inbox = ttk.Button(actions, text="Inbox", command=lambda: self.dashboard(True))
        self.inbox.pack(side="left", padx=6)
        self.pause = ttk.Button(actions, text="Pause", command=self.toggle)
        self.pause.pack(side="right")
        parent.label(body, "RECENT ALERT GROUPS", "#526579", size=11, bold=True).pack(
            anchor="w", pady=(16, 6))
        self.changes = parent.label(body, "", justify="left", height=3, anchor="nw")
        self.changes.pack(fill="x")
        parent.label(body, "MUTE INFORMATIONAL BADGES", "#526579", size=11, bold=True).pack(
            anchor="w", pady=(12, 4))
        checks = tk.Frame(body, bg="white")
        checks.pack(fill="x")
        self.mutes = {}
        for i, app in enumerate(APPS):
            enabled = tk.BooleanVar(master=win)
            check = ttk.Checkbutton(checks, text=app, variable=enabled,
                                    command=lambda name=app: self.mute(name))
            check.grid(row=i // 4, column=i % 4, sticky="w", padx=(0, 10), pady=3)
            checks.columnconfigure(i % 4, weight=1)
            self.mutes[app] = enabled, check
        self.note = parent.label(body, "", "#526579", size=12, wraplength=380, justify="left", height=2)
        self.note.pack(anchor="w", pady=(10, 6))
        bottom = tk.Frame(body, bg="white")
        bottom.pack(fill="x")
        ttk.Button(bottom, text="Dismiss", command=win.withdraw).pack(side="left")
        self.pins = ttk.Button(bottom, text="Review pins", command=self.review)
        self.pins.pack(side="left", padx=6)
        self.stop = ttk.Button(bottom, text="Stop & close all", command=parent.close)
        self.stop.pack(side="right")

    def open(self):
        self.update()
        self.window.deiconify()
        self.window.lift()
        self.show.focus_set()

    def dashboard(self, inbox=False):
        ui = self.parent
        self.window.withdraw()
        ui.root.deiconify()
        ui.root.lift()
        if inbox:
            ui.app = "All harnesses"
            ui.switch("Inbox")
        ui.table.focus_set()

    def review(self):
        self.dashboard()
        self.parent.review_pins()

    def toggle(self):
        self.parent.toggle()
        self.update()

    def mute(self, app):
        self.parent.session.mute(app)
        self.update()

    def update(self):
        ui = self.parent
        status, summary = ui.session.status(), ui.session.quick_snapshot()
        state = status["state"]
        active = ui.worker.is_alive()
        source = status["source"] or "attaching"
        self.state.configure(text=f"HarnessWatch   ·   {state}   ·   {source}",
                             fg="#95ead3" if state == "Live" else "#ffd593")
        self.heartbeat.configure(text=f"Last healthy {status['healthy_at'] or '—'}    ·    "
                                 f"Last heartbeat {status['pulse_at'] or '—'}")
        try:
            profile = label(ui.args.profile)
        except ValueError:
            profile = "Unavailable"
        self.scope.configure(text=f"Profile   {profile}")
        self.inbox.configure(text=f"Inbox  {summary['badges']}")
        disabled = ui.closing or (active and ui.session.stop.is_set()) or (not active and ui.args.save)
        self.pause.configure(text="Pause" if active else "New watch", state="disabled" if disabled else "normal")
        self.changes.configure(text=recent(summary["alerts"]))
        for app, (value, _) in self.mutes.items():
            value.set(app in summary["muted"])
        if active:
            note = "Dismissing this panel keeps the watch running. Closing the dashboard stops capture."
        elif ui.args.save:
            note = "Watch ended. Choose a new report filename to start another watch."
        else:
            note = "Capture stopped. New watch clears the current results and mutes."
        self.note.configure(text=note)
