"""Opt-in Activity graph with an explicit, separate private file choice."""
from collections import Counter
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from dashboard import readable
from activity_recording import Recording

from activity import address, series
from dashboard_model import size
from reports import APPS


class Chart:
    def __init__(self, parent, app):
        self.parent = parent
        self.session = parent.session
        self.job = None
        self.visible_actions = None
        self.window = win = tk.Toplevel(parent.root)
        win.title("HarnessWatch · Activity")
        win.geometry("840x590")
        win.minsize(740, 530)
        win.configure(bg="white", padx=16, pady=16)
        win.protocol("WM_DELETE_WINDOW", self.close)
        controls = tk.Frame(win, bg="white")
        controls.pack(fill="x")
        self.app = tk.StringVar(value=app if app in APPS else "All harnesses")
        select = ttk.Combobox(controls, values=("All harnesses", *APPS), state="readonly",
                              textvariable=self.app, width=14)
        select.pack(side="left")
        ttk.Label(controls, text="Last").pack(side="left", padx=(12, 6))
        self.minutes = tk.StringVar(value="15")
        period = ttk.Combobox(controls, values=(15, 60, 1440, 10080), textvariable=self.minutes, width=7)
        period.pack(side="left")
        ttk.Label(controls, text="minutes").pack(side="left", padx=6)
        ttk.Button(controls, text="Close", command=self.close, width=0).pack(side="right")
        self.clear_all = ttk.Button(controls, text="Clear all", command=lambda: self.clear_data(None), width=0)
        self.clear_all.pack(side="right", padx=5)
        self.clear = ttk.Button(controls, text="Clear selected", command=self.clear_app)
        self.clear.pack(side="right", padx=6)
        files = tk.Frame(win, bg="white")
        files.pack(fill="x", pady=(8, 0))
        self.actions = {name: ttk.Button(files, text=name, command=action, width=0)
                        for name, action in (("Save history…", lambda: self.choose_file(True)),
                                             ("Open history…", lambda: self.choose_file(False)),
                                             ("Record here", self.toggle_recording), ("Stop saving", self.toggle_recording),
                                             ("Close file", self.leave_file))}
        self.file_label = ttk.Label(files)
        self.file_label.pack(side="right")
        self.note = ttk.Label(win, text="")
        self.note.pack(side="bottom", fill="x", pady=(8, 0))
        self.caption = ttk.Label(win, text="")
        self.caption.pack(fill="x", pady=(14, 5))
        self.graph = tk.Canvas(win, height=170, background="#eff4f7", highlightthickness=2, takefocus=True,
                               highlightcolor="#003c98", highlightbackground="#657789")
        self.graph.pack(fill="x")
        self.summary = ttk.Label(win, text="", wraplength=640)
        self.summary.pack(fill="x", pady=8)
        self.detail = tk.Text(win, wrap="word", height=6, padx=10, pady=8, borderwidth=1, state="disabled")
        scrollbar = ttk.Scrollbar(win, command=self.detail.yview)
        readable(self.detail)
        self.detail.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.detail.pack(fill="both", expand=True)
        self.selected = None
        self.previous = None
        self.handle = None
        self.bins = []
        self.graph.bind("<Button-1>", self.inspect)
        for direction, key in ((-1, "Left"), (1, "Right")):
            self.graph.bind(f"<{key}>", lambda _, d=direction: self.move(d))
        select.bind("<<ComboboxSelected>>", self.reset)
        period.bind("<<ComboboxSelected>>", self.reset)
        period.bind("<Return>", self.reset)
        win.update_idletasks()
        self.session.begin_history()
        self.tick()

    def choose_file(self, create):
        if self.job:
            return
        choose = filedialog.asksaveasfilename if create else filedialog.askopenfilename
        path = choose(parent=self.window, title="New private activity file" if create else "Open private activity",
                      defaultextension=".hwa", filetypes=(("HarnessWatch activity", "*.hwa"),))
        if not path or not self.window.winfo_exists():
            return
        if create:
            if not self.consent():
                return
        elif not messagebox.askokcancel("Review saved activity",
                "Open this file for review? Records older than seven days will be removed. "
                "No new traffic is saved unless you choose Record here.", parent=self.window):
            return
        self.job = Recording(self.session, path, create)
        self.reset()

    def consent(self):
        return messagebox.askokcancel("Save future activity for all harnesses?",
            "Starts a new Activity graph and saves future observations across all harnesses, "
            "including those hidden by filters. The file contains numeric peers, times, app versions, "
            "flow numbers, counters, blocks and gaps. No titles, prompts, paths or custom labels.\n\n"
            "Choose a private local folder outside cloud sync. The file is owner-only and unencrypted. "
            "Up to seven days or 250 MiB. Expiry runs while the file is open and on reopening. "
            "Closing Activity stops recording and leaves the file in place.", parent=self.window)

    def toggle_recording(self):
        if self.job:
            if self.job.status()[0] == "Recording":
                self.job.stop()
            elif self.consent():
                self.job.start()
            self.reset()

    def close_file(self):
        if not self.job:
            return
        failed = self.job.status()[0] == "Failed"
        if not self.job.close() and not failed:
            messagebox.showwarning("History incomplete",
                                   "Could not confirm the final save. Check the activity file.",
                                   parent=self.window)
        self.job = None

    def leave_file(self):
        self.close_file()
        self.reset()

    def clear_data(self, app):
        if self.job:
            if self.job.status()[0] != "Review" or not messagebox.askyesno(
                    "Clear saved activity", f"Remove saved and in-memory Activity records for {app or 'all harnesses'}? "
                    "This cannot be undone. Separate reports, rules and pins are preserved.",
                    default="no", parent=self.window):
                return
            self.job.clear(app)
        else:
            self.session.clear_history(app)
        self.reset()

    def file_state(self, app, request):
        state, stats, result, failure = self.job.status(request) if self.job else ("Memory", None, None, None)
        ended = bool(self.session.status()["ended"])
        if ended and state == "Recording":
            self.job.stop()
            state = "Saving"
        actions = (["Open history…"] if ended else ["Save history…", "Open history…"]) if not self.job else []
        if state == "Recording":
            actions.append("Stop saving")
        elif state == "Review" and not ended:
            actions.append("Record here")
        if self.job:
            actions.append("Close file")
        if actions != self.visible_actions:
            for button in self.actions.values():
                button.pack_forget()
            for name in actions:
                self.actions[name].pack(side="left", padx=(0, 6))
            self.visible_actions = actions
        clear = state in ("Memory", "Review")
        self.clear.configure(state="normal" if app and clear else "disabled")
        self.clear_all.configure(state="normal" if clear else "disabled")
        description = {"Memory": "In memory", "Review": "Saved history · offline",
                       "Recording": "Recording all harnesses", "Failed": "File unavailable"}.get(state, state)
        self.file_label.configure(text=description, foreground="#982b2b" if failure else "#086b65")
        if stats:
            size_bytes, count, rotated = stats
            self.note.configure(text=f"File {size(size_bytes)} / 250 MiB   ·   {count:,} records   ·   "
                                     f"{rotated:,} rotated since opening   ·   Closing keeps saved data")
        else:
            self.note.configure(text="")
        if failure:
            reason = ("Clock moved back over 5 seconds. Check the clock and reopen the file." if failure == "ClockError" else
                      "File writer fell behind. Recording incomplete." if failure == "BufferError" else
                      f"{failure} · Check file type, permissions, lock and space.")
            self.note.configure(text=f"Saving stopped · {reason}")
        return state, result

    def close(self):
        if self.handle:
            self.window.after_cancel(self.handle)
        self.close_file()
        self.session.end_history()
        self.bins.clear()
        self.previous = None
        self.window.destroy()
        if self.parent.chart is self:
            self.parent.chart = None

    def clear_app(self):
        if self.app.get() in APPS:
            self.clear_data(self.app.get())

    def reset(self, event=None):
        self.selected = None
        self.previous = None
        self.draw()

    def tick(self):
        self.draw()
        self.handle = self.window.after(1000, self.tick)

    def inspect(self, event):
        self.graph.focus_set()
        if self.bins:
            i = max(0, min(len(self.bins) - 1, int(event.x / self.scale)))
            self.selected = self.first + self.step * i
            self.draw()

    def move(self, direction):
        valid = [self.first + i * self.step for i, cell in enumerate(self.bins) if cell]
        if self.selected is not None:
            valid = [s for s in valid if direction * (s - self.selected) > 0]
        if valid:
            self.selected = valid[0 if direction > 0 else -1]
            self.draw()

    def show(self, text):
        if self.previous == text:
            return
        self.previous = text
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")
        self.detail.yview_moveto(0)

    def draw(self):
        graph = self.graph
        graph.delete("all")
        app = self.app.get() if self.app.get() in APPS else None
        width = max(graph.winfo_width(), 1)
        try:
            minutes = int(self.minutes.get())
        except ValueError:
            minutes = 0
        valid = 1 <= minutes <= 10080
        request = (app, minutes, max(1, width // 6)) if valid else None
        state, result = self.file_state(app, request)
        if not valid or (state not in ("Memory", "Recording") and not result):
            self.bins = []
            self.summary.configure(text="")
            message = "Enter 1 to 10080 minutes and press Return." if not valid else (
                "Activity file unavailable. Close file to return to memory." if state == "Failed" else
                "Reading saved history…" if state == "Review" else f"{state} activity…")
            self.caption.configure(text=message)
            self.show("")
            return
        if result:
            end, (self.first, self.step, self.bins), top = result
        else:
            snapshot = self.session.history_snapshot()
            end, rows, dropped = snapshot
            top = Counter()
            self.first, self.step, self.bins = series(snapshot, *request, top=top)
            if state == "Memory":
                self.note.configure(text=f"{len(rows):,} buckets across all apps   ·   {dropped:,} rotated   ·   "
                                         "Closing clears unsaved activity")
        self.scale = width / len(self.bins)
        peak = max((max(c.get("sent") or 0, c.get("received") or 0) for c in self.bins), default=0)
        totals = {"sent": None, "received": None}
        flow_count = 0
        blocks = None
        graph.create_line(0, 84, width, 84, fill="#bbccd6")
        for i, cell in enumerate(self.bins):
            if not cell:
                continue
            x = self.scale * i
            flow_count += cell["flows"]
            if cell["blocks"] is not None:
                blocks = (blocks or 0) + cell["blocks"]
            if cell["partial"]:
                graph.create_rectangle(x, 0, x+self.scale, 168, fill="#f6d7ac", outline="")
            for field, sign, color in (("sent", -1, "#086b65"), ("received", 1, "#3266a3")):
                value = cell[field]
                if value is None:
                    continue
                totals[field] = (totals[field] or 0) + value
                if value:
                    graph.create_rectangle(x, 84, x+self.scale-1, 84+sign*max(2, 80*value/peak),
                                           fill=color, outline="")
            if cell.get("versions"):
                graph.create_rectangle(x, 162, x+self.scale-1, 168, fill="#653891", outline="")
            if cell["blocks"]:
                graph.create_rectangle(x, 0, x+self.scale-1, 5, fill="#a12828", outline="")
        if not peak:
            graph.create_text(width / 2, 55, text="No positive TCP growth in complete intervals", fill="#526579")
        block_label = "—" if blocks is None else str(blocks)
        self.caption.configure(text=f"↑ Sent {size(totals['sent'])}    ↓ Received {size(totals['received'])}    ·    "
                                    f"{self.step}s per bar    ·    {flow_count} first observations    ·    {block_label} OS blocks")
        self.summary.configure(text="Receipt time · Amber includes gaps · Purple marks a version first seen in range · Red marks blocks. "
                                    "TCP growth or I/O only. Blank areas can mean missing data. Click or use arrow keys.")
        i = (self.selected - self.first) // self.step if self.selected is not None else -1
        if not 0 <= i < len(self.bins):
            self.selected = None
            title = ("Destination limit reached · partial ranking" if any(c.get("rank_limit") for c in self.bins)
                     else "Top destinations by observed bytes")
            self.show(title + "\n" +
                      "\n".join(f"{name}    {size(n)}" for name, n in top.most_common(20)))
            return
        graph.create_rectangle(i*self.scale, 1, (i+1)*self.scale, 168, outline="#112c3c", width=2)
        cell = self.bins[i]
        seconds_ago = end - (self.first + i*self.step)
        lines = [f"{seconds_ago} to {max(0, seconds_ago-self.step+1)} seconds before latest update"]
        for family, version in cell.get("versions", ()):
            lines.append(f"First in range   {family}   version {version}")
        if cell.get("partial"):
            lines.append("Partial data excluded from byte totals")
        if not cell:
            lines.append("No observations recorded")
        if cell.get("truncated") or len(cell.get("rows", [])) > 500:
            lines.append("Showing the latest 500 buckets in this interval")
        for row in cell.get("rows", [])[-500:]:
            if not row.app:
                lines.append("Coverage gap")
                continue
            block_info = f"   OS blocks {row.blocks}" if row.blocks is not None else ""
            tokens = ", ".join(map(str, row.recent)) or "unknown"
            if row.watch:
                tokens += f"   ·   {row.source} watch {row.watch:08x}"
            lines.append(f"{end-row.second}s ago   {row.app}   {address(row)}   {row.peer[3]}   ↑ {size(row.sent)}   ↓ {size(row.received)}"
                         f"   version {row.version or 'unknown'}{block_info}   recent flow IDs {tokens}")
        self.show("\n".join(lines))
