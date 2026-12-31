"""Opt-in desktop activity view. Uses the existing Tk session and no disk storage."""
from collections import Counter
import tkinter as tk
from tkinter import ttk

from activity import address, series
from dashboard_model import size
from reports import APPS


class Chart:
    def __init__(self, parent, app):
        self.session = parent.session
        self.window = win = tk.Toplevel(parent.root)
        win.title("HarnessWatch · Activity")
        win.geometry("820x550")
        win.minsize(690, 460)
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
        ttk.Button(controls, text="Stop & clear all", command=self.close).pack(side="right")
        self.clear = ttk.Button(controls, text="Clear selected", command=self.clear_app)
        self.clear.pack(side="right", padx=6)
        self.caption = ttk.Label(win, text="")
        self.caption.pack(fill="x", pady=(14, 5))
        self.graph = tk.Canvas(win, height=170, background="#eff4f7", highlightthickness=0, takefocus=True)
        self.graph.pack(fill="x")
        self.summary = ttk.Label(win, text="", wraplength=640)
        self.summary.pack(fill="x", pady=8)
        self.detail = tk.Text(win, wrap="word", height=6, padx=10, pady=8, borderwidth=1, state="disabled")
        scrollbar = ttk.Scrollbar(win, command=self.detail.yview)
        self.detail.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.detail.pack(fill="both", expand=True)
        self.note = ttk.Label(win, text="")
        self.note.pack(fill="x", pady=(8, 0))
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

    def close(self):
        if self.handle:
            self.window.after_cancel(self.handle)
        self.session.end_history()
        self.bins.clear()
        self.previous = None
        self.window.destroy()

    def clear_app(self):
        if self.app.get() in APPS:
            self.session.clear_history(self.app.get())
            self.reset()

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
        self.clear.configure(state="normal" if app else "disabled")
        snapshot = self.session.history_snapshot()
        end, rows, dropped = snapshot
        width = max(graph.winfo_width(), 1)
        top = Counter()
        try:
            self.first, self.step, self.bins = series(snapshot, app, int(self.minutes.get()), max(1, width // 6),
                                                      top=top)
        except ValueError:
            self.bins = []
            self.summary.configure(text="")
            self.caption.configure(text="Enter 1 to 10080 minutes and press Return.")
            self.show("")
            return
        self.scale = width / len(self.bins)
        state = "Stopped" if self.session.status()["ended"] else "In memory"
        self.note.configure(text=f"{state}   ·   {len(rows):,} buckets across all apps   ·   {dropped:,} rotated   ·   Closing clears this history")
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
            self.show("Top destinations by observed bytes\n" +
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
            lines.append(f"{end-row.second}s ago   {row.app}   {address(row)}   {row.peer[3]}   ↑ {size(row.sent)}   ↓ {size(row.received)}"
                         f"   version {row.version or 'unknown'}{block_info}   recent flow IDs {tokens}")
        self.show("\n".join(lines))
