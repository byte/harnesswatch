"""Offline review of a completed private watch. All file I/O runs outside Tk."""
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import pin_review
import reports


PAGE = 150


def process(results, report, baseline, output, choices):
    try:
        if output is None:
            results.put(("ready", reports.review(report, baseline=baseline, plan_only=True)))
        else:
            pin_review.save_reviewed(report, baseline, output, choices)
            results.put(("saved", None))
    except FileExistsError:
        results.put(("exists", None))
    except Exception:
        # Imported text, file paths and operating system errors stay out of the UI.
        results.put(("failed", None))


class PinWindow:
    def __init__(self, parent):
        self.parent = parent
        self.report = self.baseline = self.plan = self.worker = None
        self.selected = set()
        self.results = queue.Queue(maxsize=1)
        self.page = 0
        self.matches = []
        self.window = win = tk.Toplevel(parent.root)
        win.title("HarnessWatch · Review pins")
        win.geometry("880x610")
        win.minsize(740, 540)
        win.configure(bg="white", padx=16, pady=14)
        win.protocol("WM_DELETE_WINDOW", self.close)
        win.bind("<Escape>", lambda _: self.close())
        head = tk.Frame(win, bg="white")
        head.pack(fill="x")
        parent.label(head, "Review pins", size=19, bold=True).pack(side="left")
        parent.label(head, "Offline   ·   No permissions change", "#086b65", bold=True).pack(side="right")
        actions = tk.Frame(win, bg="white")
        actions.pack(fill="x", pady=(10, 6))
        self.open_report = ttk.Button(actions, text="Open report…", command=self.choose_report)
        self.compare = ttk.Button(actions, text="Compare to pin…", command=self.choose_pin)
        self.reset = ttk.Button(actions, text="Remove comparison", command=self.new_pin)
        for button in (self.open_report, self.compare, self.reset):
            button.pack(side="left", padx=(0, 6))
        self.scope = parent.label(win, "", "#526579", justify="left", anchor="w", wraplength=700, size=12)
        self.scope.pack(fill="x", pady=(0, 6))
        bar = tk.Frame(win, bg="white")
        bar.pack(fill="x", pady=(0, 6))
        self.find = tk.StringVar(master=win)
        ttk.Label(bar, text="Find").pack(side="left", padx=(0, 6))
        ttk.Entry(bar, textvariable=self.find, width=18).pack(side="left")
        self.find.trace_add("write", lambda *_: self.filter())
        self.forward = ttk.Button(bar, text="Next", width=6, command=lambda: self.turn(1))
        self.back = ttk.Button(bar, text="Previous", width=8, command=lambda: self.turn(-1))
        self.forward.pack(side="right")
        self.back.pack(side="right", padx=6)
        self.count = ttk.Label(bar)
        self.count.pack(side="right", padx=6)
        bottom = tk.Frame(win, bg="white")
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        self.toggle = ttk.Button(bottom, text="Include", command=self.include)
        self.toggle.pack(side="left")
        self.clear = ttk.Button(bottom, text="Clear choices", command=self.deselect)
        self.clear.pack(side="left", padx=6)
        self.save = ttk.Button(bottom, text="Save new pin…", command=self.write, style="Selected.TButton")
        self.save.pack(side="right")
        self.total = ttk.Label(bottom)
        self.total.pack(side="right", padx=12)
        self.notice = parent.label(win, "", "#086b65", anchor="w", justify="left", wraplength=700)
        self.notice.pack(side="bottom", fill="x", pady=(8, 0))
        panes = ttk.Panedwindow(win, orient="vertical")
        panes.pack(fill="both", expand=True)
        grid = ttk.Frame(panes)
        panes.add(grid, weight=3)
        columns = ("Include", "Harness", "Observation", "Change")
        self.table = tree = ttk.Treeview(grid, columns=columns, show="headings", height=6, selectmode="browse")
        for col, width in zip(columns, (64, 96, 267, 260)):
            tree.heading(col, text=col, anchor="w")
            tree.column(col, width=width, minwidth=54)
        tree.bind("<<TreeviewSelect>>", self.inspect)
        tree.bind("<space>", self.include)
        tree.bind("<Return>", self.include)
        tree.bind("<Double-Button-1>", self.double)
        scroll = ttk.Scrollbar(grid, command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True)
        info = ttk.Frame(panes)
        panes.add(info, weight=2)
        self.detail = tk.Text(info, state="disabled", height=6, borderwidth=0, padx=12, pady=8,
                              wrap="word", background="#eff4f7", foreground="#182b3d",
                              font=(parent.font, -13), spacing3=4)
        scroll = ttk.Scrollbar(info, command=self.detail.yview)
        self.detail.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.detail.pack(fill="both", expand=True)
        self.scope.configure(text="Choose a completed private JSONL watch. Optionally compare it to a previous pin.")
        self.message("Select rows with Space or Include. Saving always creates a new file.")
        self.filter()
        self.open_report.focus_set()

    def message(self, text, error=False):
        self.notice.configure(text=text, fg="#982b2b" if error else "#086b65")

    def close(self):
        if self.worker:
            self.message("Finishing the current file operation…")
            return
        self.parent.pins = None
        self.window.destroy()

    def choose_report(self):
        path = filedialog.askopenfilename(parent=self.window, title="Completed private watch")
        if path and self.window.winfo_exists():
            self.report = Path(path)
            self.new_pin()

    def choose_pin(self):
        path = filedialog.askopenfilename(parent=self.window, title="Existing comparison pin")
        if path and self.window.winfo_exists():
            self.baseline = Path(path)
            self.run()

    def new_pin(self):
        self.baseline = None
        self.run()

    def run(self, output=None):
        if self.worker:
            return
        if output is None:
            self.plan = None
            self.selected.clear()
            self.find.set("")
        self.message("Checking both inputs and saving…" if output else "Checking observations and coverage…")
        if output is None:
            self.scope.configure(text="Checking the selected watch and comparison scope…")
        self.worker = threading.Thread(target=process, name="pin-review", daemon=output is None,
                                       args=(self.results, self.report, self.baseline, output, tuple(self.selected)))
        self.controls()
        self.worker.start()
        self.window.after(50, self.poll)

    def poll(self):
        if self.worker.is_alive():
            self.window.after(50, self.poll)
            return
        self.worker = None
        try:
            status, plan = self.results.get_nowait()
        except queue.Empty:
            status, plan = "failed", None
        if status == "ready":
            self.plan = plan
            self.scope.configure(text=("Compare   " if self.baseline else "First pin   ") + plan.scope)
            self.message("Choose changes to keep. Selections stay included across filters." if plan.changes
                         else "No selectable differences. Review coverage below.")
            self.filter()
        elif status == "saved":
            self.message("New read-only pin saved. Select it on a future watch to use it.")
            self.deselect()
        elif status == "exists":
            self.message("File already exists. Choose another name.", True)
        else:
            self.plan = None
            self.selected.clear()
            self.scope.configure(text="Review unavailable")
            self.message("Reopen the report and comparison. Check completeness, file access and matching scope.", True)
            self.filter()
        self.controls()

    def filter(self):
        query = self.find.get().casefold().strip()
        self.matches = [i for i, change in enumerate(self.plan.changes)
                        if query in f"{change.app} {change.topic} {change.reason}".casefold()] if self.plan else []
        self.page = 0
        self.turn(0)

    def turn(self, delta):
        self.page += delta
        self.table.delete(*self.table.get_children())
        first = PAGE * self.page
        shown = self.matches[first:first+PAGE]
        for i in shown:
            change = self.plan.changes[i]
            self.table.insert("", "end", iid=str(i), values=(
                "Yes" if change.token in self.selected else "—", change.app, change.topic, change.reason))
        if shown:
            self.table.selection_set(str(shown[0]))
            self.table.focus(str(shown[0]))
        self.count.configure(text=f"{first+1 if shown else 0}–{first+len(shown)} of {len(self.matches)}")
        self.back.configure(state="normal" if first else "disabled")
        self.forward.configure(state="normal" if first + PAGE < len(self.matches) else "disabled")
        self.inspect()

    def current(self):
        items = self.table.selection()
        if items and self.plan:
            return self.plan.changes[int(items[0])]

    def controls(self):
        change = self.current()
        self.total.configure(text=f"{len(self.selected)} selected")
        self.toggle.configure(text="Remove" if change and change.token in self.selected else "Include")
        for button, enabled in ((self.open_report, True), (self.compare, self.report), (self.reset, self.baseline),
                                (self.clear, self.selected), (self.save, self.selected), (self.toggle, change)):
            button.configure(state="normal" if enabled and not self.worker else "disabled")

    def inspect(self, event=None):
        self.controls()
        change = self.current()
        lines = []
        if change:
            lines = [f"{change.app}   ·   {change.topic}   ·   {change.action}", change.reason,
                     *change.details(self.plan.old)]
        if self.plan:
            lines.extend(self.plan.notices)
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", "\n".join(lines))
        self.detail.configure(state="disabled")

    def double(self, event):
        if self.table.identify_row(event.y):
            self.include()

    def include(self, event=None):
        change = self.current()
        if change and not self.worker:
            self.selected.symmetric_difference_update({change.token})
            self.table.set(self.table.selection()[0], "Include", "Yes" if change.token in self.selected else "—")
            self.controls()
        return "break"

    def deselect(self):
        self.selected.clear()
        for item in self.table.get_children():
            self.table.set(item, "Include", "—")
        self.controls()

    def write(self):
        if not self.selected or self.worker:
            return
        if not self.baseline and not any(c.item and c.token in self.selected for c in self.plan.changes):
            self.message("Include at least one destination to create the first pin.", True)
            return
        name = filedialog.asksaveasfilename(parent=self.window, title="New private comparison pin",
                                            defaultextension=".jsonl")
        if name and self.window.winfo_exists() and messagebox.askokcancel(
                "Save new pin?", f"Include {len(self.selected)} selected observations across all filters? "
                "The file contains private addresses and metadata. The current watch stays unchanged.",
                parent=self.window, default="cancel"):
            self.run(Path(name))
