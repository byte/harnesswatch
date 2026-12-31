"""Review the effect of a proposed numeric rule. No system rule operations."""
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, ttk

from dashboard import readable
import policy


class Preview:
    def __init__(self, parent, peer):
        self.peer = peer
        self.session = parent.session
        self.profile = parent.args.profile
        self.document = None
        self.window = win = tk.Toplevel(parent.root)
        win.title("HarnessWatch · Rule preview")
        win.geometry("790x515")
        win.minsize(675, 465)
        win.configure(bg="white", padx=18, pady=16)
        app, address, port, protocol = peer.key
        self.action = tk.StringVar(value="deny")
        self.address = tk.StringVar(value=address)
        self.port = tk.StringVar(value=str(port))
        self.family = tk.BooleanVar()
        parent.label(win, f"{app}   /   Preview outbound rule", size=19, bold=True).pack(anchor="w")
        parent.label(win, f"Current user   ·   Profile {self.profile}   ·   {protocol.upper()}   ·   "
                     "Hypothetical only", wraplength=630, justify="left").pack(anchor="w", pady=(4, 10))
        controls = tk.Frame(win, bg="white")
        controls.pack(fill="x")
        ttk.Combobox(controls, state="readonly", values=("deny", "allow"), width=7,
                     textvariable=self.action).pack(side="left")
        ttk.Label(controls, text="IP or CIDR").pack(side="left", padx=(12, 5))
        self.entry = ttk.Entry(controls, textvariable=self.address, width=20)
        self.entry.pack(side="left", expand=True, fill="x")
        ttk.Label(controls, text="Port or range").pack(side="left", padx=(12, 5))
        ttk.Entry(controls, textvariable=self.port, width=11).pack(side="left")
        self.broaden = ttk.Checkbutton(win, text="Include all components and versions of this harness",
                                       variable=self.family)
        self.broaden.pack(anchor="w", pady=(8, 2))
        self.scope = parent.label(win, "", wraplength=630, justify="left", size=12)
        self.scope.pack(anchor="w")
        self.totals = parent.label(win, "", size=14, bold=True, fg="#086b65", wraplength=630, justify="left")
        self.totals.pack(anchor="w", pady=(10, 4))
        self.health = parent.label(win, "", size=12, wraplength=630, justify="left")
        self.health.pack(anchor="w", pady=(0, 8))
        bar = tk.Frame(win, bg="white")
        bar.pack(fill="x", side="bottom", pady=(10, 0))
        ttk.Button(bar, text="Close", command=win.destroy).pack(side="right")
        self.save_button = ttk.Button(bar, text="Save private draft…", command=self.save)
        self.save_button.pack(side="right", padx=8)
        ttk.Button(bar, text="Refresh", command=self.refresh).pack(side="right")
        self.notice = parent.label(bar, "No rule active", size=12, wraplength=240, justify="left")
        self.notice.pack(side="left")
        self.detail = tk.Text(win, height=6, state="disabled", wrap="word", borderwidth=0,
                              padx=10, pady=8, bg="#eff4f7", fg="#182b3d", font=(parent.font, -13))
        scroll = ttk.Scrollbar(win, command=self.detail.yview)
        scroll.pack(side="right", fill="y")
        readable(self.detail)
        self.detail.configure(yscrollcommand=scroll.set)
        self.detail.pack(fill="both", expand=True)
        for var in (self.action, self.address, self.port, self.family):
            var.trace_add("write", self.invalidate)
        win.bind("<Return>", lambda _: self.refresh())
        win.bind("<Escape>", lambda _: win.destroy())
        self.refresh()

    def invalidate(self, *_):
        self.document = None
        self.save_button.configure(state="disabled")
        self.notice.configure(text="No rule active")
        self.totals.configure(text="Press Return or Refresh to preview changes")
        self.scope.configure(text="")
        self.health.configure(text="")
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.configure(state="disabled")

    def refresh(self):
        self.invalidate()
        try:
            document = policy.draft(self.peer, self.profile, self.address.get(), self.port.get(),
                                    self.action.get(), self.family.get())
        except ValueError:
            self.totals.configure(text="Invalid scope · use a network and port range containing the selected peer.")
            self.health.configure(text="Use a canonical IP or network and ports 1–65535, for example 443 or 400-500. "
                                       "An exact component needs an available, valid owner and profile.")
            return
        snapshot, gaps, unresolved = self.session.preview_snapshot()
        simulation, matches, omitted = policy.affected(document, snapshot)
        self.document = document
        rule = document["rules"][0]
        owner = "All components and versions" if self.family.get() else (
            f"Component {rule['component']}   ·   Version {rule.get('version', 'unrestricted')}   ·   "
            f"Image {rule.get('image', 'unrestricted')}")
        self.scope.configure(text=owner)
        counts = simulation.counts
        self.totals.configure(text=f"{counts['observations']:,} in address and port scope   ·   "
                             f"{counts['matched']:,} matched   ·   {counts['changed']:,} changed vs allow   ·   "
                             f"{counts['Indeterminate']:,} indeterminate")
        self.health.configure(text=f"Watch snapshot   ·   {gaps:,} gap notices   ·   {unresolved:,} unresolved   ·   "
                              f"{omitted:,} omitted   ·   Default allow")
        lines = ["App identity is inferred. A shared address may carry unrelated services.",
                 "This draft has no expiry. Only the first observation supplies decision evidence."]
        if "/" in rule["ip"] or isinstance(rule["port"], list) or self.family.get():
            lines.insert(0, "Review the broader scope before saving.")
        if not matches:
            lines.append("No first observations in range. Socket I/O alone cannot establish a connection attempt.")
        for (ip, port, component, outcome), count in matches.most_common():
            addr = f"[{ip}]" if ":" in ip else ip
            lines.append(f"{count:,} × {addr}:{port}   ·   {component or 'unknown'}   ·   {outcome}")
        self.detail.configure(state="normal")
        self.detail.insert("1.0", "\n\n".join(lines))
        self.detail.configure(state="disabled")
        self.save_button.configure(state="normal")

    def save(self):
        document = self.document
        if not document:
            return
        path = filedialog.asksaveasfilename(parent=self.window, title="Save a private preview draft",
                                             defaultextension=".json", initialfile="preview.json")
        if not path or not self.window.winfo_exists():
            return
        try:
            policy.save_draft(Path(path), document)
        except (OSError, ValueError):
            self.notice.configure(text="Save failed. Choose a new local filename.")
        else:
            self.notice.configure(text="Draft saved. No rule active.")
