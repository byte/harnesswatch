"""Foreground Tk dashboard. No web server, external resources or saved UI state."""
import sys
import threading
import time

import network_ranges
import tray

from dashboard_model import Session, size, stamp
from reports import APPS, CONTEXT, SIGNALS, owner_label


INK = "#182b3d"
MUTED = "#526579"
NAVY = "#112c3c"
TEAL = "#086b65"
MINT = "#95ead3"
PAPER = "#ffffff"
WASH = "#eff4f7"
LINE = "#d8e3e9"
AMBER = "#8d470d"
ALL = "All harnesses"
TABS = ("Connections", "Evidence", "Coverage", "Inbox")
AGES = {"Any time": None, "Last 1 min": 60, "Last 5 min": 300, "Last hour": 3600}


def endpoint(key):
    _, host, port, _ = key
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def peer_totals(p):
    proto = p.key[3]
    totals = []
    if p.flows:
        totals.append(f"{p.flows:,} observed flows   ·   TCP growth   ↑ {size(p.sent)}   ↓ {size(p.received)}"
                      if proto.startswith("tcp") else f"{p.flows:,} observed socket peers")
    if proto.startswith("tcp"):
        states = [f"{label} {n:,}" for label, n in (
            ("attempts", p.attempts), ("established", p.connected), ("closed", p.closed)) if n]
        if states:
            totals.append("TCP observations   " + "   ·   ".join(states))
        if not p.flows and (p.sent is not None or p.received is not None):
            totals.append(f"TCP socket I/O   Written {size(p.sent)}   Read {size(p.received)}   ·   Delivery unknown")
    elif p.attempts:
        measured = p.attempts - p.missing_sizes
        totals.append(f"UDP send attempts {p.attempts:,}   ·   Sizes known for {measured:,}/{p.attempts:,}"
                      f"   ·   {size(p.attempted)} attempted   ·   Receipt unknown")
    if p.permitted or p.blocked:
        decisions = [f"{label} {n:,}" for label, n in (
            ("permitted", p.permitted), ("blocked", p.blocked)) if n]
        totals.append("Windows decisions   " + "   ·   ".join(decisions) + "   ·   Delivery unknown")
    if p.flows and proto.startswith("udp"):
        totals.append("UDP   A socket peer can be cached. Socket totals are not assigned to this address.")
    elif p.flows:
        totals.append(f"First readings   Sent {size(p.initial_sent)}   Received {size(p.initial_received)}"
                      "   ·   May include earlier activity")
    if p.incomplete:
        totals.append("Some byte readings were interrupted.")
    return totals


def peer_text(p):
    app, ip, port, proto = p.key
    owner, dest = p.owner, p.destination
    lines = [f"{app}   /   {endpoint(p.key)}   ·   {proto.upper()}",
             f"First seen {p.first}     Last seen {p.last}     {p.events:,} records",
             "Changes   " + (", ".join(p.changes) or "None flagged"),
             f"Latest owner   {owner_label(owner)}   ·   {owner.get('confidence') or 'unknown'}"
             f"   ·   {owner.get('method') or 'unknown'}   ·   Version {owner.get('version') or 'unknown'}"]
    lines[2:2] = peer_totals(p)
    for label in reversed(p.builds):
        lines.insert(3, label)
    if p.process_label or owner.get("role") == "tool":
        parents = list(owner.get("parents") or ())
        if parents and owner.get("parent"):
            parents[0] += f" P{owner['parent']}"
        child = app
        if owner.get("role") == "tool":
            child, _, runner = owner_label(owner).partition(" via ")
            if runner:
                parents.insert(0, "Tool child " + runner)
            lines.append("Tool role inferred from the local map. Rule preview unavailable for this owner.")
        chain = [*reversed(parents), f"{child} {p.process_label}".strip(), endpoint(p.key)]
        lines.insert(1, ("Observed path   " if p.process_label else "Latest observed path   ") + " → ".join(chain))
        if p.process_label:
            lines.append("Activity observed   " + (", ".join(p.outcomes) or "Outcome unknown"))
        if not parents:
            lines.append("Parent unknown. The initiating tool may be different.")
    elif owner.get("parents"):
        lines.append("Latest observed chain   " + " → ".join([*reversed(owner["parents"]), app]))
    if "cgroup_token" in owner:
        group = owner["cgroup_token"]
        lines.append(("Linux task cgroup   " if p.process_label else "Latest Linux task cgroup   ") +
                     (f"G{group}" if group else "Unknown") +
                     "   ·   Current network namespace   ·   Container identity unknown")
    if owner.get("role") == "shared":
        lines.append("Shared host   The initiating client is unknown.")
    lines.append(f"Destination evidence   {dest.get('method') or 'Unknown'}   ·   {dest.get('confidence') or 'unknown'}")
    if p.network:
        lines.append(p.network.describe(network_ranges.today()))
    if dest.get("observed"):
        lines.append("Destination observed   " + dest["observed"])
    for field in CONTEXT:
        lines.append(f"{field.title()}   {dest.get(field) or 'Unknown'}")
    lines.extend(p.notes)
    if dest.get("expires"):
        lines.append("Annotation expires   " + dest["expires"])
    limit = f"   ·   Last {len(p.recent)} of {p.events:,}" if p.events > len(p.recent) else ""
    lines.append("Recent activity   ·   Newest first" + limit)
    lines.extend(f"{at}     {event}" for at, event in p.recent)
    return lines


def evidence_badge(signals):
    risks = []
    if any(s.sensitive for s in signals):
        risks.append("Title risk")
    if any(s.sharing for s in signals):
        risks.append("Share log")
    suffix = "Title + share" if len(risks) == 2 else "".join(risks)
    return f"Evidence  {len(signals)}" + ("  ·  " + suffix if suffix else "")


def priority_evidence(signals):
    """Newest flagged groups first, with newly discovered records before history."""
    def rank(signal):
        if signal.sensitive or signal.sharing:
            return 0 if signal.origin == "New record" else 1
        return 2

    return sorted(reversed(signals), key=rank)


def hidden_flags(signals, visible):
    return [(s.app, s.origin, s.summary) for s in priority_evidence(signals)
            if (s.sensitive or s.sharing) and (s.app, s.origin, s.summary) not in visible]


def empty_connections(app, data, grouped):
    # Groups and destinations have independent retention limits.
    items = data["groups"].values() if grouped else data["peers"]
    if any(app in (ALL, p.key[0]) for p in items):
        return "No connections match these filters"
    hints = data["owner_hints"]
    unresolved = sum(hints.values()) if app == ALL else hints.get(app, 0)
    missing = any(no_peer and app in (ALL, name) for name, no_peer in data["udp"])
    bound = any(peak and app in (ALL, name) for (name, _), (_, peak) in data["bindings"].items())
    lines = ["No destination groups to show" if grouped else "No destinations to show"]
    if missing or bound:
        lines.append("UDP sockets without a known destination · See Coverage")
    if unresolved:
        label = "Unverified owner notices" if app == ALL else "Unverified name matches"
        lines.append(f"{label} · {unresolved:,} · See Inbox")
    if any(app in (ALL, s.app) for s in data["signals"]):
        lines.append("Local records in Evidence cannot confirm delivery")
    if len(lines) == 1:
        lines.append("Connections can go unseen · See Coverage")
    return "\n".join(lines)


def empty_evidence(app, data, args):
    if app in APPS and not SIGNALS[app]:
        return "Network only · No local checks for this harness"
    if args.network_only:
        return "Local checks are off for this watch"
    if args.opencode_log and app not in (ALL, "OpenCode"):
        return "Only the OpenCode log is being checked"
    if any(s.app == app or app == ALL for s in data["signals"]):
        return "No local records match these filters"
    checks = source_states(app, data)
    if not checks:
        return "No local check reported yet · See Coverage"
    if any(state != "checked" for state in checks) or any(
            app in (ALL, name) for name in data["partial_logs"]):
        return "Local checks incomplete · See Coverage"
    return "No recognized records in checked sources"


def source_states(app, data):
    return [c["state"] for name, c in data["checks"].items()
            if app == ALL or name.startswith(app + " ") or
            (app == "Claude" and name == "Chrome Default Claude Sift")]


def harness_note(app, data, args):
    """Summarize the last diagnostic report independently of network filters."""
    if app == ALL:
        return "TCP growth or socket I/O only. First readings appear below.  — means unknown."
    if not SIGNALS[app] or args.network_only or (args.opencode_log and app != "OpenCode"):
        return "Network only for this harness  ·  TCP growth or socket I/O  ·  — means unknown"
    checks = source_states(app, data)
    if not checks:
        status = "No local check reported"
    elif len(checks) == 1:
        status = "Local source " + checks[0]
    else:
        status = f"Last checks {checks.count('checked')}/{len(checks)} readable"
    records = [s for s in data["signals"] if s.app == app]
    new = sum(s.count for s in records if s.origin == "New record")
    past = sum(s.count for s in records if s.origin == "History")
    label = "Partial log" if app in data.get("partial_logs", ()) else "Local records"
    return f"{status}  ·  {label} {new:,} new, {past:,} historical  ·  TCP growth or I/O only"


def evidence_label(s):
    if s.signal not in ("sift-cache", "sift-chrome"):
        return s.summary.split(" | ")[0]
    source = "Chrome Default" if s.signal == "sift-chrome" else "Desktop"
    title = {"sensitive": "possible chat title", "generic": "generic title",
             "empty": "empty title", "absent": "no title field", None: "title unknown"}
    return f"{source} Sift · {title[s.title_state]}"


def evidence_text(s):
    lines = [f"{s.app}   /   {s.origin}   ·   {s.count:,} records", s.summary,
             "Last detected   " + s.times.discovery["last"].isoformat(timespec="seconds")]
    if s.signal in ("sift-cache", "sift-chrome"):
        lines.insert(1, evidence_label(s) + "   ·   Title values hidden")
    if s.times.basis:
        span = s.times.retained
        dates = " through ".join(span[k].isoformat(timespec="seconds") for k in ("first", "last")) if span else "Unknown"
        lines.append(s.times.basis + "   " + dates + ("   ·   Partial dates" if span and s.times.incomplete else ""))
    lines.extend(s.notes)
    if s.changed:
        lines.append("Changed since the reference")
    lines.append("Local evidence only. No connection or successful upload is inferred from timing.")
    return lines


def binding_rows(data):
    coverage = data["coverage"]
    for (app, proto), (count, peak) in sorted(data["bindings"].items()):
        state = coverage.get(proto + "-bindings", {}).get("status", "untested")
        if coverage.get("collector", {}).get("status") == "unavailable":
            state = "unavailable"
        title = f"{app} {proto.upper()}"
        latest = f"Last matched {count:,}" if count else "No match reported"
        if state != "sampled":
            latest = "Count unavailable"
        note = f"{latest}   ·   Peak {peak:,}   ·   Sends unknown"
        cells = (title, "Bound only" if state == "sampled" else state, note)
        lines = [title + "   /   UDP bindings without a visible peer", note,
                 "Sampled socket counts can miss short bindings or owners.",
                 "A binding reveals no destination, bytes or evidence of a send."]
        if app == "shared ChatGPT host":
            lines.append("The initiating client is unknown.")
        yield ("bindings", app, proto), cells, "" if state == "sampled" else "issue", lambda lines=lines: lines


def udp_text(app, missing, totals):
    label = "Peer unavailable" if missing else "Socket address may be cached"
    return [f"{app}   /   UDP sockets   ·   {label}",
            f"First readings   Sent {size(totals['initial_sent'])}   Received {size(totals['initial_received'])}",
            f"Observed growth   Sent {size(totals['sent_growth'])}   Received {size(totals['received_growth'])}",
            f"Interrupted or missing readings {totals['incomplete_counter_observations']:,}"
            f"   ·   Continued readings skipped {totals['continued_readings']:,}",
            "All matching sockets this watch. First readings can predate capture or repeat after a gap.",
            "Local traffic is possible. These counters cannot identify a datagram recipient or confirm delivery."]


def alert_text(alert, peers=None, udp=None):
    action, totals = [], []
    if alert.target:
        view, key = alert.target
        if view == "Connections" and peers is not None:
            peer = peers.get(key)
            if peer:
                totals = [f"Current totals   ·   All {alert.app} owners at this endpoint",
                          *peer_totals(peer)]
            else:
                totals = ["Endpoint totals no longer retained."]
        if view == "Coverage" and key and udp and key[0] == "udp":
            values = udp.get((alert.app, True))
            if values:
                totals = udp_text(alert.app, True, values)
        detail = {"Connections": "all observed owners at this endpoint",
                  "Evidence": "this local evidence group", "Coverage": "session coverage"}[view]
        action.append("Return or double-click to open " + detail + ".")
    return [f"{alert.app}   /   {alert.reason}", *action,
            f"First detected {alert.first}     Last {alert.last}     {alert.count:,} records",
            "Observe only   ·   No HarnessWatch rule applied", *alert.lines, *totals,
            "Recent detections   ·   Newest first", *alert.recent]


def reading_summary(view, state, health, lines, empty=""):
    title = f"HarnessWatch · {state} · {view}"
    body = "\n".join([health, *(lines or [empty or "No selection"])])
    if len(body) > 640:
        body = body[:640].rstrip() + "…\nMore in the inspector."
    return title, body


def readable(widget):
    """Keep a read-only text area reachable, scrollable and escapable by keyboard."""
    widget.configure(takefocus=True, highlightthickness=2, highlightcolor="#003c98",
                     highlightbackground="#657789", selectforeground=PAPER, selectbackground=NAVY)

    def traverse(back):
        target = widget.tk_focusPrev() if back else widget.tk_focusNext()
        if target:
            target.focus_set()
        return "break"

    widget.bind("<Tab>", lambda _: traverse(False))
    widget.bind("<Shift-Tab>", lambda _: traverse(True))
    if sys.platform.startswith("linux"):
        widget.bind("<ISO_Left_Tab>", lambda _: traverse(True))


class Dashboard:
    def __init__(self, root, args, collect):
        self.root = root
        self.args = args
        self.collect = collect
        self.session = None
        self.worker = None
        self.closing = False
        self.chart = None
        self.preview = None
        self.view = TABS[0]
        self.app = ALL
        self.version = -1
        self.coverage_pulse = None
        self.snapshot = None
        self.details = {}
        self.visible_detail = None
        self.reading = None
        self.search = tk.StringVar()
        self.protocol = tk.StringVar(value="All protocols")
        self.changes = tk.BooleanVar()
        self.by_process = tk.BooleanVar()
        self.filters_at = 0
        self.font = {"darwin": "Helvetica Neue", "win32": "Segoe UI"}.get(sys.platform, "DejaVu Sans")
        self.controls = None
        self.pins = None
        self.build()
        self.launcher = tray.Launcher(root, args.tray)
        self.start()
        root.after_idle(self.tick)

    def label(self, parent, text, fg=INK, bg=PAPER, size=13, bold=False, **kwargs):
        return tk.Label(parent, text=text, bg=bg, fg=fg, bd=0, padx=0, pady=0,
                        font=(self.font, -size, "bold" if bold else "normal"), **kwargs)

    def build(self):
        root = self.root
        root.title("HarnessWatch")
        root.configure(bg=WASH)
        root.geometry(f"{min(1170, root.winfo_screenwidth()-40)}x{min(780, root.winfo_screenheight()-85)}")
        root.minsize(900, 585)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.style = style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", font=(self.font, -13), foreground=INK, background=PAPER)
        style.configure("TButton", borderwidth=1, bordercolor="#657789", relief="flat",
                        lightcolor=PAPER, darkcolor=PAPER, padding=(10, 7))
        style.map("TButton", background=[("pressed", "#c5e5df"), ("active", WASH)],
                  bordercolor=[("focus", "#003c98")], focuscolor=[("focus", "#003c98")])
        style.configure("Selected.TButton", background=TEAL, foreground=PAPER,
                        bordercolor=TEAL, lightcolor=TEAL, darkcolor=TEAL)
        style.map("Selected.TButton", background=[("active", "#085d59")], focuscolor=[("focus", PAPER)])
        for button in ("Rail.TButton", "Rail.Selected.TButton"):
            style.configure(button, padding=(8, 2))
        style.configure("Treeview", background=PAPER, fieldbackground=PAPER, rowheight=34,
                        borderwidth=0, font=(self.font, -13))
        style.map("Treeview", foreground=[("selected", PAPER)],
                  background=[("selected", "focus", "#003c98"), ("selected", NAVY)])
        style.configure("Treeview.Heading", padding=(6, 8), relief="flat",
                        background=WASH, foreground=MUTED, font=(self.font, -12, "bold"))
        style.configure("TEntry", padding=6, fieldbackground=PAPER, bordercolor="#657789")
        style.configure("TCombobox", padding=5)
        top = tk.Frame(root, bg=NAVY, padx=20, pady=15)
        top.pack(fill="x")
        icon = tk.Canvas(top, width=36, height=36, bg=NAVY, highlightthickness=0)
        icon.pack(side="left", padx=(0, 10))
        icon.create_oval(2, 2, 34, 34, outline=MINT, width=2)
        icon.create_line(5, 19, 12, 19, 16, 10, 21, 26, 25, 17, 31, 17, fill=MINT, width=2)
        self.label(top, "HarnessWatch", PAPER, NAVY, 20, True).pack(side="left")
        self.badge = self.label(top, "Starting", MINT, NAVY, 14, True)
        self.badge.pack(side="left", padx=(25, 12))
        self.clock = self.label(top, "", "#c4d5dc", NAVY, 12)
        self.clock.pack(side="left")
        ttk.Button(top, text="Stop & close", command=self.close).pack(side="right")
        self.pause = ttk.Button(top, text="Pause", command=self.toggle)
        self.pause.pack(side="right", padx=8)
        self.activity = ttk.Button(top, text="Activity", command=self.show_chart)
        self.activity.pack(side="right")

        body = tk.Frame(root, bg=WASH)
        body.pack(fill="both", expand=True, padx=16, pady=(16, 0))
        rail = tk.Frame(body, bg=PAPER, padx=13, pady=11, width=182)
        rail.pack(side="left", fill="y", padx=(0, 14))
        rail.pack_propagate(False)
        self.label(rail, "HARNESSES", MUTED, size=11, bold=True).pack(anchor="w", pady=(0, 6))
        self.filters = {}
        for app in (ALL, *APPS):
            button = ttk.Button(rail, text=app, style="Rail.TButton", command=lambda a=app: self.choose(a))
            button.pack(fill="x", pady=1)
            self.filters[app] = button
        ttk.Button(rail, text="Quick controls", style="Rail.TButton", command=self.quick).pack(fill="x", pady=(6, 0))
        self.label(rail, "WATCH SCOPE", MUTED, size=11, bold=True).pack(anchor="w", pady=(9, 4))
        scope = "Public + local" if self.args.include_local else "Public peers"
        checks = ("Network only" if self.args.network_only else "OpenCode log"
                  if self.args.opencode_log else "Local diagnostics")
        if self.args.upload_alert:
            checks += "\nAlert at " + size(self.args.upload_alert)
        self.label(rail, "Observe only\n" + scope + "\n" + checks, anchor="w",
                   justify="left", size=13).pack(anchor="w")
        self.rail_note = self.label(rail, "", MUTED, justify="left", wraplength=148, size=12)
        self.rail_note.pack(side="bottom", anchor="w")

        main = tk.Frame(body, bg=PAPER, padx=16, pady=13)
        main.pack(side="left", fill="both", expand=True)
        bar = tk.Frame(main, bg=PAPER)
        bar.pack(fill="x", pady=(0, 11))
        self.tabs = {}
        for tab in TABS:
            button = ttk.Button(bar, text=tab, width=0, command=lambda name=tab: self.switch(name))
            button.pack(side="left", padx=(0, 5))
            self.tabs[tab] = button
        find = tk.Frame(bar, bg=PAPER)
        find.pack(side="right")
        self.find_label = self.label(find, "Find", MUTED)
        self.find_label.pack(side="left", padx=(5, 6))
        self.search_box = ttk.Entry(find, width=14, textvariable=self.search)
        self.search_box.pack(side="left", fill="x", expand=True)
        tools = tk.Frame(main, bg=PAPER)
        tools.pack(fill="x", pady=(1, 10))
        self.title = self.label(tools, "", size=16, bold=True, width=1, anchor="w")
        self.title.pack(side="left", fill="x", expand=True)
        self.protocol_box = ttk.Combobox(tools, state="readonly", textvariable=self.protocol,
                                         values=("All protocols", "TCP", "UDP"), width=13)
        self.protocol_box.pack(side="right")
        self.changes_box = ttk.Checkbutton(tools, variable=self.changes, text="Changes only")
        self.changes_box.pack(side="right", padx=12)
        self.preview_button = ttk.Button(tools, text="Preview rule", command=self.show_preview)
        self.group_button = ttk.Checkbutton(tools, variable=self.by_process, text="By process",
                                            command=self.regroup)
        self.extra = tk.Frame(main, bg=PAPER)
        self.selectors = []
        for col, name in enumerate(("Process", "Component", "Confidence", "Purpose", "Outcome", "Time")):
            self.extra.columnconfigure(col, weight=1, uniform="filter")
            self.label(self.extra, name, MUTED, size=11).grid(row=0, column=col, sticky="w")
            box = ttk.Combobox(self.extra, width=5, state="readonly", values=tuple(AGES) if col == 5 else ("(All)",))
            box.current(0)
            box.grid(row=1, column=col, sticky="ew", padx=(0, 4))
            box.bind("<<ComboboxSelected>>", lambda _: self.refresh())
            self.selectors.append(box)
        self.upgrade = tk.BooleanVar()
        self.upgrade_box = ttk.Checkbutton(self.extra, text="Version changed", variable=self.upgrade,
                                            command=self.refresh, state="normal" if self.args.baseline else "disabled")
        self.upgrade_box.grid(row=1, column=6)
        self.mute_button = ttk.Button(tools, text="Mute info", command=self.mute)
        self.read_button = ttk.Button(tools, text="Mark all read", command=self.mark_read)
        self.reveal_button = ttk.Button(tools, command=self.reveal_flags)
        self.note = self.label(main, "", MUTED, anchor="w", justify="left", size=12)
        self.note.pack(fill="x", pady=(0, 10))
        panes = ttk.Panedwindow(main, orient="vertical")
        panes.pack(fill="both", expand=True)
        grid = tk.Frame(panes, bg=PAPER)
        panes.add(grid, weight=3)
        self.table = ttk.Treeview(grid, show="headings", selectmode="browse", height=7)
        scroll = ttk.Scrollbar(grid, command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.table.pack(fill="both", expand=True)
        self.table.tag_configure("change", foreground=TEAL, font=(self.font, -13, "bold"))
        self.table.tag_configure("issue", foreground=AMBER)
        self.empty = self.label(grid, "", MUTED, justify="center")
        self.table.bind("<<TreeviewSelect>>", self.inspect)
        self.table.bind("<Configure>", self.fit_table)
        self.table.bind("<Return>", self.drill_down)
        self.table.bind("<Double-Button-1>", self.drill_down)
        inspector = tk.Frame(panes, bg=WASH)
        panes.add(inspector, weight=2)
        self.text = tk.Text(inspector, wrap="word", height=8, width=42, padx=14, pady=10, borderwidth=0,
                            bg=WASH, fg=INK, font=(self.font, -13), spacing3=4, state="disabled",
                            highlightthickness=1, highlightbackground=LINE, highlightcolor=TEAL)
        scroll = ttk.Scrollbar(inspector, command=self.text.yview)
        self.text.configure(yscrollcommand=scroll.set)
        readable(self.text)
        self.text.bind("<FocusIn>", self.begin_reading)
        self.text.bind("<FocusOut>", self.end_reading)
        self.text.bind("<Escape>", lambda _: self.table.focus_set())
        self.text.tag_configure("title", font=(self.font, -15, "bold"), spacing3=7, foreground=TEAL)
        scroll.pack(side="right", fill="y")
        self.text.pack(fill="both", expand=True)
        self.footer = self.label(root, "Preparing collector…", MUTED, WASH, 12, anchor="w")
        self.footer.pack(before=body, side="bottom", fill="x", padx=18, pady=7)
        for var in (self.search, self.protocol, self.changes):
            var.trace_add("write", lambda *_: self.refresh())
        modifier = "Command" if sys.platform == "darwin" else "Control"
        root.bind("<F6>", self.move_focus)
        root.bind("<Shift-F6>", lambda e: self.move_focus(e, -1))
        for key, action in (("i", self.text.focus_set), ("r", self.read_selection), ("f", self.search_box.focus_set),
                            ("p", self.toggle), ("w", self.close),
                            ("k", self.quick), ("b", self.review_pins)):
            root.bind(f"<{modifier}-{key}>", lambda _, fn=action: fn())
        for i, tab in enumerate(TABS, 1):
            root.bind(f"<{modifier}-{i}>", lambda _, name=tab: self.switch(name))
        self.switch(self.view)

    def read_selection(self):
        # Tk's own controls can expose no accessible text on macOS. Request
        # a standard system dialog only on explicit input. Capture runs separately.
        from tkinter import messagebox
        selected = self.table.selection()
        item = selected[0] if selected else None
        lines = self.details[item][1]() if item in self.details else []
        if self.reveal_button.winfo_manager():
            lines = [self.reveal_button.cget("text") + " to clear filters.", *(lines or [self.empty.cget("text")])]
        title, body = reading_summary(self.view, self.badge.cget("text"), self.footer.cget("text"),
                                      lines, self.empty.cget("text"))
        messagebox.showinfo(title="HarnessWatch", message=title, detail=body, parent=self.root)

    def move_focus(self, event, step=1):
        areas = (self.search_box, self.table, self.text)
        i = areas.index(event.widget) if event.widget in areas else (0 if step < 0 else -1)
        areas[(i + step) % len(areas)].focus_set()
        return "break"

    def begin_reading(self, event):
        if self.closing or self.reading is not None:
            return
        selected = self.table.selection()
        item = selected[0] if selected else None
        self.reading = (self.view, item)
        self.inspect()

    def end_reading(self, event=None):
        if self.reading is not None:
            self.reading = None
            if not self.closing:
                self.inspect()

    def quick(self):
        if self.closing:
            return
        if self.controls is None:
            from quick_controls import Controls
            self.controls = Controls(self)
        self.controls.open()

    def review_pins(self):
        if self.closing:
            return
        if not self.pins:
            from pin_window import PinWindow
            self.pins = PinWindow(self)
        self.pins.window.lift()

    def clear_preview(self):
        if self.preview and self.preview.window.winfo_exists():
            self.preview.window.destroy()
        self.preview = None

    def grouped(self):
        return self.view == "Connections" and self.by_process.get()

    def drill_down(self, event):
        if self.grouped() or self.view not in ("Connections", "Inbox"):
            return
        selected = self.table.selection()
        item = self.table.identify_row(event.y) if event.num == 1 else selected[0] if selected else None
        if item not in self.details:
            return
        key = self.details[item][0]
        if self.view == "Inbox":
            alert = next((a for a in self.snapshot["alerts"] if a.number == key), None)
            if not alert or not alert.target:
                return
            view, key = alert.target
            if view == "Coverage":
                self.switch(view)
                if key:
                    self.select_row(key)
                return
            if view == "Evidence":
                # Match the exact redacted group, never a peer observed near its timestamp.
                if not any((s.app, s.origin, s.summary) == key for s in self.snapshot["signals"]):
                    self.note.configure(text="This evidence group is no longer retained. See the original alert.")
                    return
                self.app = alert.app
                self.changes.set(False)
                self.switch(view)
                if not self.select_row(key):
                    self.switch("Inbox")
                    self.note.configure(text="This evidence group is no longer retained. See the original alert.")
                return
            self.changes.set(False)
        self.app = key[0]
        self.search.set("=" + endpoint(key))
        self.protocol.set(key[3][:3].upper())
        for box in self.selectors:
            box.current(0)
        self.upgrade.set(False)
        self.by_process.set(True)
        self.regroup()

    def regroup(self):
        self.switch("Connections", keep_query=True)

    def selected_peer(self):
        selected = self.table.selection()
        if self.view != "Connections" or not selected or selected[0] not in self.details:
            return
        key = self.details[selected[0]][0]
        peer = (self.snapshot["groups"].get(key) if self.grouped() else
                next((p for p in self.snapshot["peers"] if p.key == key), None))
        if peer and peer.owner.get("role") != "tool":
            return peer

    def show_preview(self):
        peer = self.selected_peer()
        if peer:
            from preview_window import Preview
            self.clear_preview()
            self.preview = Preview(self, peer)

    def show_chart(self):
        if self.chart and self.chart.window.winfo_exists():
            self.chart.window.lift()
        elif not self.closing:
            from activity_window import Chart
            self.chart = Chart(self, self.app)

    def clear_chart(self):
        if self.chart and self.chart.window.winfo_exists():
            self.chart.close()
        self.chart = None

    def start(self):
        self.clear_preview()
        self.clear_chart()
        self.activity.configure(state="normal")
        self.session = session = Session()
        for box in self.selectors:
            box.current(0)
        self.upgrade.set(False)
        self.version = -1
        self.snapshot = None
        self.clear_table()
        self.pause.configure(text="Pause", state="normal")

        def watch():
            try:
                code = self.collect(session)
            except BaseException as exc:
                session.finish(1, "Collector stopped · " + type(exc).__name__)
            else:
                session.finish(code, None if not code else "Check coverage, permissions and input settings.")

        self.worker = threading.Thread(target=watch, name="watch")
        self.worker.start()

    def toggle(self):
        if self.closing:
            return
        if self.worker.is_alive():
            self.session.stop.set()
            self.pause.configure(text="Pausing…", state="disabled")
        elif not self.args.save:
            self.start()

    def close(self):
        self.closing = True
        self.launcher.close()
        if self.controls:
            self.controls.window.withdraw()
        self.clear_preview()
        self.clear_chart()
        self.activity.configure(state="disabled")
        self.session.stop.set()
        self.pause.configure(state="disabled")

    def clear_table(self):
        self.reading = None
        self.details.clear()
        self.reveal_button.pack_forget()
        self.table.delete(*self.table.get_children())
        self.inspect()

    def choose(self, app):
        self.app = app
        self.refresh()

    def mute(self):
        if self.app in APPS:
            self.session.mute(self.app)
            self.snapshot = self.session.snapshot(self.grouped())
            self.refresh()

    def reveal_flags(self):
        if self.view != "Evidence" or not self.snapshot:
            return
        hidden = hidden_flags(self.snapshot["signals"], {key for key, _ in self.details.values()})
        if not hidden:
            return
        self.app = ALL
        self.changes.set(False)
        self.search.set("")
        self.select_row(hidden[0])

    def select_row(self, key):
        match = next((item for item, (ref, _) in self.details.items() if ref == key), None)
        if not match:
            return False
        self.table.selection_set(match)
        self.table.focus(match)
        self.table.see(match)
        self.table.focus_set()
        self.inspect()
        return True

    def mark_read(self):
        if self.snapshot and self.snapshot["alerts"]:
            self.session.acknowledge(self.snapshot["alerts"][0].number)
            self.snapshot = self.session.snapshot(self.grouped())
            self.refresh()

    def fit_table(self, event=None):
        if self.view == "Connections":
            width = event.width if event else self.table.winfo_width()
            # Keep the numeric peer and the range hint visible at minimum size.
            # The inspector also displays both sighting times.
            visible = (0, 1, 7, 2, 3, 4, 5) + ((6,) if width >= 760 else ())
            self.table.configure(displaycolumns=visible)

    def switch(self, tab, keep_query=False):
        self.view = tab
        self.clear_table()
        for name, button in self.tabs.items():
            button.configure(style="Selected.TButton" if name == tab else "TButton")
        columns = {
            "Connections": [("Harness", 84), ("Destination", 163), ("Protocol", 69),
                            ("Sent ↑", 64), ("Received ↓", 84), ("Latest", 89), ("Time", 75),
                            ("Range hint", 84)],
            "Evidence": [("Harness", 100), ("Source", 100), ("Local signal", 330), ("Records", 78), ("Found", 85)],
            "Inbox": [("Harness", 105), ("Reason", 300), ("Records", 85), ("Last", 100)],
            "Coverage": [("Source", 150), ("State", 122), ("Observation", 385)]
        }[tab]
        self.extra.pack_forget()
        if self.grouped():
            columns[5] = ("Process", 95)
            self.extra.pack(before=self.note, fill="x", pady=(0, 6))
        if self.session:
            self.snapshot = self.session.snapshot(self.grouped())
        self.table.configure(displaycolumns="#all")
        self.table.configure(columns=[h for h, _ in columns])
        for name, width in columns:
            self.table.heading(name, text=name)
            self.table.column(name, width=width, minwidth=55, anchor="w")
        self.fit_table()
        self.preview_button.pack_forget()
        self.group_button.pack_forget()
        for control in (self.protocol_box, self.changes_box, self.read_button, self.mute_button, self.reveal_button):
            control.pack_forget()
        if tab == "Inbox":
            self.read_button.pack(side="right")
            self.mute_button.pack(side="right", padx=8)
        else:
            if tab != "Evidence":
                self.protocol_box.pack(side="right")
            self.changes_box.pack(side="right", padx=12)
            if tab == "Connections":
                self.preview_button.pack(side="right")
                self.group_button.pack(side="right", padx=6)
        self.protocol_box.configure(state="readonly" if tab == TABS[0] else "disabled")
        self.changes_box.configure(state="disabled" if tab == TABS[2] or not self.args.baseline else "normal")
        if not keep_query:
            self.search.set("")
        self.refresh()

    def matching_groups(self):
        groups = self.snapshot["groups"]
        choices = [set() for _ in self.selectors[:5]]
        for p in groups.values():
            if self.app not in (ALL, p.key[0]):
                continue
            for values, option in zip(choices, p.options()):
                values.add(option)
            choices[4].update(p.outcomes or ("Unknown",))
        selected = []
        for box, values in zip(self.selectors, choices):
            old = box.get()
            # Keep a selected filter even if its last observation was evicted.
            if box.current() > 0:
                values.add(old)
            options = ("(All)", *sorted(values))
            if box.cget("values") != options:
                box.configure(values=options)
            selected.append(old if old != "(All)" else None)
        self.filters_at = time.monotonic()
        age = AGES[self.selectors[5].get()]
        since = self.filters_at - age if age else 0
        transition = self.upgrade.get()
        return ((key, p) for key, p in groups.items() if p.matches(selected[:4], selected[4], since, transition))

    def entries(self):
        data = self.snapshot
        only = self.changes.get()
        if self.view == "Connections":
            proto = self.protocol.get()
            today = network_ranges.today()
            entries = self.matching_groups() if self.grouped() else ((p.key, p) for p in data["peers"])
            for key, p in entries:
                app, _, _, transport = p.key
                if self.app not in (ALL, app) or (only and not p.changes):
                    continue
                if proto != "All protocols" and not transport.startswith(proto.lower()):
                    continue
                change = bool(p.changes)
                cells = (app, endpoint(p.key), transport.upper(), size(p.sent), size(p.received),
                         p.process_label or ("Changed" if change else p.activity), stamp(p.last),
                         (p.network.provider if p.network.current(today) else "Outdated") if p.network else "—")
                yield key, cells, "change" if change else "", lambda p=p: peer_text(p)
        elif self.view == "Evidence":
            for s in priority_evidence(data["signals"]):
                if self.app not in (ALL, s.app) or (only and not s.changed):
                    continue
                title = evidence_label(s)
                yield (s.app, s.origin, s.summary), (s.app, s.origin, title, s.count, s.times.discovery["last"].astimezone().strftime("%H:%M:%S")), (
                    "issue" if s.sensitive or s.sharing else "change" if s.changed else ""), lambda s=s: evidence_text(s)
        elif self.view == "Inbox":
            peers = {p.key: p for p in data["peers"]}
            for alert in data["alerts"]:
                if self.app not in (ALL, alert.app) and alert.app != "Monitor":
                    continue
                cells = (alert.app, alert.reason, alert.count, stamp(alert.last))
                yield alert.number, cells, "issue" if alert.important else "", lambda a=alert: alert_text(a, peers, data["udp"])
        else:
            yield from binding_rows(data)
            for (app, missing), totals in sorted(data["udp"].items()):
                lines = udp_text(app, missing, totals)
                state = "No peer" if missing else "Socket only"
                cells = (app + " UDP", state, lines[2])
                yield ("udp", app, missing), cells, "issue" if missing else "", lambda lines=lines: lines
            for i, (when, kind, message) in enumerate(data["notices"]):
                yield ("notice", when, i), (when, kind, message), "issue", (
                    lambda text=message, title=kind: [title, text])
            for name, check in data["checks"].items():
                age = check["last_success_s"]
                note = "No successful check" if age is None else f"Read {age:g}s before the health update"
                attempt = check.get("last_attempt_s")
                details = [f"{name}   /   {check['state']}", note,
                           "No attempt recorded" if attempt is None else
                           f"Last attempt started {attempt:g}s before the health update"]
                yield ("check", name), (name, check["state"], note), "", lambda lines=details: lines
            for name, cell in data["coverage"].items():
                yield ("feature", name), (name, cell["status"], cell["reason"]), "", (
                    lambda a=name, b=cell: [a + "   /   " + b["status"], b["reason"]])

    def refresh(self):
        if self.snapshot is None:
            return
        data = self.snapshot
        count = {app: 0 for app in self.filters}
        for p in data["peers"]:
            count[p.key[0]] += 1
            count[ALL] += 1
        for app, btn in self.filters.items():
            btn.configure(text=f"{app}   {count[app]}",
                          style="Rail.Selected.TButton" if self.app == app else "Rail.TButton")
            btn.configure(state="disabled" if self.view == "Coverage" else "normal")
        badges = data["badges"]
        self.tabs["Inbox"].configure(text=f"Inbox  {badges}" if badges else "Inbox")
        self.mute_button.configure(state="disabled" if self.app == ALL else "normal",
                                   text="Unmute info" if self.app in data["muted"] else "Mute info")
        self.read_button.configure(state="normal" if badges else "disabled")
        # Keep priority evidence visible even when the peer list is filtered.
        self.tabs["Evidence"].configure(text=evidence_badge(data["signals"]))
        query = self.search.get().strip().casefold()
        # Stable row IDs preserve selection and scrolling during live updates.
        rows = {}
        for key, cells, tag, detail in self.entries():
            if self.view == "Connections" and query.startswith("="):
                if query[1:] != cells[1].casefold():
                    continue
            elif (query and query not in " ".join(map(str, cells)).casefold()
                    and query not in " ".join(detail()).casefold()):
                continue
            rows[key] = cells, tag, detail
        hidden = hidden_flags(data["signals"], rows) if self.view == "Evidence" else []
        if hidden:
            self.reveal_button.configure(text=f"Reveal {len(hidden)} hidden flag" + ("s" if len(hidden) > 1 else ""))
            if not self.reveal_button.winfo_manager():
                self.reveal_button.pack(side="right", before=self.changes_box)
        else:
            self.reveal_button.pack_forget()
        for item, (key, _) in list(self.details.items()):
            if key not in rows:
                self.table.delete(item)
                del self.details[item]
        existing = {pair[0]: item for item, pair in self.details.items()}
        for pos, (key, (cells, tag, detail)) in enumerate(rows.items()):
            item = existing.get(key)
            if item:
                self.table.item(item, values=cells, tags=(tag,))
            else:
                item = self.table.insert("", "end", values=cells, tags=(tag,))
            if self.view in ("Inbox", "Evidence"):
                self.table.move(item, "", pos)
            self.details[item] = key, detail
        first = self.table.get_children()[:1]
        if first and not self.table.selection():
            self.table.selection_set(first)
            self.table.focus(first[0])
        if first:
            self.empty.place_forget()
        else:
            if self.view == "Evidence":
                msg = empty_evidence(self.app, data, self.args)
            elif self.view == "Connections":
                msg = empty_connections(self.app, data, self.grouped())
            elif query:
                msg = "No matching rows"
            else:
                msg = {"Inbox": "No matching alerts this watch",
                       "Coverage": "Waiting for the collector"}[self.view]
            self.empty.configure(text=msg, bg=PAPER)
            self.empty.place(relx=.5, rely=.55, anchor="center")
        title = {"Connections": "Destinations", "Evidence": "Local evidence", "Coverage": "Monitor health",
                 "Inbox": "Alerts"}
        if self.grouped():
            title["Connections"] = "Groups"
        self.title.configure(text=f"{title[self.view]}   ·   {len(rows)}")
        self.note.configure(text={
            "Connections": (f"Interval/process · Whole group totals · TCP growth or I/O · {data['group_omissions']} groups omitted"
                            if self.grouped() else harness_note(self.app, data, self.args)),
            "Evidence": ("Reveal clears filters across harnesses. Local records alone cannot confirm delivery." if hidden else
                         "Flags appear first. A log or cache entry cannot identify which connection carried it."),
            "Inbox": f"30s groups. Select a harness to mute informational badges. {data['evicted']} older groups omitted.",
            "Coverage": "Session-wide notices and latest reported capabilities. Unavailable features provide no assurance."
        }[self.view])
        self.inspect()

    def inspect(self, event=None):
        selected = self.table.selection()
        item = selected[0] if selected else None
        self.preview_button.configure(state="normal" if self.selected_peer() else "disabled")
        if self.reading and self.reading != (self.view, item):
            self.reading = None
        if self.reading and self.visible_detail and self.visible_detail[0] == self.reading:
            return
        lines = self.details[item][1]() if item in self.details else [
            "Observation only", "No network rules are active in HarnessWatch. Select a row to inspect its evidence."]
        if self.reading:
            lines = [f"{self.view}   ·   Reading snapshot   ·   Escape returns to live details",
                     self.badge.cget("text"), self.footer.cget("text"), *lines]
        current = self.reading or item, lines
        if self.visible_detail == current:
            return
        pos = self.text.yview()[0] if self.visible_detail and current[0] == self.visible_detail[0] else 0
        self.visible_detail = current
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", lines[0] + "\n", "title")
        self.text.insert("end", "\n".join(lines[1:]))
        self.text.mark_set("insert", "1.0")
        self.text.configure(state="disabled")
        self.text.yview_moveto(pos)

    def tick(self):
        saving = self.pins and self.pins.worker and not self.pins.worker.daemon
        if self.closing and not self.worker.is_alive() and not saving:
            self.root.destroy()
            return
        status = self.session.status()
        state, age, source = status["state"], status["age"], status["source"]
        if self.launcher.poll(state):
            self.quick()
        elif self.controls and self.controls.window.winfo_viewable():
            self.controls.update()
        # Keep health, controls, capture and recording live. Avoid copying
        # thousands of peer groups under the collector lock for a hidden table.
        if self.root.state() in ("iconic", "withdrawn"):
            self.version = -1
            self.root.after(250, self.tick)
            return
        if (self.version != status["revision"] or
                (self.view == "Coverage" and self.coverage_pulse != status["pulse_at"])):
            self.coverage_pulse = status["pulse_at"]
            self.version = status["revision"]
            self.snapshot = self.session.snapshot(self.grouped())
            self.refresh()
        elif (self.grouped() and self.selectors[5].current() > 0
              and time.monotonic() - self.filters_at >= 1):
            self.refresh()
        self.badge.configure(text=f"{state}  ·  {source or 'attaching'}",
                             fg=MINT if state == "Live" else "#ffd593")
        if status["ended"] is not None and not self.worker.is_alive():
            self.pause.configure(text="New watch", state="disabled" if self.args.save else "normal")
            clock = "Ended " + status["ended"]
        else:
            clock = "Waiting for heartbeat" if age is None else f"Heartbeat {age:.1f}s ago"
            if source == "sampled" and status["cadence"] is not None:
                clock += f"  ·  {status['cadence']:.1f}s interval"
        self.clock.configure(text=clock)
        report_status = "Report incomplete" if status["report_incomplete"] else "Report requested"
        scope = report_status if self.args.save else "In memory only"
        if self.chart and self.chart.job:
            file_state = self.chart.job.status()[0]
            scope = "Saving activity" if file_state in ("Recording", "Saving") else "Activity file · " + file_state
            if self.args.save:
                scope += " + report failed" if status["report_incomplete"] else " + report"
        reference = "Comparing baseline" if self.args.baseline else "No baseline"
        self.rail_note.configure(text=f"{reference}\n{scope}\nClosing stops capture")
        unassigned = sum(self.snapshot["unassigned"].values())
        gaps = f"{status['gaps']} gaps"
        if status["evidence_gaps"]:
            gaps += f" ({status['evidence_gaps']} in local checks)"
        health = (f"{gaps}  ·  {status['unresolved']} unresolved  ·  "
                  f"{unassigned} UDP updates with unconfirmed peer  ·  {status['omitted']} omitted")
        if source == "sampled":
            health += "    ·    Short connections may be missed"
        if self.launcher.unavailable:
            health = "Tray unavailable · Use Quick controls    ·    " + health
        message = status["error"] or ("Heartbeat overdue    ·    " if status["stale"] else "") + health
        if status["report_incomplete"]:
            message = "Report incomplete · See Coverage    ·    " + message
        self.footer.configure(text=message,
                              fg=AMBER if state in ("Degraded", "Unavailable") else MUTED)
        self.root.after(250, self.tick)


def window():
    global tk, ttk
    import tkinter as tk
    from tkinter import ttk
    if tk.TkVersion < 8.6:
        raise RuntimeError("Tk 8.6 required")

    class Root(tk.Tk):
        def readprofile(self, *args):
            # No user startup scripts in this observer.
            pass

    return Root(className="HarnessWatch")


def run(args, collect):
    try:
        root = window()
    except (ImportError, RuntimeError):
        print("Dashboard requires Python with Tk 8.6 or later.", file=sys.stderr)
        return 1
    except tk.TclError:
        print("Dashboard requires a graphical desktop.", file=sys.stderr)
        return 1
    failed = False

    def stop_on_error(kind, error, traceback):
        nonlocal failed
        failed = True
        print("Dashboard stopped (" + kind.__name__ + ").", file=sys.stderr)
        root.quit()

    root.report_callback_exception = stop_on_error
    app = Dashboard(root, args, collect)
    try:
        root.mainloop()
    finally:
        app.session.stop.set()
        if app.chart and app.chart.job:
            app.chart.job.close()
        app.launcher.close()
        app.worker.join()
    return 1 if failed else app.session.code or 0
