"""Fixed local diagnostic sources. A successful check does not imply a signal."""
from functools import wraps
import threading
import time


FRESH_SECONDS = 15
MARKERS = ("umber-finch.json", "umber-finch-2.json", "umber-finch-3.json")
SOURCES = {
    "logs": {f"{app} log": (f"{app} log", f"{app} log records")
             for app in ("Claude", "Antigravity", "Amp", "OpenCode")},
    "statsig": {"Codex Statsig database": ("Codex Statsig database",)},
    "worker_markers": {"Claude marker check": MARKERS},
    "summit": {"Claude storage": ("Claude local storage", "Claude tables")},
    "pixels": {"Claude Sift cache": ("Claude desktop cache", "Claude cache entries")},
}
BASE = tuple(name for sources in SOURCES.values() for name in sources)
SOURCES["chrome_pixels"] = {"Chrome Default Claude Sift": ("Chrome Default Claude cache",
                                                         "Chrome Default Claude entries")}
NAMES = tuple(name for sources in SOURCES.values() for name in sources)
STATES = ("checked", "not found", "unavailable", "permission denied", "stale", "pending", "incomplete")


# Older reports predate the OpenCode log. Accept both exact source sets
# with or without the optional Chrome detector.
SOURCE_SETS = tuple(set(names) - omit for names in (BASE, NAMES)
                    for omit in (set(), {"OpenCode log"})) + ({"OpenCode log"},)


class Health:
    def __init__(self, chrome_default=False, opencode_only=False):
        self.sources = {"logs": {"OpenCode log": SOURCES["logs"]["OpenCode log"]}} if opencode_only else SOURCES
        self.chrome_default = chrome_default
        self.lock = threading.Lock()
        self.last = {}
        self.good = {}
        self.errors = {}

    def wrap(self, reader, gaps, denied, absent=()):
        @wraps(reader)
        def scan():
            started = time.monotonic()
            with self.lock:
                for name in self.sources[reader.__name__]:
                    self.last[name] = started
            completed = False
            try:
                result = reader()
                completed = result is not False
                return result
            finally:
                with self.lock:
                    for name, keys in self.sources[reader.__name__].items():
                        if not completed:
                            self.errors[name] = "incomplete"
                        elif any(key in denied for key in keys):
                            self.errors[name] = "permission denied"
                        elif any(key in gaps for key in keys):
                            self.errors[name] = "unavailable"
                        elif any(key in absent for key in keys):
                            self.errors[name] = "not found"
                        else:
                            self.errors.pop(name, None)
                            # Conservatively count time from the start of the read.
                            self.good[name] = started
        return scan

    def snapshot(self, unfinished=()):
        with self.lock:
            now = time.monotonic()
            result = {}
            for reader, sources in self.sources.items():
                if reader == "chrome_pixels" and not self.chrome_default:
                    continue
                for name in sources:
                    attempt = round(now - self.last[name], 2) if name in self.last else None
                    age = round(now - self.good[name], 2) if name in self.good else None
                    state = self.errors.get(name, "pending" if age is None else
                                            "stale" if now - self.good[name] > FRESH_SECONDS else "checked")
                    if reader in unfinished:
                        state = "incomplete"
                    result[name] = dict(state=state, last_attempt_s=attempt, last_success_s=age)
            return result


def summary(rows):
    checked = sum(row["state"] == "checked" for row in rows.values())
    issues = ", ".join(f"{name} {rows[name]['state']}" for name in NAMES
                       if name in rows and rows[name]["state"] != "checked")
    detail = " | " + issues if issues else ""
    return f"Local checks {checked}/{len(rows)} within 15s{detail} | signal delivery unverified"


def capability(rows):
    states = {row["state"] for row in rows.values()}
    status = ("verified" if states == {"checked"} else
              "permission denied" if "permission denied" in states else
              "untested" if states <= {"pending", "not found", "checked"} else "unavailable")
    if status == "verified" and set(rows) == {"OpenCode log"}:
        return dict(status="untested", reason=summary(rows) + " | version compatibility unqualified")
    return dict(status=status, reason=summary(rows))


def validate_states(states):
    if (not isinstance(states, dict) or set(states) not in SOURCE_SETS
            or any(state not in STATES for state in states.values())):
        raise ValueError("invalid report diagnostic reference")
    return states


def changes(reference, states):
    return [f"{name} check changed from {reference.get(name, 'out of scope')} "
            f"to {states.get(name, 'out of scope')}"
            for name in NAMES if reference.get(name) != states.get(name)]


def describe(rows):
    """Build review lines only from recognized sources, states and bounded ages."""
    if not isinstance(rows, dict) or set(rows) not in SOURCE_SETS:
        raise ValueError("invalid report diagnostic sources")
    for name in NAMES:
        if name not in rows:
            continue
        row = rows[name]
        if not isinstance(row, dict) or row.get("state") not in STATES:
            raise ValueError("invalid report diagnostic status")
        age = row.get("last_success_s")
        if age is None and row["state"] in ("checked", "stale"):
            raise ValueError("invalid report missing diagnostic age")
        if age is not None and (type(age) not in (int, float) or not 0 <= age <= 10**10):
            raise ValueError("invalid report diagnostic age")
        when = "no successful read" if age is None else f"successful scan age {age:.2f}s at snapshot"
        yield f"{name} | {row['state']} | {when}"
