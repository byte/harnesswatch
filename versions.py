"""Compare version metadata within an explicitly pinned watch scope."""
from collections import Counter
import re


METHODS = ("kernel-path", "Linux version path")
CATEGORIES = {
    "destination": ("new address", "new port", "new transport", "different address for pinned host label"),
    "service": ("host", "service", "purpose", "new host label on pinned address",
                "purpose differs for pinned host label"),
    "ownership": ("operator", "recipient", "operator differs for pinned host label"),
    "executable": ("image", "component"),
}
NO_MATCH = "No comparable version pin"
AMBIGUOUS = "Several versions in pin"
SAME = "Same pinned version"
CHANGED = "Version transition"
NO_CURRENT = "Current version unavailable"
LIMIT = 256


def numeric(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9]+(?:[.-][0-9]+){0,7}", value)) and len(value) <= 48


def group(source, app, fields, identity):
    return (source, app, fields.get("profile"), fields.get("workload"), fields.get("scope"),
            identity.get("component"))


def eligible(owner, method):
    return (method in METHODS and owner.get("confidence") == "inferred" and owner.get("component")
            and owner["component"] not in ("shared-host", "shared ChatGPT host"))


class Index:
    """Ignore unrelated profiles and never choose an arbitrary prior build."""
    def __init__(self):
        self.versions = {}
        self.current = None
        self.seen = set()
        self.summary = Summary()

    def pin(self, item):
        if not eligible(item, item.get("owner_method")):
            return
        key = group(item.get("source"), item["app"], item, item)
        version = item.get("version")
        found = self.versions.setdefault(key, set())
        if len(found) < 2:
            found.add(version if numeric(version) else None)

    def check(self, source, app, fields, reference, changes):
        owner = fields.get("subject", {})
        current = owner.get("version")
        key = group(source, app, fields, owner)
        candidates = self.versions.get(key, set())
        if not numeric(current) or not eligible(owner, owner.get("method")):
            state = NO_CURRENT
        elif (not candidates or None in candidates or not self.current or not reference
              or not reference.get("platform") or self.current.get("platform") != reference["platform"]
              or self.current["source"] != source or reference["source"] != source
              or self.current["collector"] != reference["collector"]
              or reference["collector"] != "verified"):
            state = NO_MATCH
        elif len(candidates) != 1:
            state = AMBIGUOUS
        else:
            previous, = candidates
            state = SAME if previous == current else CHANGED
        identity = (key, current, state)
        if identity in self.seen and (state != CHANGED or not changes):
            return
        if len(self.seen) < LIMIT:
            self.seen.add(identity)
        if state == SAME:
            return
        entry = dict(state=state)
        if state == CHANGED:
            entry.update(previous=previous, current=current)
            labels = []
            for category, names in CATEGORIES.items():
                if any(change == name or change in (name + " changed", name + " unavailable")
                       for change in changes for name in names):
                    labels.append(category)
            entry["categories"] = labels
        fields["version_context"] = entry
        self.summary.record(app, entry)


def describe(entry):
    state = entry.get("state") if isinstance(entry, dict) else None
    if state in (NO_CURRENT, NO_MATCH, AMBIGUOUS):
        return state
    if state != CHANGED or not numeric(entry.get("previous")) or not numeric(entry.get("current")):
        raise ValueError("invalid report version transition")
    categories = entry.get("categories")
    if (not isinstance(categories, list) or len(categories) > len(CATEGORIES)
            or any(not isinstance(c, str) or c not in CATEGORIES for c in categories)):
        raise ValueError("invalid report version categories")
    return f"{CHANGED} {entry['previous']} → {entry['current']}"


class Summary:
    def __init__(self):
        self.groups = {}
        self.omitted = 0

    def record(self, app, entry):
        text = describe(entry)
        if entry["state"] != CHANGED:
            return
        key = app, text
        if key not in self.groups and len(self.groups) >= LIMIT:
            self.omitted += 1
            return
        counts = self.groups.setdefault(key, Counter())
        counts["observations"] += 1
        counts.update(set(entry["categories"]))

    def show(self):
        if self.groups:
            print("Version metadata vs pin | grouped differences, no causal attribution")
        for (app, transition), counts in self.groups.items():
            print(" ", app, transition, "|", ", ".join(f"{key} {counts[key]}" for key in sorted(counts)))
        if self.omitted:
            print("Version changes omitted", self.omitted)
