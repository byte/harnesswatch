"""Private notes on a single unaccepted network variant. Never policy input."""
from datetime import date
import hashlib
import json
import re


LIMIT = 128


def today():
    return date.today().isoformat()


def validate(entry, editing=False):
    if not isinstance(entry, dict) or set(entry) != {"note", "through"}:
        raise ValueError("Invalid change note")
    note, through = entry["note"], entry["through"]
    if not isinstance(note, str) or not re.fullmatch(r"[A-Za-z0-9 ._-]{0,80}", note) or note != note.strip():
        raise ValueError("Use up to 80 letters A–Z, numbers, spaces, periods, underscores or hyphens.")
    if not isinstance(through, str):
        raise ValueError("Invalid date")
    if through:
        try:
            exact = date.fromisoformat(through).isoformat() == through
        except ValueError:
            exact = False
        if not exact or editing and through < today():
            raise ValueError("Enter today or later as YYYY-MM-DD.")
    if not note and not through:
        raise ValueError("Empty change note")


def checked(entries):
    if not isinstance(entries, dict) or len(entries) > LIMIT:
        raise ValueError("Invalid change notes or more than 128 entries")
    for key, entry in entries.items():
        if not isinstance(key, str) or not re.fullmatch("[0-9a-f]{64}", key):
            raise ValueError("Invalid change key")
        validate(entry)
    return entries


def eligible(item):
    return (item.get("component") and item["component"] not in ("shared-host", "shared ChatGPT host")
            and item.get("confidence") == "inferred"
            and item.get("owner_method") in ("kernel-path", "sampled kernel path", "Linux version path",
                                             "Windows audit and live image"))


def identity(platform, peer, attributes, item):
    context = [item.get(k) for k in ("owner_method", "confidence", "parents", "method", "expires")]
    return hashlib.sha256(json.dumps([platform, peer, attributes, context]).encode("ascii")).hexdigest()


def describe(entry):
    note = entry["note"]
    lines = ["Private note   " + note] if note else []
    through = entry["through"]
    quiet = bool(through and through >= today())
    if through:
        lines.append(("Destination badge snoozed through " if quiet else "Snooze ended after ") + through)
    return tuple(lines), quiet
