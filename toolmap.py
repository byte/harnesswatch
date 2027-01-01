"""One-watch declarations for dedicated native tool binaries, never commands."""
import json
import re
from uuid import UUID

import reports


METHOD = "local tool map and live ancestry"


def alias(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,23}", value))


def checked(entries):
    result = {}
    labels = set()
    if not isinstance(entries, list) or not 1 <= len(entries) <= 32:
        raise ValueError("invalid tool map")
    for row in entries:
        if not isinstance(row, dict) or set(row) != {"app", "binary", "image", "kind", "alias"}:
            raise ValueError("invalid tool entry")
        app, name, image = row["app"], row["binary"], row["image"]
        if (app not in reports.APPS or row["kind"] not in ("tool", "mcp") or not alias(row["alias"])
                or not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,62}", name)
                or re.fullmatch(r"(pythonw?|node(js)?|deno|bun|java|ruby|perl|php|bash|sh|zsh|fish|dash|"
                                r"env|osascript|pwsh|swift|codex|claude|amp|agy|opencode|cursor|cursor-agent|"
                                r"grok|agent|agent-host|electron)[0-9.-]*", name, re.I)
                or not isinstance(image, str) or not reports.image_id(image)
                or str(UUID(image)) != image.lower() or name in result or row["alias"] in labels):
            raise ValueError("invalid tool entry")
        labels.add(row["alias"])
        result[name] = dict(app=app, image=image.upper(), kind=row["kind"], alias=row["alias"])
    return result


def load(path):
    def unique(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError("duplicate tool field")
        return values

    with reports.regular_input(path) as f:
        raw = f.read(16385)
    if len(raw) > 16384:
        raise ValueError("oversized tool map")
    return checked(json.loads(raw, object_pairs_hook=unique))


def component(owner):
    kind, label, via = owner.get("tool"), owner.get("alias"), owner.get("via")
    if (kind not in ("tool", "mcp") or not alias(label) or via != "" and not alias(via)
            or owner.get("component") != "tool" or owner.get("app") not in reports.APPS
            or not reports.image_id(owner.get("image")) or owner.get("exit_snapshot") or owner.get("retired")):
        raise ValueError("invalid tool observation")
    return ("MCP " if kind == "mcp" else "Tool child ") + label + (" via " + via if via else "")
