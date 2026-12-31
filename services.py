"""Offline purpose hints. No resolver, policy decisions or learned address bindings."""
from dataclasses import dataclass
from datetime import date, datetime, timezone
import ipaddress
import json
import re

import reports


PURPOSES = ("inference", "authentication", "sync", "telemetry", "crash reporting",
            "fraud prevention", "updates", "tool", "other", "unknown")
PARTIES = ("first-party", "third-party", "shared infrastructure", "unknown")
# Only explicitly recognized diagnostic records can supply a built-in purpose.
# The observed hostname is independent of the operator behind that name.
SIGNALS = {
    **{name: ("fraud prevention", "s-cdn.anthropic.com") for name in reports.SIFT_KEYS},
    **{name: ("telemetry", None) for name in reports.STATSIG.values()},
    "statsig-post": ("telemetry", "ab.chatgpt.com"),
    "telemetry-failure": ("telemetry", None),
    "clearcut-response": ("telemetry", None),
    "runtime-opencode-prefix": ("inference", None),
    "runtime-other-provider": ("inference", None),
    "catalog-fetch-failed": ("updates", "models.dev"),
    **{name: ("sync", None) for name in reports.OPENCODE if name.startswith("share-")},
}


def hostname(value):
    if not isinstance(value, str) or not value.isascii():
        return None
    host = value.lower().removesuffix(".")
    if len(host) > 253 or "." not in host or host.split(".")[-1].isdigit():
        return None
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split(".")):
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    return None


@dataclass(frozen=True)
class Rule:
    version: int
    app: str
    match: str
    host: str
    service: str
    purpose: str
    party: str
    confidence: str
    rationale: str
    reviewed: date
    expires: date

    def describe(self, today):
        state = "stale" if today >= self.expires else "advisory"
        return (f"Catalog v{self.version} {state} · {self.match} {self.host} · {self.service} · "
                f"{self.purpose} · {self.party} · {self.confidence} confidence · {self.rationale} · "
                f"reviewed {self.reviewed} · expires {self.expires}")


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate catalog field")
    return result


def load(path, today=None):
    """Validate a whole bounded file before any entries can affect a watch."""
    today = today or datetime.now(timezone.utc).date()
    index = {}
    version = None
    with reports.regular_input(path) as file:
        for count in range(1025):
            line = file.readline(2049)
            if not line:
                break
            if count == 1024 or len(line) > 2048:
                raise ValueError("oversized catalog")
            values = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields)
            if (not isinstance(values, dict) or set(values) != {"schema", *Rule.__annotations__}
                    or type(values["schema"]) is not int or values.pop("schema") != 1
                    or type(values["version"]) is not int or not 1 <= values["version"] <= 999999
                    or version not in (None, values["version"])
                    or any(not isinstance(v, str) for k, v in values.items() if k != "version")):
                raise ValueError("invalid catalog schema")
            version = values["version"]
            for key in ("reviewed", "expires"):
                parsed = date.fromisoformat(values[key])
                if parsed.isoformat() != values[key]:
                    raise ValueError("invalid catalog date")
                values[key] = parsed
            values["host"] = hostname(values["host"])
            for key in ("service", "rationale"):
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}", values[key]):
                    raise ValueError("invalid catalog label")
            rule = Rule(**values)
            if (rule.app not in reports.APPS or rule.match not in ("exact", "suffix") or not rule.host
                    or rule.purpose not in PURPOSES or rule.party not in PARTIES
                    or rule.confidence not in ("low", "medium", "high")
                    or rule.reviewed > today or rule.reviewed >= rule.expires):
                raise ValueError("invalid catalog entry")
            key = rule.app, rule.match, rule.host
            if key in index:
                raise ValueError("duplicate catalog matcher")
            index[key] = rule
    if not index:
        raise ValueError("empty catalog")
    return index


def describe(index, app, destination=None, signal=None, today=None):
    """Return display-only notes. Never replace the original host, party or purpose."""
    today = today or datetime.now(timezone.utc).date()
    notes = []
    purposes, parties = set(), set()
    if signal:
        reports.valid_signal(app, signal)
        purpose, host = SIGNALS.get(signal, ("unknown", None))
        if purpose != "unknown":
            purposes.add(purpose)
            notes.append(f"Likely purpose · {purpose} · inferred from local {signal} record")
    else:
        dest = destination or {}
        host = hostname(dest.get("host")) if dest.get("method") == "local annotation" else None
        for key, choices, found in (("purpose", PURPOSES, purposes), ("recipient", PARTIES, parties)):
            value = dest.get(key)
            if value in choices and value != "unknown":
                found.add(value)
    if not index or not host:
        return tuple(notes)
    labels = host.split(".")
    matches = [index.get((app, "exact", host))]
    matches.extend(index.get((app, "suffix", ".".join(labels[i:]))) for i in range(len(labels) - 1))
    for rule in matches:
        if rule:
            notes.append(rule.describe(today))
            if rule.purpose != "unknown":
                purposes.add(rule.purpose)
            if rule.party != "unknown":
                parties.add(rule.party)
    if len(purposes) > 1 or len(parties) > 1:
        notes.insert(0, "Conflicting classifications · purpose or recipient disputed")
    return tuple(notes)
