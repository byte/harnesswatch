"""Observe-only policy simulation. Never invokes a firewall or resolves names."""
from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import ipaddress
import json
import re

import reports
import services


OUTCOMES = {"allow": "Would allow", "deny": "Would deny", None: "Indeterminate"}
EVENTS = ("FIRST", "TARGET", "DECISION")
LIMIT = 128
FIELDS = ("component", "image", "version", "root")
ADDRESS_FIELDS = ("ip", "host", "suffix", "service", "purpose", "party")


def require(condition):
    if not condition:
        raise ValueError("invalid preview policy")


def instant(value):
    require(isinstance(value, str))
    stamp = reports.report_time(value)
    require(stamp.tzinfo is not None)
    return stamp.astimezone(timezone.utc)


def name(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_. -]{0,119}", value)
            and value == value.strip())
    return value


def attribute(owner, field):
    value = owner.get(field)
    if field == "image":
        value = reports.image_id(value)
    return None if value in ("unknown", "") else value


def ports(value):
    if type(value) is int:
        value = [value, value]
    require(isinstance(value, list) and len(value) == 2 and all(type(p) is int for p in value)
            and 1 <= value[0] <= value[1] <= 65535)
    return tuple(value)


@dataclass(frozen=True)
class Rule:
    number: int
    app: str
    action: str
    profile: str
    protocol: str
    ports: tuple
    condition: str
    target: object
    qualifiers: tuple
    expires: datetime
    enabled: bool

    @classmethod
    def parse(cls, number, item):
        required = {"app", "action", "profile", "protocol", "port"}
        require(isinstance(item, dict) and required <= item.keys()
                and not set(item).difference(required, ADDRESS_FIELDS, FIELDS, ("enabled", "expires"))
                and item["app"] in reports.APPS and item["action"] in ("allow", "deny")
                and item["protocol"] in reports.PROTOCOLS and type(item.get("enabled", True)) is bool)
        profile = item["profile"]
        if profile != "*":
            name(profile)
        choices = set(item).intersection(ADDRESS_FIELDS)
        require(len(choices) == 1)
        condition = choices.pop()
        target = item[condition]
        require(isinstance(target, str))
        if condition == "ip":
            require("%" not in target and re.fullmatch(r"[a-fA-F0-9:.]+(?:/[0-9]{1,3})?", target))
            target = ipaddress.ip_network(target, strict=True)
            require(item["protocol"].endswith(str(target.version)))
        elif condition in ("host", "suffix"):
            target = services.hostname(target)
            require(target)
        elif condition == "purpose":
            require(target in services.PURPOSES and target != "unknown")
        elif condition == "party":
            require(target in services.PARTIES and target != "unknown")
        else:
            name(target)
        if "root" in item:
            require(item["root"] in reports.APPS)
        require(all(attribute(item, field) is not None for field in FIELDS if field in item))
        qualifiers = tuple((field, name(item[field])) for field in FIELDS if field in item)
        expiry = instant(item["expires"]) if "expires" in item else None
        return cls(number, item["app"], item["action"], profile, item["protocol"], ports(item["port"]),
                   condition, target, qualifiers, expiry, item.get("enabled", True))

    def covers(self, other):
        if ((self.profile, self.app, self.protocol, self.condition) !=
                (other.profile, other.app, other.protocol, other.condition)
                or not set(self.qualifiers).issubset(other.qualifiers)
                or self.ports[0] > other.ports[0] or self.ports[1] < other.ports[1]):
            return False
        if self.condition == "ip":
            return other.target.subnet_of(self.target)
        if self.condition == "suffix":
            return other.target == self.target or other.target.endswith("." + self.target)
        return other.target == self.target


@dataclass(frozen=True)
class Observation:
    app: str
    ip: object
    port: int
    protocol: str
    profile: str
    component: str
    image: str
    version: str
    root: str
    at: datetime
    limitation: str

    @classmethod
    def from_row(cls, row):
        require(row["event"] in EVENTS and row["source"] in ("sampled", "events"))
        app, ip, port, proto = reports.key(row)
        owner = row.get("subject", {})
        require(isinstance(owner, dict))
        method = owner.get("method")
        issue = None
        if row["source"] == "sampled":
            issue = "sampled socket, initiator unknown"
        elif row["event"] == "FIRST" and proto.startswith("udp"):
            issue = "UDP socket peer may be cached"
        elif row.get("initial_inventory"):
            issue = "already open at startup"
        elif row.get("direction") != "outbound":
            issue = "outbound initiation unknown"
        elif owner.get("user_scope") != "current user":
            issue = "user scope unknown"
        elif owner.get("role") == "tool":
            issue = "tool ancestry is observation only"
        elif (owner.get("role") == "shared" or owner.get("component") in ("shared-host", "shared ChatGPT host")):
            issue = "shared host, client unknown"
        elif owner.get("confidence") != "inferred" or method != {
                "FIRST": "kernel-path", "DECISION": "Windows audit and live image",
                "TARGET": "Linux version path"}[row["event"]]:
            issue = "ownership evidence insufficient"
        elif row["event"] == "TARGET" and (app != "Claude" or not attribute(owner, "version")):
            issue = "unresolved Linux candidate"
        return cls(app, ipaddress.ip_address(ip), port, proto, row.get("profile"),
                   *(attribute(owner, field) for field in FIELDS),
                   instant(row["time"]), issue)


@dataclass(frozen=True)
class Result:
    action: str
    winner: str
    reason: str

    def describe(self):
        return f"{OUTCOMES[self.action]} · {self.winner} · {self.reason}"


@dataclass(frozen=True)
class Policy:
    version: int
    default: str
    isolation: tuple
    rules: tuple

    @classmethod
    def parse(cls, obj):
        require(isinstance(obj, dict) and set(obj) == {"schema", "version", "default", "isolate", "rules"}
                and type(obj["schema"]) is int and obj["schema"] == 1
                and type(obj["version"]) is int and 1 <= obj["version"] <= 999999
                and obj["default"] in ("allow", "deny") and isinstance(obj["rules"], list)
                and len(obj["rules"]) <= LIMIT and isinstance(obj["isolate"], list)
                and all(a in reports.APPS for a in obj["isolate"])
                and len(set(obj["isolate"])) == len(obj["isolate"]))
        rules = tuple(Rule.parse(i, r) for i, r in enumerate(obj["rules"], 1))
        return cls(obj["version"], obj["default"], tuple(obj["isolate"]),
                   tuple(sorted(rules, key=lambda r: r.profile == "*")))

    def warnings(self, now):
        earlier = []
        if self.default == "deny":
            yield "Default deny affects every eligible harness"
        for app in self.isolation:
            yield f"Isolation takes precedence for {app} across profiles"
        for r in self.rules:
            prefix = f"Rule {r.number} · "
            if not r.enabled:
                yield prefix + "disabled"
                continue
            if r.expires and now >= r.expires:
                yield prefix + "expired now, checked at each observation time"
            if r.profile == "*" or r.ports[0] != r.ports[1] or r.condition == "suffix" or (
                    r.condition == "ip" and r.target.num_addresses > 1):
                yield prefix + "broad scope"
            if "component" not in dict(r.qualifiers):
                yield prefix + "all components"
            if r.condition != "ip":
                yield prefix + "no trusted service or name at decision time"
            for prior in earlier:
                if prior.covers(r):
                    conflict = " with conflicting actions" if prior.action != r.action else ""
                    yield prefix + f"shadowed while rule {prior.number} is active" + conflict
                    break
            earlier.append(r)

    def evaluate(self, obs):
        if obs.limitation:
            return Result(None, "coverage", obs.limitation)
        if obs.app in self.isolation:
            return Result("deny", "isolation", "all components and profiles")
        for r in self.rules:
            if (not r.enabled or obs.app != r.app or obs.protocol != r.protocol
                    or not r.ports[0] <= obs.port <= r.ports[1] or (r.expires and obs.at >= r.expires)
                    or (r.condition == "ip" and obs.ip not in r.target)):
                continue
            missing = []
            if r.profile != "*":
                if obs.profile is None:
                    missing.append("profile")
                elif obs.profile != r.profile:
                    continue
            for field, expected in r.qualifiers:
                actual = getattr(obs, field)
                if not actual:
                    missing.append(field)
                elif actual != expected:
                    break
            else:
                if r.condition != "ip":
                    # Current adapters never know a trustworthy host or service at authorization.
                    missing.append(r.condition)
                label = f"rule {r.number}"
                if missing:
                    return Result(None, label, "unavailable at decision time · " + ", ".join(missing))
                return Result(r.action, label, "numeric target and recorded scope match")
        return Result(self.default, "default", "no matching rule")


ALLOW = Policy(0, "allow", (), ())


def load(path):
    with reports.regular_input(path) as file:
        raw = file.read(131073)
    require(len(raw) <= 131072)
    return Policy.parse(json.loads(raw.decode("utf-8"), object_pairs_hook=services.unique_fields))


class Simulation:
    def __init__(self, policy, before=ALLOW):
        self.policy = policy
        self.before = before
        self.counts = Counter()
        self.reasons = Counter()

    def observe(self, obs, count=1):
        result = self.policy.evaluate(obs)
        old = self.before.evaluate(obs)
        self.counts["observations"] += count
        self.counts[OUTCOMES[result.action]] += count
        if result.action is not None and result.winner != "default":
            self.counts["matched"] += count
        if old.action is None or result.action is None:
            self.counts["comparison unknown"] += count
        elif old.action != result.action:
            self.counts["changed"] += count
        self.reasons[result.describe()] += count
        return result

    def record(self, row):
        if row["event"] in EVENTS:
            return self.observe(Observation.from_row(row))
        if row["event"] in ("UNKNOWN", "UNVERIFIED"):
            self.counts["unresolved"] += 1
        if row["event"] == "GAP":
            self.counts["gap notices"] += 1

    def summary(self):
        fields = ("observations", "matched", "changed", "Would allow", "Would deny", "Indeterminate",
                  "comparison unknown", "unresolved", "gap notices")
        return " · ".join(f"{k} {self.counts[k]:,}" for k in fields)

    def show(self):
        against = f"v{self.before.version}" if self.before.version else "allow default"
        print(f"PREVIEW v{self.policy.version} vs {against} | hypothetical only | no OS action")
        print("Recorded attributes only. Family inferred. IPs can be shared. Missing coverage excludes traffic.")
        for warning in self.policy.warnings(datetime.now(timezone.utc)):
            print(" ", warning)
        print(self.summary())
        for reason, count in self.reasons.most_common():
            print(f"  {count:,} · {reason}")


class WatchIndex:
    """Bounded aggregate scope counts for non-expiring interactive drafts only."""
    def __init__(self):
        self.groups = {}
        self.omitted = 0

    def record(self, row):
        if row["event"] not in EVENTS:
            return
        item = replace(Observation.from_row(row), at=None)
        if item not in self.groups and len(self.groups) >= 4096:
            self.omitted += 1
            return
        self.groups[item] = self.groups.get(item, 0) + 1

    def snapshot(self):
        return tuple(self.groups.items()), self.omitted


def draft(peer, profile, target, port, action, family):
    """Start as narrowly as recorded ownership permits. Never silently drop qualifiers."""
    app, _, _, protocol = peer.key
    require(profile != "*" and peer.owner.get("role") != "tool")
    name(profile)
    require(isinstance(port, str) and re.fullmatch(r"[1-9][0-9]{0,4}(?:-[1-9][0-9]{0,4})?", port))
    limits = [int(p) for p in port.split("-")]
    rule = dict(app=app, profile=profile, protocol=protocol, action=action,
                ip=target, port=limits[0] if len(limits) == 1 else limits)
    if not family:
        require(attribute(peer.owner, "component"))
        for field in ("component", "image", "version"):
            value = attribute(peer.owner, field)
            if value is not None:
                rule[field] = value
    data = dict(schema=1, version=1, isolate=[], default="allow", rules=[rule])
    checked = Policy.parse(data).rules[0]
    require(ipaddress.ip_address(peer.key[1]) in checked.target and checked.ports[0] <= peer.key[2] <= checked.ports[1])
    return data


def affected(data, snapshot):
    proposal = Policy.parse(data)
    require(len(proposal.rules) == 1 and not proposal.isolation)
    rule, = proposal.rules
    require(rule.condition == "ip" and not rule.expires)
    groups, omitted = snapshot
    simulation = Simulation(proposal)
    rows = Counter()
    for obs, count in groups:
        if (obs.app != rule.app or obs.protocol != rule.protocol or obs.ip not in rule.target
                or not rule.ports[0] <= obs.port <= rule.ports[1]):
            continue
        result = simulation.observe(obs, count)
        rows[str(obs.ip), obs.port, obs.component, result.describe()] += count
    return simulation, rows, omitted


def save_draft(path, data):
    Policy.parse(data)
    raw = json.dumps(data, indent=2) + "\n"
    require(len(raw) <= 131072)
    with reports.private_file(path) as file:
        file.write(raw)
