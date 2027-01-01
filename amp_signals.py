"""Allowlisted Amp CLI log metadata. No message contents or identifier joins."""
from datetime import datetime
import json
import re


SENT = "[thread-client] JSON-RPC request sent"
SERIALIZED = "Executor bootstrap completed (single-frame)"
FAILURE = "Failed to send telemetry"
CANDIDATE = re.compile(b"|".join(re.escape(s.encode()) for s in (SENT, SERIALIZED, FAILURE)))
UUID = r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}"

# A completion record only supplies a local serialization size. Never attach
# it to a send by proximity, add it to socket growth or infer a recipient.
LABELS = {
    "amp-context": "Startup send logged | environment present",
    "amp-size": "Startup serialization logged",
    "amp-text": "User message send logged | one text block",
}
METRICS = {
    "amp-context": {"skillCount": "skills", "toolCount": "tools",
                    "guidanceFileCount": "guidance files", "mcpServerCount": "MCP servers"},
    "amp-size": {"serializedBytes": "serialized bytes"},
    "amp-text": {},
}


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate log field")
    return result


def valid_number(key, value):
    if type(value) is not int:
        return False
    return 0 < value < 2**32 if key == "serializedBytes" else 0 <= value <= 1_000_000


def match(line):
    row = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
    message = row.get("message")
    if message == FAILURE:
        return "", None, {}
    if (row.get("level") != "INFO" or type(row.get("pid")) is not int or row["pid"] <= 0
            or not isinstance(row.get("threadId"), str)
            or not re.fullmatch("T-" + UUID, row["threadId"])):
        return
    if message == SENT and row.get("logger") == "" and row.get("direction") == "send":
        if not isinstance(row.get("rpcRequestId"), str) or not row["rpcRequestId"]:
            return
        if (row.get("type") == "executor_bootstrap" and row.get("executorType") == "local-client"
                and row.get("ok") is True and row.get("hasEnvironment") is True):
            signal = "amp-context"
        elif (row.get("type") == "client_append_user_msg" and row.get("blockTypes") == ["text"]
              and type(row.get("blockCount")) is int and row["blockCount"] == 1
              and isinstance(row.get("messageId"), str)
              and re.fullmatch(r"M-[A-Za-z0-9_-]{22}", row["messageId"])):
            signal = "amp-text"
        else:
            return
    elif (message == SERIALIZED and row.get("logger") == "executor"
          and row.get("executorType") == "local-client" and "direction" not in row
          and isinstance(row.get("bootstrapId"), str) and re.fullmatch(UUID, row["bootstrapId"])):
        signal = "amp-size"
    else:
        return
    stamp = row.get("@timestamp")
    if not isinstance(stamp, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", stamp):
        raise ValueError("invalid log timestamp")
    datetime.fromisoformat(stamp[:-1])
    if not all(valid_number(k, row.get(k)) for k in METRICS[signal]):
        raise ValueError("invalid Amp metrics")
    return signal, stamp, {k: row[k] for k in METRICS[signal]}


def merge(ranges, values):
    for key, value in values.items():
        low, high = ranges.get(key, (value, value))
        ranges[key] = [min(low, value), max(high, value)]


def describe(signal, ranges):
    fields = METRICS[signal]
    if not isinstance(ranges, dict) or ranges.keys() != fields.keys():
        raise ValueError("invalid Amp metric fields")
    parts = [LABELS[signal]]
    for key, label in fields.items():
        pair = ranges[key]
        if (not isinstance(pair, list) or len(pair) != 2
                or not all(valid_number(key, n) for n in pair) or pair[0] > pair[1]):
            raise ValueError("invalid Amp metric range")
        low, high = pair
        amount = f"{low:,}" if low == high else f"{low:,}–{high:,}"
        parts.append(f"{amount} {label}")
    parts.append("local size only" if signal == "amp-size" else "delivery unknown")
    return " | ".join(parts)
