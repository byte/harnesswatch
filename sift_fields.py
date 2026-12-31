"""Allowlisted summaries shared by live capture and offline report review."""
from typing import NamedTuple


# Only these parameter names are safe to display. Unknown names can themselves
# carry private values. The groups describe the parameter, never its validity.
SIGNALS = (
    ("beacon key", "bk"), ("random number", "r"), ("script version", "v sri"),
    ("user ID", "ui"), ("browser ID", "uu"), ("session hash", "S"),
    ("page", "u"), ("referrer", "rf"), ("hostname", "h"), ("charset", "cs"),
    ("user agent", "ua"), ("browser", "bn pr ps vd fvf"),
    ("language", "l fl"), ("time zone", "to d ft"), ("platform", "p fp fa"),
    ("canvas", "cf"), ("audio", "fad"), ("GPU", "fvch"), ("math", "fmf"),
    ("screen", "sh sw cd fsh fsw fcd"), ("window", "ow oh"),
    ("CPU count", "hc fhc"), ("memory", "fdm"), ("touch", "tp ftp fte fts"),
    ("plugins and MIME types", "nm mh np ph fph"), ("cookies", "ce fce"),
    ("storage", "ss ls in db fss fls fin"), ("online status", "ol"),
    ("preferences", "fcg ffc fm fc frm fhdr npe"), ("browser capabilities", "je fpdf"),
    ("environment checks", "tl tr ts tb ab inc wd"), ("timings", "pf pfe"),
    ("end marker", "z"),
)

OUTCOMES = ("HTTP 200 + pixel + Sift certificate", "pixel key only")
TITLES = {
    "absent": "absent", "empty": "empty", "generic": "generic",
    "sensitive": "SENSITIVE possible chat title, redacted",
}
CATEGORIES = {label for label, _ in SIGNALS}
PARAMETERS = {key for _, keys in SIGNALS for key in keys.split()}


# Only the union of these signal types can enter a pinned reference.
INDICATORS = CATEGORIES | {"title present", "possible chat title", "unmapped fields",
                           "cached Sift response"}


def validated_indicators(items):
    if (not isinstance(items, list) or len(items) > len(INDICATORS)
            or any(not isinstance(i, str) or i not in INDICATORS for i in items)
            or len(set(items)) != len(items)):
        raise ValueError("invalid report Sift indicators")
    return set(items)


def indicators(row):
    """Derive comparisons from checked summaries, never raw values or field names."""
    summary = row.get("field_summary")
    if summary is None or row.get("status") not in OUTCOMES:
        return None
    render(summary)
    result = set(summary["categories"])
    if summary["unmapped"]:
        result.add("unmapped fields")
    if summary["title_state"] in ("generic", "sensitive"):
        result.add("title present")
    if summary["title_state"] == "sensitive":
        result.add("possible chat title")
    if row["status"] == OUTCOMES[0]:
        result.add("cached Sift response")
    return result


class Summary(NamedTuple):
    categories: tuple
    names: tuple
    title_state: str
    unmapped: int
    empty: int


def render(summary):
    """Never replay a cached title, unknown parameter name or report detail."""
    if not isinstance(summary, dict):
        raise ValueError("invalid report field summary")
    title = summary.get("title_state")
    if not isinstance(title, str) or title not in TITLES:
        raise ValueError("invalid report title state")
    for name in ("unmapped", "empty"):
        if type(summary.get(name)) is not int or not 0 <= summary[name] <= 512:
            raise ValueError("invalid report field count")

    def checked(key, allowed):
        values = summary.get(key)
        if (not isinstance(values, (tuple, list)) or len(values) > len(allowed)
                or any(not isinstance(v, str) or v not in allowed for v in values)
                or len(set(values)) != len(values)):
            raise ValueError("invalid report field list")
        return set(values)

    categories = checked("categories", CATEGORIES)
    names = checked("names", PARAMETERS)
    found = []
    for label, keys in SIGNALS:
        present = [k for k in keys.split() if k in names]
        if names and (label in categories) != bool(present):
            raise ValueError("invalid report field mapping")
        if label in categories:
            found.append(f"{label} ({', '.join(present)})" if present else label)
    if summary["unmapped"]:
        found.append(f"{summary['unmapped']} unmapped fields")
    if summary["empty"]:
        found.append(f"{summary['empty']} empty fields")
    found.append("title (t) " + TITLES[title])
    return ", ".join(found)
