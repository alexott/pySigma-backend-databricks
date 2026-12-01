"""Pure helpers that build the Lakewatch SQL and output settings for Sigma correlation rules."""

import re
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from sigma.backends.databricks.lakewatch_output import escape_title

# Placeholder replaced at deploy time with the quoted names of the underlying signal rules.
RULE_NAMES_MARKER = "__SIGMA_CORRELATION_RULE_NAMES__"
# Suppression end used for correlation rules that must never be suppressed again.
SUPPRESS_UNTIL = "9999-12-31T23:59:59Z"

_DURATION = re.compile(r"^\s*(\d+)\s*(s|sec|secs|seconds?|m|min|mins|minutes?|h|hours?|d|days?)\s*$", re.IGNORECASE)
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def context_key(name: str) -> str:
    """Turn a field name into a bare identifier usable as a JSON context key and SQL column."""
    key = re.sub(r"[^A-Za-z0-9_]", "_", name)
    return f"_{key}" if key[:1].isdigit() else key


def duration_seconds(value: str) -> int:
    """Parse ``<n>s|m|h|d`` (optional space, or unit words such as ``7 days``) into seconds."""
    match = _DURATION.match(value)
    if not match:
        raise ValueError(f"Unsupported duration: {value!r}")
    return int(match.group(1)) * _UNIT_SECONDS[match.group(2)[0].lower()]


def format_duration(seconds: int) -> str:
    """Format seconds using the largest whole unit of d, h, m, s (``5400`` -> ``90m``)."""
    for suffix, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size and seconds % size == 0:
            return f"{seconds // size}{suffix}"
    return f"{seconds}s"


def spark_interval(seconds: int) -> str:
    """Format seconds as a Spark ``window`` duration; windows under a minute are rejected."""
    if seconds < 60:
        raise ValueError(f"Correlation timespan must be at least 60 seconds, got {seconds}s")
    for unit, size in (("days", 86400), ("hours", 3600), ("minutes", 60)):
        if seconds % size == 0:
            return f"{seconds // size} {unit}"
    return f"{seconds} seconds"


@dataclass(frozen=True)
class CorrelationSpec:
    """A supported correlation reduced to what the SQL and output settings need."""

    kind: str  # "event_count" | "value_count"
    keys: Tuple[str, ...]  # context keys, in group-by order
    value_key: Optional[str]  # context key counted for value_count
    op: str  # SQL comparison operator
    threshold: int
    seconds: int
    title: str


def build_sql(spec: CorrelationSpec, signals_table: str, rule_names: str = RULE_NAMES_MARKER) -> str:
    """Build the SQL that counts signals of the underlying rules per window and group."""
    extracted = list(spec.keys)
    if spec.value_key and spec.value_key not in extracted:
        extracted.append(spec.value_key)
    cte_columns = ["event_time", "regexp_extract(rule_name, '([^.]+)$', 1) AS rule"]
    cte_columns += [f"get_json_object(context, '$.{k}') AS {k}" for k in extracted]
    window = f"window(event_time, '{spark_interval(spec.seconds)}')"
    select = ["max(event_time) AS time", "window.start AS window_start", "window.end AS window_end"]
    select += list(spec.keys)
    if spec.kind == "value_count":
        count_expr = f"count(DISTINCT {spec.value_key})"
        select.append(f"{count_expr} AS value_count")
    else:
        count_expr = "count(*)"
    select.append("count(*) AS event_count")
    select.append("array_join(array_sort(collect_set(rule)), ', ') AS rules")
    lines = [
        "WITH sig AS (",
        f"SELECT DISTINCT {', '.join(cte_columns)}",
        f"FROM {signals_table}",
        f"WHERE IN_TIMERANGE(event_time) AND rule_name IN ({rule_names})",
        ")",
        f"SELECT {', '.join(select)}",
        "FROM sig",
    ]
    not_null = [f"{k} IS NOT NULL" for k in extracted]
    if not_null:
        lines.append(f"WHERE {' AND '.join(not_null)}")
    lines.append(f"GROUP BY {', '.join([window, *spec.keys])}")
    lines.append(f"HAVING {count_expr} {spec.op} {spec.threshold}")
    return "\n".join(lines)


def correlation_lookback(spec: CorrelationSpec, schedule: str, extend_lookback: Optional[str]) -> str:
    """Return the lookback covering the timespan plus one schedule interval, or the extension."""
    seconds = max(spec.seconds + duration_seconds(schedule), duration_seconds(extend_lookback or "0s"))
    return format_duration(seconds)


def correlation_summary(spec: CorrelationSpec) -> str:
    """Return the alert summary: the escaped title, plus the group-by keys as placeholders."""
    title = escape_title(spec.title)
    if not spec.keys:
        return title
    return f"{title} by {', '.join('{' + k + '}' for k in spec.keys)}"


def correlation_context(spec: CorrelationSpec) -> Dict[str, str]:
    """Return the alert context: each key and each aggregate column as a placeholder."""
    names = [*spec.keys, "event_count"]
    if spec.kind == "value_count":
        names.append("value_count")
    names += ["window_start", "window_end", "rules"]
    return {name: f"{{{name}}}" for name in names}
