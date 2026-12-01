"""Pure helpers that build the Lakewatch SQL and output settings for Sigma correlation rules."""

import re
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from sigma.correlations import (
    SigmaCorrelationConditionOperator,
    SigmaCorrelationRule,
    SigmaCorrelationType,
    SigmaRuleReference,
)
from sigma.rule import SigmaRule

from sigma.backends.databricks.lakewatch_output import escape_title

# Placeholder that finalize_output_lakewatch replaces with the quoted final names of the base rules.
RULE_NAMES_MARKER = "__SIGMA_CORRELATION_RULE_NAMES__"
# Suppression end of signal-only base rules (generate: false): they write signals but never alert.
SUPPRESS_UNTIL = "9999-12-31T23:59:59Z"
# Columns the correlation SQL adds itself; a group-by or value key with one of these names
# would give duplicate columns (Spark compares column names case-insensitively).
RESERVED_COLUMNS = frozenset(
    {"rule", "event_time", "time", "window_start", "window_end", "event_count", "value_count", "rules"})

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
    cte_columns += [f"get_json_object(context, '$.{k}') AS `{k}`" for k in extracted]
    window = f"window(event_time, '{spark_interval(spec.seconds)}')"
    keys = [f"`{k}`" for k in spec.keys]
    select = ["max(event_time) AS time", "window.start AS window_start", "window.end AS window_end"]
    select += keys
    if spec.kind == "value_count":
        count_expr = f"count(DISTINCT `{spec.value_key}`)"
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
    not_null = [f"`{k}` IS NOT NULL" for k in extracted]
    if not_null:
        lines.append(f"WHERE {' AND '.join(not_null)}")
    lines.append(f"GROUP BY {', '.join([window, *keys])}")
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


_OPS = {
    SigmaCorrelationConditionOperator.GT: ">",
    SigmaCorrelationConditionOperator.GTE: ">=",
    SigmaCorrelationConditionOperator.LT: "<",
    SigmaCorrelationConditionOperator.LTE: "<=",
    SigmaCorrelationConditionOperator.EQ: "=",
}


def spec_from_rule(rule: SigmaCorrelationRule) -> CorrelationSpec:
    """Reduce a pySigma correlation rule to a spec, raising ValueError for unsupported ones."""
    if rule.type not in (SigmaCorrelationType.EVENT_COUNT, SigmaCorrelationType.VALUE_COUNT):
        raise ValueError(
            f"correlation type {rule.type.name.lower()} not supported by the lakewatch format "
            "(supported: event_count, value_count)"
        )
    if any(isinstance(ref.rule, SigmaCorrelationRule) for ref in rule.rules):
        raise ValueError("correlation rules that reference other correlation rules are not supported yet")
    if rule.timespan.seconds < 60:
        raise ValueError(f"timespan {rule.timespan.spec} is shorter than one minute")
    condition = rule.condition
    is_value = rule.type == SigmaCorrelationType.VALUE_COUNT
    keys = tuple(context_key(f) for f in rule.group_by or [])
    value_key = context_key(condition.fieldref) if is_value and condition.fieldref else None
    named = [("group-by key", k) for k in keys] + ([("value_count field key", value_key)] if value_key else [])
    for what, key in named:
        if key.lower() in RESERVED_COLUMNS:
            raise ValueError(
                f"{what} {key} clashes with a column of the correlation SQL "
                f"(reserved: {', '.join(sorted(RESERVED_COLUMNS))})")
    return CorrelationSpec(
        kind="value_count" if is_value else "event_count",
        keys=keys,
        value_key=value_key,
        op=_OPS[condition.op],
        threshold=condition.count,
        seconds=rule.timespan.seconds,
        title=rule.title,
    )


def _refers_to(ref: SigmaRuleReference, rule: SigmaRule) -> bool:
    """Whether an alias mapping reference resolves to ``rule`` (also true for deep copies)."""
    target = getattr(ref, "rule", None)  # alias mapping references are not resolved by pySigma
    if target is rule:
        return True
    if target is not None and target.id is not None and rule.id is not None and target.id == rule.id:
        return True
    return ref.reference == (str(rule.id) if rule.id is not None else None) or (
        rule.name is not None and ref.reference == rule.name
    )


def correlation_keys(rule: SigmaRule) -> Dict[str, str]:
    """Map each context key used by correlations over ``rule`` to the Sigma field of this rule."""
    keys: Dict[str, str] = {}
    by_lower: Dict[str, str] = {}  # column names are case-insensitive in Spark

    def add(key: str, field: str) -> None:
        existing = by_lower.setdefault(key.lower(), key)
        if existing != key:
            raise ValueError(f"context key {key} is used for fields {keys[existing]} and {field}"
                             if keys[existing] != field else
                             f"context keys {existing} and {key} differ only in case")
        if keys.setdefault(key, field) != field:
            raise ValueError(f"context key {key} is used for fields {keys[key]} and {field}")

    seen = set()
    for corr in getattr(rule, "_backreferences", []):
        if id(corr) in seen:
            continue
        seen.add(id(corr))
        names = list(corr.group_by or [])
        fieldref = getattr(corr.condition, "fieldref", None) if corr.condition else None
        if fieldref:
            names.append(fieldref)
        aliases = corr.aliases.aliases if corr.aliases else {}
        for name in names:
            if name in aliases:
                field = next((f for ref, f in aliases[name].mapping.items() if _refers_to(ref, rule)), None)
                if field is None:
                    raise ValueError(f"alias {name} of correlation {corr.title} has no field for rule {rule.title}")
                add(context_key(name), field)
                add(context_key(field), field)
            else:
                add(context_key(name), name)
    return keys
