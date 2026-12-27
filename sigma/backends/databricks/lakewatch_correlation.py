"""Pure helpers that build the Lakewatch SQL and output settings for Sigma correlation rules."""

import re
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Tuple

from sigma.correlations import (
    CorrelationConditionAND,
    CorrelationConditionNOT,
    CorrelationConditionOR,
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationRule,
    SigmaCorrelationType,
    SigmaExtendedCorrelationCondition,
    SigmaRuleReference,
)
from sigma.rule import SigmaRule, SigmaRuleBase

from sigma.backends.databricks.lakewatch_output import escape_title

# Placeholder that finalize_output_lakewatch replaces with the quoted final names of the base rules.
RULE_NAMES_MARKER = "__SIGMA_CORRELATION_RULE_NAMES__"
# Placeholder for the WHEN ... THEN ... list of the sigma_rule CASE (final rule name -> Sigma rule label).
SIGMA_RULE_MARKER = "__SIGMA_CORRELATION_RULE_LABELS__"
# Suppression end of signal-only base rules (generate: false): they write signals but never alert.
SUPPRESS_UNTIL = "9999-12-31T23:59:59Z"
# Deduplication window of correlation rules and their base rules: Lakewatch sizes it to cover
# the rows that overlapping runs both read.
DEDUP_AUTOMATIC = "automatic"
# Columns (and the window name) the correlation SQL adds itself; a group-by or value key with one
# of these names would give duplicate columns (Spark compares column names case-insensitively).
RESERVED_COLUMNS = frozenset({
    "rule", "event_time", "time", "window_start", "window_end", "event_count", "value_count", "rules",
    "window_rules", "g", "window", "rule_count", "value_sum", "value_avg", "value_percentile", "value_median",
    "sigma_rule", "start", "prev_start", "is_new"})

# Correlation types that aggregate a numeric ``field``.
NUMERIC_KINDS = ("value_sum", "value_avg", "value_percentile", "value_median")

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


@dataclass(frozen=True)
class CorrelationSpec:
    """A supported correlation reduced to what the SQL and output settings need."""

    kind: str  # "event_count" | "value_count" | "temporal" | "value_sum" | "value_avg" | "temporal_ordered"
    keys: Tuple[str, ...]  # context keys, in group-by order
    value_keys: Tuple[str, ...]  # context keys counted for value_count, in ``field`` order
    op: str  # SQL comparison operator
    threshold: int
    seconds: int
    title: str
    percentile: Optional[int] = None  # value_percentile only
    extended: Optional[str] = None  # rendered SQL expression of an extended temporal condition
    negated: bool = False  # the extended condition contains ``not``
    refs: Tuple[str, ...] = ()  # labels of the referenced Sigma rules, in order
    depth: int = 1  # chain depth: 1 when every referenced rule is a base rule


def sql_string_literal(text: str) -> str:
    """Quote ``text`` as a Spark SQL string literal (backslash and single quote escaped)."""
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def rule_label(rule: SigmaRuleBase) -> str:
    """Label of a Sigma rule in the ``sigma_rule`` column: its name, else its id."""
    return rule.name or str(rule.id)


def _sig_cte(spec: CorrelationSpec, signals_table: str, rule_names: str, rule_labels: str) -> List[str]:
    """Lines of the ``sig`` CTE: the signals of the referenced rules with the key columns extracted."""
    extracted = list(dict.fromkeys([*spec.keys, *spec.value_keys]))
    numeric = spec.kind in NUMERIC_KINDS
    columns = ["event_time", "regexp_extract(rule_name, '([^.]+)$', 1) AS rule",
               f"CASE rule_name {rule_labels} END AS sigma_rule"]
    columns += [
        f"try_cast(get_json_object(context, '$.{k}') AS DOUBLE) AS `{k}`" if numeric and k in spec.value_keys
        else f"get_json_object(context, '$.{k}') AS `{k}`" for k in extracted]
    where = f"WHERE IN_TIMERANGE(event_time) AND rule_name IN ({rule_names})"
    return ["WITH sig AS (", f"SELECT DISTINCT {', '.join(columns)}", f"FROM {signals_table}", where, "),"]


def build_ordered_sql(spec: CorrelationSpec, signals_table: str, rule_names: str = RULE_NAMES_MARKER,
                      rule_labels: str = SIGMA_RULE_MARKER) -> str:
    """Build the SQL for ``temporal_ordered``: one window step per rule.

    ``s<i>`` holds the signals of rule ``i`` that complete steps 1..i within ``timespan``, with
    ``start`` the time of the first step. Consecutive steps of the same rule use a frame that
    excludes equal timestamps, so one signal can't fill both steps.
    """
    keys = [f"`{k}`" for k in spec.keys]
    key_list = "".join(f"{k}, " for k in keys)
    partition = f"PARTITION BY {', '.join(keys)} " if keys else ""
    seconds = spec.seconds
    lines = _sig_cte(spec, signals_table, rule_names, rule_labels)
    not_null = "".join(f" AND {k} IS NOT NULL" for k in keys)

    def label(i: int) -> str:
        return sql_string_literal(spec.refs[i])

    steps = [f"s1 AS (SELECT {key_list}event_time, event_time AS start FROM sig "
             f"WHERE sigma_rule = {label(0)}{not_null})"]
    for i in range(2, len(spec.refs) + 1):
        end = "INTERVAL 1 MICROSECOND PRECEDING" if spec.refs[i - 1] == spec.refs[i - 2] else "CURRENT ROW"
        steps.append(
            f"u{i} AS (SELECT {key_list}event_time, start, false AS is_new FROM s{i - 1}\n"
            f"UNION ALL\n"
            f"SELECT {key_list}event_time, NULL AS start, true AS is_new FROM sig "
            f"WHERE sigma_rule = {label(i - 1)}{not_null})")
        steps.append(
            f"c{i} AS (SELECT *, max(start) OVER ({partition}ORDER BY event_time "
            f"RANGE BETWEEN INTERVAL {seconds} SECONDS PRECEDING AND {end}) AS prev_start FROM u{i})")
        steps.append(
            f"s{i} AS (SELECT {key_list}event_time, prev_start AS start FROM c{i}\n"
            f"WHERE is_new AND prev_start >= event_time - INTERVAL {seconds} SECONDS)")
    lines.append(",\n".join(steps))
    rules = sql_string_literal(", ".join(spec.refs))
    select = ["max(event_time) AS time", "min(start) AS window_start", "max(event_time) AS window_end", *keys,
              f"{rules} AS rules"]
    lines += [f"SELECT {', '.join(select)}", f"FROM s{len(spec.refs)}"]
    if keys:
        lines.append(f"GROUP BY {', '.join(keys)}")
    lines.append("HAVING count(*) > 0")
    return "\n".join(lines)


def build_sql(spec: CorrelationSpec, signals_table: str, rule_names: str = RULE_NAMES_MARKER,
              rule_labels: str = SIGMA_RULE_MARKER) -> str:
    """Build the SQL that counts the signals of the underlying rules over a sliding window.

    For each signal, window ``g`` holds the signals of the same group in the ``timespan`` before
    it. Rows whose window meets the condition are reduced to one row per group;
    ``HAVING count(*) > 0`` keeps the result empty without ``group-by`` when nothing matches.
    """
    if spec.kind == "temporal_ordered":
        return build_ordered_sql(spec, signals_table, rule_names, rule_labels)
    extracted = list(dict.fromkeys([*spec.keys, *spec.value_keys]))
    keys = [f"`{k}`" for k in spec.keys]
    window_columns = ["*", "count(*) OVER g AS event_count"]
    if spec.kind == "value_count":
        values = [f"`{k}`" for k in spec.value_keys]
        value = values[0] if len(values) == 1 else f"struct({', '.join(values)})"
        window_columns.append(f"size(collect_set({value}) OVER g) AS value_count")
    if spec.kind in ("value_sum", "value_avg"):
        function = spec.kind[len("value_"):]
        window_columns.append(f"{function}(`{spec.value_keys[0]}`) OVER g AS {spec.kind}")
    if spec.kind in ("value_percentile", "value_median"):
        # median() is rejected over a RANGE window on Databricks, percentile() is not
        fraction = f"{spec.percentile / 100:g}" if spec.kind == "value_percentile" else "0.5"
        window_columns.append(f"percentile(`{spec.value_keys[0]}`, {fraction}) OVER g AS {spec.kind}")
    if spec.kind == "temporal" and spec.extended is None:
        window_columns.append("size(collect_set(sigma_rule) OVER g) AS rule_count")
    window_columns += ["min(event_time) OVER g AS window_start", "collect_set(sigma_rule) OVER g AS window_rules"]
    partition = f"PARTITION BY {', '.join(keys)} " if keys else ""
    window = (f"WINDOW g AS ({partition}ORDER BY event_time "
              f"RANGE BETWEEN INTERVAL {spec.seconds} SECONDS PRECEDING AND CURRENT ROW)")
    select = ["max(event_time) AS time", "min(window_start) AS window_start", "max(event_time) AS window_end"]
    select += keys
    select.append("max(event_count) AS event_count")
    if spec.kind == "value_count":
        select.append("max(value_count) AS value_count")
    if spec.kind in NUMERIC_KINDS:
        select.append(f"max({spec.kind}) AS {spec.kind}")
    if spec.kind == "temporal" and spec.extended is None:
        select.append("max(rule_count) AS rule_count")
    select.append("array_join(array_sort(array_distinct(flatten(collect_list(window_rules)))), ', ') AS rules")
    if spec.extended is not None:
        where = spec.extended
    else:
        where = f"{'rule_count' if spec.kind == 'temporal' else spec.kind} {spec.op} {spec.threshold}"
    lines = [
        *_sig_cte(spec, signals_table, rule_names, rule_labels),
        "w AS (",
        f"SELECT {', '.join(window_columns)}",
        "FROM sig",
    ]
    not_null = [f"`{k}` IS NOT NULL" for k in extracted]
    if not_null:
        lines.append(f"WHERE {' AND '.join(not_null)}")
    lines += [
        window,
        ")",
        f"SELECT {', '.join(select)}",
        "FROM w",
        f"WHERE {where}",
    ]
    if keys:
        lines.append(f"GROUP BY {', '.join(keys)}")
    lines.append("HAVING count(*) > 0")
    return "\n".join(lines)


def correlation_lookback(spec: CorrelationSpec, schedule: str, extend_lookback: Optional[str]) -> str:
    """Return the lookback covering the timespan plus one schedule interval per chain level, or the extension."""
    seconds = max(spec.seconds + duration_seconds(schedule) * spec.depth, duration_seconds(extend_lookback or "0s"))
    return format_duration(seconds)


def correlation_summary(spec: CorrelationSpec) -> str:
    """Return the alert summary: the escaped title, plus the group-by keys as placeholders."""
    title = escape_title(spec.title)
    if not spec.keys:
        return title
    return f"{title} by {', '.join('{' + k + '}' for k in spec.keys)}"


def correlation_context(spec: CorrelationSpec) -> Dict[str, str]:
    """Return the alert context: each key and each aggregate column as a placeholder."""
    if spec.kind == "temporal_ordered":
        return {name: f"{{{name}}}" for name in [*spec.keys, "window_start", "window_end", "rules"]}
    names = [*spec.keys, "event_count"]
    if spec.kind == "value_count" or spec.kind in NUMERIC_KINDS:
        names.append(spec.kind)
    elif spec.kind == "temporal" and spec.extended is None:
        names.append("rule_count")
    names += ["window_start", "window_end", "rules"]
    return {name: f"{{{name}}}" for name in names}


_OPS = {
    SigmaCorrelationConditionOperator.GT: ">",
    SigmaCorrelationConditionOperator.GTE: ">=",
    SigmaCorrelationConditionOperator.LT: "<",
    SigmaCorrelationConditionOperator.LTE: "<=",
    SigmaCorrelationConditionOperator.EQ: "=",
    SigmaCorrelationConditionOperator.NEQ: "<>",
}
# Conditions that a sliding window meets too easily: a window with few signals exists around
# almost any signal (<, <=, <>), and the trailing count climbs one signal at a time through a
# burst, so = behaves almost like >=.
_LOW_OPS = frozenset({"<", "<=", "<>", "="})
# Averages, percentiles and medians do not climb with the signal count, so no operator warning.
_NO_WARNING_KINDS = ("value_avg", "value_percentile", "value_median")


def condition_warning(spec: CorrelationSpec) -> Optional[str]:
    """Return a warning for conditions a sliding window meets too easily, else None.

    That is ``not`` in an extended condition and the low operators (``<``, ``<=``, ``<>``, ``=``).
    """
    if spec.negated:
        return f"correlation {spec.title}: a 'not' condition on a sliding window can match far more than intended"
    if spec.extended is not None or spec.op not in _LOW_OPS or spec.kind in _NO_WARNING_KINDS:
        return None
    name = "rule_count" if spec.kind == "temporal" else spec.kind
    return (f"correlation {spec.title}: condition {name} {spec.op} {spec.threshold} on a sliding window "
            "can match far more than intended")


def render_extended(node, labels: Mapping[str, str]) -> Tuple[str, bool]:
    """Render an extended condition tree as SQL over ``window_rules``; also report whether it has ``NOT``."""
    if isinstance(node, SigmaRuleReference):
        return f"array_contains(window_rules, {sql_string_literal(labels[node.reference])})", False
    if isinstance(node, CorrelationConditionNOT):
        parts = [render_extended(arg, labels) for arg in node.args]
        return f"(NOT {parts[0][0]})", True
    parts = [render_extended(arg, labels) for arg in node.args]
    joiner = " AND " if isinstance(node, CorrelationConditionAND) else " OR "
    if not isinstance(node, (CorrelationConditionAND, CorrelationConditionOR)):
        raise ValueError(f"unsupported extended condition node {type(node).__name__}")
    return f"({joiner.join(p for p, _ in parts)})", any(n for _, n in parts)


def chain_depth(rule: SigmaCorrelationRule, _path: Tuple[int, ...] = ()) -> int:
    """Chain depth of a correlation: 1 plus the deepest referenced correlation (1 over base rules only).

    Raises ValueError("correlation reference cycle") when the references loop back.
    """
    if id(rule) in _path:
        raise ValueError(f"correlation reference cycle through {rule.title}")
    children = [ref.rule for ref in rule.referenced_rules if isinstance(ref.rule, SigmaCorrelationRule)]
    return 1 + max((chain_depth(child, (*_path, id(rule))) for child in children), default=0)


def chain_context(child: SigmaCorrelationRule, child_spec: CorrelationSpec) -> Dict[str, str]:
    """Context entries a correlation needs so that the correlations over it can read its signals.

    Only keys that are output columns of ``child`` are included; a parent whose key isn't one
    fails on its own (``check_chain_keys``).
    """
    columns = {name.lower() for name in correlation_context(child_spec)}
    return {key: f"{{{context_key(field)}}}" for key, field in correlation_keys(child).items()
            if context_key(field).lower() in columns}


def check_chain_keys(parent: SigmaCorrelationRule, child: SigmaCorrelationRule, child_spec: CorrelationSpec) -> None:
    """Raise ValueError when a key ``parent`` uses is not an output column of its child ``child``."""
    columns = list(correlation_context(child_spec))
    lowered = {name.lower() for name in columns}
    for field in correlation_keys(child, only=parent).values():
        if context_key(field).lower() not in lowered:
            raise ValueError(
                f"key {field} is not an output column of correlation {child.title} "
                f"(columns: {', '.join(sorted(columns))})")


def spec_from_rule(rule: SigmaCorrelationRule) -> CorrelationSpec:
    """Reduce a pySigma correlation rule to a spec, raising ValueError for unsupported ones."""
    if rule.type not in (SigmaCorrelationType.EVENT_COUNT, SigmaCorrelationType.VALUE_COUNT,
                         SigmaCorrelationType.TEMPORAL, SigmaCorrelationType.VALUE_SUM,
                         SigmaCorrelationType.VALUE_AVG, SigmaCorrelationType.TEMPORAL_ORDERED,
                         SigmaCorrelationType.VALUE_PERCENTILE, SigmaCorrelationType.VALUE_MEDIAN):
        raise ValueError(
            f"correlation type {rule.type.name.lower()} not supported by the lakewatch format "
            "(supported: event_count, value_count, temporal, value_sum, value_avg, "
            "value_percentile, value_median, temporal_ordered)"
        )
    references = rule.referenced_rules
    condition = rule.condition
    extended = negated = None
    if isinstance(condition, SigmaExtendedCorrelationCondition):
        if rule.type == SigmaCorrelationType.TEMPORAL_ORDERED:
            raise ValueError("temporal_ordered does not support extended conditions")
        if rule.type != SigmaCorrelationType.TEMPORAL:
            raise ValueError("extended conditions are not supported yet")
        labels = {ref.reference: rule_label(ref.rule) for ref in references}
        extended, negated = render_extended(condition.parsed, labels)
    elif not isinstance(condition, SigmaCorrelationCondition):
        raise ValueError("extended conditions are not supported yet")
    kind = rule.type.name.lower()
    if kind == "temporal_ordered" and (condition.op != SigmaCorrelationConditionOperator.GTE
                                       or condition.count != len(references)):
        raise ValueError(
            f"temporal_ordered supports only the default condition (gte {len(references)})")
    is_value = kind == "value_count" or kind in NUMERIC_KINDS
    keys = tuple(context_key(f) for f in rule.group_by or [])
    fieldref = condition.fieldref if is_value and extended is None and condition.fieldref else []
    fields = [fieldref] if isinstance(fieldref, str) else list(fieldref)
    if kind in NUMERIC_KINDS:
        if not fields:
            raise ValueError(f"{kind} needs condition.field")
        if not isinstance(fieldref, str):
            raise ValueError(f"{kind} takes one field, not a list")
    percentile = None
    if kind == "value_percentile":
        percentile = getattr(condition, "percentile", None)
        if percentile is None:
            raise ValueError("value_percentile needs condition.percentile")
        if not 1 <= percentile <= 99:
            raise ValueError("value_percentile: percentile must be between 1 and 99")
    value_keys = tuple(dict.fromkeys(context_key(f) for f in fields))
    named = [("group-by key", k) for k in keys] + [(f"{kind} field key", k) for k in value_keys]
    for what, key in named:
        if key.lower() in RESERVED_COLUMNS:
            hint = ""
            if what != "group-by key" and any(isinstance(ref.rule, SigmaCorrelationRule) for ref in references):
                child = next(ref.rule for ref in references if isinstance(ref.rule, SigmaCorrelationRule))
                hint = (f"; use an alias (aliases: {{n: {{{child.name or child.title}: {key}}}}}) "
                        "and field: n")
            raise ValueError(
                f"{what} {key} clashes with a column of the correlation SQL "
                f"(reserved: {', '.join(sorted(RESERVED_COLUMNS))}){hint}")
    return CorrelationSpec(
        kind=kind,
        keys=keys,
        value_keys=value_keys,
        op=">=" if extended else _OPS[condition.op],
        threshold=0 if extended else condition.count,
        seconds=rule.timespan.seconds,
        title=rule.title,
        extended=extended,
        negated=bool(negated),
        refs=tuple(rule_label(ref.rule) for ref in references),
        depth=chain_depth(rule),
        percentile=percentile,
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


def correlation_keys(rule: SigmaRule, only: Optional[SigmaCorrelationRule] = None) -> Dict[str, str]:
    """Map each context key used by correlations over ``rule`` (just ``only`` when given) to its Sigma field."""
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
        if id(corr) in seen or (only is not None and corr is not only):
            continue
        seen.add(id(corr))
        names = list(corr.group_by or [])
        fieldref = getattr(corr.condition, "fieldref", None) if corr.condition else None
        if isinstance(fieldref, str):
            names.append(fieldref)
        elif fieldref:
            names.extend(fieldref)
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
