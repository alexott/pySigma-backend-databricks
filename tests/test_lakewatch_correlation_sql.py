"""Tests for the pure SQL builder of Lakewatch correlation rules."""

import copy

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.databricks.lakewatch_correlation import (
    RULE_NAMES_MARKER,
    SIGMA_RULE_MARKER,
    CorrelationSpec,
    build_sql,
    chain_context,
    check_chain_keys,
    condition_warning,
    context_key,
    correlation_context,
    correlation_keys,
    correlation_lookback,
    correlation_summary,
    duration_seconds,
    format_duration,
    spec_from_rule,
)

VC = CorrelationSpec("value_count", ("userIdentity_arn",), ("eventName",), ">=", 15, 600, "Sweep")
EC = CorrelationSpec("event_count", ("caller",), (), ">=", 5, 60, "Burst")


def test_context_key():
    assert context_key("userIdentity.arn") == "userIdentity_arn"
    assert context_key("Event-Data[x]") == "Event_Data_x_"


def test_durations():
    assert duration_seconds("24h") == 86400
    assert duration_seconds("15 m") == 900
    assert duration_seconds("7 days") == 604800
    assert format_duration(87000) == "1450m"
    assert format_duration(86400) == "1d"
    with pytest.raises(ValueError):
        duration_seconds("soon")


def test_value_count_sql():
    sql = build_sql(VC, "`c`.`__lakewatch`.`signals`")
    assert "FROM `c`.`__lakewatch`.`signals`" in sql
    assert "WHERE IN_TIMERANGE(event_time)" in sql
    assert f"rule_name IN ({RULE_NAMES_MARKER})" in sql
    assert "get_json_object(context, '$.userIdentity_arn') AS `userIdentity_arn`" in sql
    assert "get_json_object(context, '$.eventName') AS `eventName`" in sql
    assert "`userIdentity_arn` IS NOT NULL AND `eventName` IS NOT NULL" in sql
    assert "count(*) OVER g AS event_count" in sql
    assert "size(collect_set(`eventName`) OVER g) AS value_count" in sql
    assert "min(event_time) OVER g AS window_start" in sql
    assert "collect_set(sigma_rule) OVER g AS window_rules" in sql
    assert ("WINDOW g AS (PARTITION BY `userIdentity_arn` ORDER BY event_time "
            "RANGE BETWEEN INTERVAL 600 SECONDS PRECEDING AND CURRENT ROW)") in sql
    assert ("SELECT max(event_time) AS time, min(window_start) AS window_start, max(event_time) AS window_end, "
            "`userIdentity_arn`, max(event_count) AS event_count, max(value_count) AS value_count, "
            "array_join(array_sort(array_distinct(flatten(collect_list(window_rules)))), ', ') AS rules") in sql
    assert "FROM w\nWHERE value_count >= 15\nGROUP BY `userIdentity_arn`\nHAVING count(*) > 0" in sql
    assert "window(" not in sql
    assert sql.index("IN_TIMERANGE") < sql.index("),\nw AS (")  # filter inside the first CTE


def test_sql_has_sigma_rule_case():
    sql = build_sql(EC, "`c`.`__lakewatch`.`signals`")
    assert f"CASE rule_name {SIGMA_RULE_MARKER} END AS sigma_rule" in sql
    assert "collect_set(sigma_rule) OVER g AS window_rules" in sql


def test_temporal_sql():
    spec = CorrelationSpec("temporal", ("User",), (), ">=", 2, 300, "T")
    sql = build_sql(spec, "t")
    assert "size(collect_set(sigma_rule) OVER g) AS rule_count" in sql
    assert "max(rule_count) AS rule_count" in sql
    assert "WHERE rule_count >= 2" in sql
    assert list(correlation_context(spec))[:3] == ["User", "event_count", "rule_count"]


def test_value_count_sql_two_fields():
    spec = CorrelationSpec("value_count", ("k",), ("a", "b"), ">", 2, 60, "Two")
    sql = build_sql(spec, "t")
    assert "get_json_object(context, '$.a') AS `a`, get_json_object(context, '$.b') AS `b`" in sql
    assert "size(collect_set(struct(`a`, `b`)) OVER g) AS value_count" in sql
    assert "`k` IS NOT NULL AND `a` IS NOT NULL AND `b` IS NOT NULL" in sql
    assert "WHERE value_count > 2" in sql


def test_value_count_sql_value_key_is_group_key():
    spec = CorrelationSpec("value_count", ("k",), ("k",), ">", 2, 60, "Same")
    sql = build_sql(spec, "t")
    assert sql.count("AS `k`") == 1


def test_event_count_sql_and_no_group_by():
    sql = build_sql(EC, "t")
    assert "WHERE event_count >= 5" in sql and "value_count" not in sql
    assert "RANGE BETWEEN INTERVAL 60 SECONDS PRECEDING AND CURRENT ROW" in sql
    bare = build_sql(CorrelationSpec("event_count", (), (), ">", 3, 3600, "X"), "t")
    assert "WINDOW g AS (ORDER BY event_time RANGE BETWEEN INTERVAL 3600 SECONDS PRECEDING AND CURRENT ROW)" in bare
    assert "PARTITION BY" not in bare and "GROUP BY" not in bare
    assert bare.endswith("FROM w\nWHERE event_count > 3\nHAVING count(*) > 0")
    assert "IS NOT NULL" not in bare
    assert "max(event_time) AS window_end, max(event_count) AS event_count" in bare


def test_sub_minute_timespan_sql():
    sql = build_sql(CorrelationSpec("event_count", ("k",), (), ">", 3, 10, "X"), "t")
    assert "RANGE BETWEEN INTERVAL 10 SECONDS PRECEDING AND CURRENT ROW" in sql


def test_condition_warning():
    assert condition_warning(VC) is None
    assert condition_warning(CorrelationSpec("event_count", (), (), ">", 3, 60, "X")) is None
    for op in ("<", "<=", "<>", "="):
        message = condition_warning(CorrelationSpec("event_count", (), (), op, 3, 60, "X"))
        assert message == (f"correlation X: condition event_count {op} 3 on a sliding window "
                           "can match far more than intended")
    message = condition_warning(CorrelationSpec("value_count", (), ("v",), "=", 5, 60, "Y"))
    assert message == "correlation Y: condition value_count = 5 on a sliding window can match far more than intended"


def test_output_helpers():
    assert correlation_summary(VC) == "Sweep by {userIdentity_arn}"
    assert correlation_summary(CorrelationSpec("event_count", (), (), ">", 3, 60, "X")) == "X"
    assert list(correlation_context(VC)) == [
        "userIdentity_arn",
        "event_count",
        "value_count",
        "window_start",
        "window_end",
        "rules",
    ]
    assert correlation_lookback(VC, "24h", None) == "1450m"
    assert correlation_lookback(VC, "1h", "3d") == "3d"


BASE = """
title: Base
name: base
id: 11111111-1111-1111-1111-111111111111
status: test
logsource: {product: aws, service: cloudtrail}
detection:
  sel: {eventSource: x}
  condition: sel
"""
OTHER = "---" + BASE.replace("Base", "Other").replace("name: base", "name: other").replace("11111111", "22222222")


def _corr(
    title,
    rtype="value_count",
    group_by="[userIdentity.arn]",
    timespan="10m",
    cond="gte: 15",
    field="eventName",
    extra="",
    ref="base",
):
    field_line = f"    field: {field}\n" if field else ""
    condition = f"  condition:\n    {cond}\n" if cond is not None else ""
    return f"""
---
title: {title}
name: {title.lower()}
status: test
correlation:
  type: {rtype}
  rules: [{ref}]
  group-by: {group_by}
  timespan: {timespan}
{extra}{condition}{field_line}"""


def _load(*docs):
    col = SigmaCollection.from_yaml("".join(docs))
    col.resolve_rule_references()
    return col.rules


def test_spec_value_count():
    corr = _load(BASE, _corr("C"))[1]
    assert spec_from_rule(corr) == CorrelationSpec(
        "value_count", ("userIdentity_arn",), ("eventName",), ">=", 15, 600, "C",
        refs=("base",),
    )


def test_spec_value_count_list_field():
    corr = _load(BASE, _corr("C", field="[eventName, sourceIPAddress]"))[1]
    assert spec_from_rule(corr).value_keys == ("eventName", "sourceIPAddress")


def test_spec_seconds_and_neq():
    corr = _load(BASE, _corr("C", timespan="10s", cond="neq: 4"))[1]
    spec = spec_from_rule(corr)
    assert (spec.seconds, spec.op, spec.threshold) == (10, "<>", 4)
    assert condition_warning(spec) == (
        "correlation C: condition value_count <> 4 on a sliding window can match far more than intended")
    spec = spec_from_rule(_load(BASE, _corr("C", cond="lt: 2"))[1])
    assert spec.op == "<" and condition_warning(spec)


def test_spec_event_count_no_group_by():
    corr = _load(BASE, _corr("C", rtype="event_count", group_by="[]", cond="gt: 3", field=None))[1]
    assert spec_from_rule(corr) == CorrelationSpec(
        "event_count", (), (), ">", 3, 600, "C", refs=("base",))


def test_spec_temporal_default_condition():
    rules = _load(BASE, OTHER, _corr("T", rtype="temporal", ref="base, other", cond=None, field=None))
    spec = spec_from_rule(rules[2])
    assert (spec.kind, spec.op, spec.threshold, spec.refs) == ("temporal", ">=", 2, ("base", "other"))


def _chain(child_group_by="[userIdentity.arn]", parent_group_by="[userIdentity.arn]"):
    return _load(BASE, OTHER, _corr("C", rtype="event_count", group_by=child_group_by, cond="gt: 3", field=None),
                 _corr("P", rtype="temporal", group_by=parent_group_by, ref="c, other", cond=None, field=None))


def test_spec_chain_depth_and_lookback():
    _, _, child, parent = _chain()
    assert spec_from_rule(child).depth == 1
    spec = spec_from_rule(parent)
    assert spec.depth == 2 and spec.refs == ("c", "other")
    assert correlation_lookback(spec, "1h", None) == format_duration(600 + 7200)
    assert correlation_lookback(spec, "1h", "1d") == "1d"
    assert correlation_lookback(spec_from_rule(child), "1h", None) == format_duration(600 + 3600)


def test_spec_chain_cycle():
    rules = _load(_corr("A", rtype="event_count", ref="b", cond="gt: 3", field=None),
                  _corr("B", rtype="event_count", ref="a", cond="gt: 3", field=None))
    with pytest.raises(ValueError, match="correlation reference cycle"):
        spec_from_rule(rules[0])


def test_chain_context():
    _, _, child, parent = _chain()
    assert chain_context(child, spec_from_rule(child)) == {"userIdentity_arn": "{userIdentity_arn}"}


def test_chain_context_missing_key():
    _, _, child, parent = _chain(child_group_by="[User]", parent_group_by="[ComputerName]")
    spec = spec_from_rule(child)
    assert chain_context(child, spec) == {}  # only what the child can provide
    with pytest.raises(ValueError, match=r"key ComputerName is not an output column of correlation C \(columns: "):
        check_chain_keys(parent, child, spec)


def test_keys_plain_and_value():
    rules = _load(BASE, _corr("C"))
    assert correlation_keys(rules[0]) == {"userIdentity_arn": "userIdentity.arn", "eventName": "eventName"}


ALIAS = """  aliases:
    src:
      base: sourceIPAddress
"""


def test_keys_alias_and_deepcopy():
    rules = _load(BASE, _corr("C", group_by="[src]", extra=ALIAS, rtype="event_count", field=None))
    expected = {"src": "sourceIPAddress", "sourceIPAddress": "sourceIPAddress"}
    assert correlation_keys(rules[0]) == expected
    assert correlation_keys(copy.deepcopy(rules[0])) == expected


def test_keys_alias_missing_mapping():
    rules = _load(
        BASE,
        OTHER,
        _corr(
            "C",
            group_by="[src]",
            extra=ALIAS.replace("base:", "other:"),
            rtype="event_count",
            field=None,
            ref="base, other",
        ),
    )
    with pytest.raises(ValueError, match="alias src of correlation C has no field for rule Base"):
        correlation_keys(rules[0])


def test_keys_list_field():
    rules = _load(BASE, _corr("C", field="[eventName, sourceIPAddress]"))
    assert correlation_keys(rules[0]) == {
        "userIdentity_arn": "userIdentity.arn", "eventName": "eventName", "sourceIPAddress": "sourceIPAddress"}


def test_keys_union_of_two_correlations():
    rules = _load(BASE, _corr("C"), _corr("D", group_by="[sourceIPAddress]", rtype="event_count", field=None))
    assert correlation_keys(rules[0]) == {
        "userIdentity_arn": "userIdentity.arn",
        "eventName": "eventName",
        "sourceIPAddress": "sourceIPAddress",
    }


def test_keys_collision():
    rules = _load(
        BASE,
        _corr("C", group_by="[a.b]", rtype="event_count", field=None),
        _corr("D", group_by="[a_b]", rtype="event_count", field=None),
    )
    with pytest.raises(ValueError, match="context key a_b"):
        correlation_keys(rules[0])


def test_keys_unreferenced_rule():
    rules = _load(BASE, OTHER, _corr("C"))
    assert correlation_keys(rules[1]) == {}


# --- final review fixes ------------------------------------------------------------------------


@pytest.mark.parametrize("alias, key", [("1src", "_1src"), ("src-ip", "src_ip")])
def test_keys_alias_uses_context_key(alias, key):
    extra = ALIAS.replace("src:", f"{alias}:")
    rules = _load(BASE, _corr("C", group_by=f"[{alias}]", extra=extra, rtype="event_count", field=None))
    assert correlation_keys(rules[0]) == {key: "sourceIPAddress", "sourceIPAddress": "sourceIPAddress"}
    assert spec_from_rule(rules[1]).keys == (key,)


RESERVED = ["rule", "event_time", "time", "window_start", "window_end", "event_count", "value_count", "rules",
            "window_rules", "g"]


@pytest.mark.parametrize("name", [*RESERVED, "Event_Count"])
def test_spec_rejects_reserved_group_by_key(name):
    corr = _load(BASE, _corr("C", group_by=f"[{name}]"))[1]
    with pytest.raises(ValueError, match=f"group-by key {name} clashes with a column of the correlation SQL"):
        spec_from_rule(corr)


@pytest.mark.parametrize("name", ["window", "rule_count", "value_sum", "value_avg", "value_percentile",
                                  "value_median", "sigma_rule", "start", "prev_start", "is_new"])
def test_reserved_new_columns(name):
    corr = _load(BASE, _corr("C", group_by=f"[{name}]"))[1]
    with pytest.raises(ValueError, match=f"group-by key {name} clashes with a column of the correlation SQL"):
        spec_from_rule(corr)


def test_spec_rejects_reserved_alias_and_value_key():
    extra = ALIAS.replace("src:", "window_end:")
    corr = _load(BASE, _corr("C", group_by="[window_end]", extra=extra, rtype="event_count", field=None))[1]
    with pytest.raises(ValueError, match="group-by key window_end clashes"):
        spec_from_rule(corr)
    corr = _load(BASE, _corr("C", field="event_time"))[1]
    with pytest.raises(ValueError, match="value_count field key event_time clashes"):
        spec_from_rule(corr)
    corr = _load(BASE, _corr("C", field="[eventName, window_rules]"))[1]
    with pytest.raises(ValueError, match="value_count field key window_rules clashes"):
        spec_from_rule(corr)


def test_sql_quotes_key_identifiers():
    sql = build_sql(VC, "t")
    assert "get_json_object(context, '$.userIdentity_arn') AS `userIdentity_arn`" in sql
    assert "PARTITION BY `userIdentity_arn` ORDER BY event_time" in sql
    assert "GROUP BY `userIdentity_arn`" in sql
    assert "`userIdentity_arn` IS NOT NULL AND `eventName` IS NOT NULL" in sql
    assert "collect_set(`eventName`) OVER g" in sql
    assert "max(event_time) AS window_end, `userIdentity_arn`, max(event_count)" in sql


def test_keys_collision_case_insensitive():
    rules = _load(
        BASE,
        _corr("C", group_by="[User]", rtype="event_count", field=None),
        _corr("D", group_by="[user]", rtype="event_count", field=None),
    )
    with pytest.raises(ValueError, match="context key user is used for fields User and user"):
        correlation_keys(rules[0])


EXT = """
---
title: Ext
name: ext
status: test
correlation:
  type: temporal
  group-by: [userIdentity.arn]
  timespan: 5m
  condition: "base and not other"
"""


def test_render_extended():
    from sigma.correlations import SigmaExtendedCorrelationCondition

    from sigma.backends.databricks.lakewatch_correlation import render_extended

    tree = SigmaExtendedCorrelationCondition("a and not (b or c)").parsed
    assert render_extended(tree, {"a": "a", "b": "b", "c": "c"}) == (
        "(array_contains(window_rules, 'a') AND (NOT (array_contains(window_rules, 'b') "
        "OR array_contains(window_rules, 'c'))))", True)


def test_spec_temporal_extended_without_rules_list():
    spec = spec_from_rule(_load(BASE, OTHER, EXT)[2])
    assert spec.extended is not None
    assert spec.negated is True
    assert spec.refs == ("base", "other")
    assert condition_warning(spec) == (
        "correlation Ext: a 'not' condition on a sliding window can match far more than intended")


def test_extended_sql():
    spec = spec_from_rule(_load(BASE, OTHER, EXT)[2])
    sql = build_sql(spec, "t")
    assert "WHERE (array_contains(window_rules, 'base') AND (NOT array_contains(window_rules, 'other')))" in sql
    assert "rule_count" not in sql
    assert "rule_count" not in correlation_context(spec)


def test_low_temporal_condition_warns():
    spec = spec_from_rule(_load(BASE, OTHER, _corr("T", rtype="temporal", cond="lt: 2", field=None,
                                                   ref="base, other"))[2])
    assert condition_warning(spec) == (
        "correlation T: condition rule_count < 2 on a sliding window can match far more than intended")


def test_value_sum_sql():
    spec = CorrelationSpec("value_sum", ("userIdentity_arn",), ("bytes",), ">", 1000000, 600, "S")
    sql = build_sql(spec, "t")
    assert "try_cast(get_json_object(context, '$.bytes') AS DOUBLE) AS `bytes`" in sql
    assert "sum(`bytes`) OVER g AS value_sum" in sql
    assert "max(value_sum) AS value_sum" in sql
    assert "WHERE value_sum > 1000000" in sql
    assert "`bytes` IS NOT NULL" in sql
    assert "get_json_object(context, '$.userIdentity_arn') AS `userIdentity_arn`" in sql


def test_value_percentile_sql():
    spec = CorrelationSpec("value_percentile", (), ("bytes",), ">", 100, 600, "P", percentile=95)
    sql = build_sql(spec, "t")
    assert "try_cast(get_json_object(context, '$.bytes') AS DOUBLE) AS `bytes`" in sql
    assert "percentile(`bytes`, 0.95) OVER g AS value_percentile" in sql
    assert "max(value_percentile) AS value_percentile" in sql
    assert "WHERE value_percentile > 100" in sql
    assert "percentile(`bytes`, 0.05) OVER g" in build_sql(
        CorrelationSpec("value_percentile", (), ("bytes",), ">", 1, 60, "P", percentile=5), "t")


def test_value_median_sql():
    sql = build_sql(CorrelationSpec("value_median", (), ("bytes",), ">", 100, 600, "M"), "t")
    assert "percentile(`bytes`, 0.5) OVER g AS value_median" in sql
    assert "median(" not in sql.replace("value_median(", "")
    assert "max(value_median) AS value_median" in sql
    assert "WHERE value_median > 100" in sql


@pytest.mark.parametrize("percentile,message", [
    (None, "value_percentile needs condition.percentile"),
    (0, "value_percentile: percentile must be between 1 and 99"),
    (100, "value_percentile: percentile must be between 1 and 99"),
])
def test_spec_percentile_errors(percentile, message):
    cond = "gt: 5" + (f"\n    percentile: {percentile}" if percentile is not None else "")
    text = _corr("C", rtype="value_percentile", field="bytes", cond=cond)
    corr = _load(BASE, text)[1]  # pySigma loads all of these; spec_from_rule rejects them
    with pytest.raises(ValueError, match=message):
        spec_from_rule(corr)


def test_spec_percentile_ok():
    text = _corr("C", rtype="value_percentile", field="bytes", cond="gt: 5\n    percentile: 90")
    spec = spec_from_rule(_load(BASE, text)[1])
    assert (spec.kind, spec.percentile, spec.value_keys) == ("value_percentile", 90, ("bytes",))
    assert list(correlation_context(spec))[:3] == ["userIdentity_arn", "event_count", "value_percentile"]
    assert condition_warning(spec) is None


def test_value_avg_sql():
    sql = build_sql(CorrelationSpec("value_avg", (), ("bytes",), ">", 500, 600, "A"), "t")
    assert "avg(`bytes`) OVER g AS value_avg" in sql
    assert "max(value_avg) AS value_avg" in sql
    assert "WHERE value_avg > 500" in sql


@pytest.mark.parametrize("rtype", ["value_sum", "value_avg"])
@pytest.mark.parametrize("field,message", [
    ("[a, b]", "{t} takes one field, not a list"),
])
def test_spec_value_sum_requires_one_field(rtype, field, message):
    corr = _load(BASE, _corr("C", rtype=rtype, field=field, cond="gt: 5"))[1]
    with pytest.raises(ValueError, match=message.format(t=rtype)):
        spec_from_rule(corr)


def test_spec_value_sum_ok():
    corr = _load(BASE, _corr("C", rtype="value_sum", field="bytes", cond="gt: 5"))[1]
    spec = spec_from_rule(corr)
    assert (spec.kind, spec.value_keys, spec.op, spec.threshold) == ("value_sum", ("bytes",), ">", 5)
    assert list(correlation_context(spec)) == [
        "userIdentity_arn", "event_count", "value_sum", "window_start", "window_end", "rules"]


def test_condition_warning_value_types():
    low = {"value_sum": "correlation S: condition value_sum < 5 on a sliding window can match far more than intended"}
    assert condition_warning(CorrelationSpec("value_sum", (), ("b",), "<", 5, 60, "S")) == low["value_sum"]
    assert condition_warning(CorrelationSpec("value_avg", (), ("b",), "<", 5, 60, "S")) is None


@pytest.mark.parametrize("rtype", ["value_sum", "value_avg", "value_median"])
def test_numeric_type_without_field_rejected_by_pysigma(rtype):
    with pytest.raises(Exception, match="without field reference"):
        _load(BASE, _corr("C", rtype=rtype, field=None, cond="gt: 5"))


OO = CorrelationSpec("temporal_ordered", ("User",), (), ">=", 2, 3600, "O", refs=("a", "b"))


def test_ordered_sql_two_steps():
    sql = build_sql(OO, "t")
    for part in ("s1 AS (", "u2 AS (", "c2 AS (", "s2 AS (",
                 "max(start) OVER (PARTITION BY `User` ORDER BY event_time "
                 "RANGE BETWEEN INTERVAL 3600 SECONDS PRECEDING AND CURRENT ROW) AS prev_start",
                 "prev_start >= event_time - INTERVAL 3600 SECONDS", "FROM s2", "'a, b' AS rules",
                 "sigma_rule = 'a' AND `User` IS NOT NULL", "sigma_rule = 'b' AND `User` IS NOT NULL",
                 f"rule_name IN ({RULE_NAMES_MARKER})",
                 f"CASE rule_name {SIGMA_RULE_MARKER} END AS sigma_rule", "GROUP BY `User`", "HAVING count(*) > 0"):
        assert part in sql, part
    assert "s3" not in sql
    sig_where = sql[sql.index("FROM t\nWHERE"):sql.index("),\ns1")]
    assert "IS NOT NULL" not in sig_where
    assert list(correlation_context(OO)) == ["User", "window_start", "window_end", "rules"]
    assert condition_warning(OO) is None


def test_ordered_sql_three_steps_no_group_by():
    spec = CorrelationSpec("temporal_ordered", (), (), ">=", 3, 60, "O", refs=("a", "b", "c"))
    sql = build_sql(spec, "t")
    assert "s3 AS (" in sql and "FROM s3" in sql and "'a, b, c' AS rules" in sql
    assert "PARTITION BY" not in sql and "GROUP BY" not in sql
    assert "HAVING count(*) > 0" in sql


def test_ordered_sql_repeated_rule():
    spec = CorrelationSpec("temporal_ordered", ("User",), (), ">=", 3, 60, "O", refs=("a", "a", "b"))
    sql = build_sql(spec, "t")
    c2 = sql[sql.index("c2 AS ("):sql.index("s2 AS (")]
    c3 = sql[sql.index("c3 AS ("):sql.index("s3 AS (")]
    assert "AND INTERVAL 1 MICROSECOND PRECEDING)" in c2
    assert "AND CURRENT ROW)" in c3 and "MICROSECOND" not in c3


@pytest.mark.parametrize("cond,message", [
    ("EXT", "temporal_ordered does not support extended conditions"),
    ("gte: 1", r"temporal_ordered supports only the default condition \(gte 2\)"),
    ("gt: 2", r"temporal_ordered supports only the default condition \(gte 2\)"),
])
def test_spec_ordered_rejects(cond, message):
    if cond == "EXT":
        text = EXT.replace("type: temporal", "type: temporal_ordered")
    else:
        text = _corr("T", rtype="temporal_ordered", ref="base, other", cond=cond, field=None)
    with pytest.raises(ValueError, match=message):
        spec_from_rule(_load(BASE, OTHER, text)[2])


def test_spec_ordered_default():
    spec = spec_from_rule(_load(BASE, OTHER, _corr("T", rtype="temporal_ordered", ref="base, other", cond=None,
                                                    field=None))[2])
    assert (spec.kind, spec.refs, spec.keys, spec.seconds) == (
        "temporal_ordered", ("base", "other"), ("userIdentity_arn",), 600)


def test_keys_alias_in_list_field():
    rules = _load(BASE, _corr("C", extra=ALIAS, field="[src, eventName]"))
    assert correlation_keys(rules[0]) == {
        "userIdentity_arn": "userIdentity.arn", "src": "sourceIPAddress", "sourceIPAddress": "sourceIPAddress",
        "eventName": "eventName"}


@pytest.mark.parametrize("rtype, cond", [
    ("value_percentile", "lt: 5\n    percentile: 90"),
    ("value_median", "lt: 5"),
])
def test_percentile_median_lt_has_no_warning(rtype, cond):
    spec = spec_from_rule(_load(BASE, _corr("C", rtype=rtype, field="bytes", cond=cond))[1])
    assert spec.op == "<"
    assert condition_warning(spec) is None
