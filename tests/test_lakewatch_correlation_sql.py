"""Tests for the pure SQL builder of Lakewatch correlation rules."""

import copy

import pytest
from sigma.collection import SigmaCollection

from sigma.backends.databricks.lakewatch_correlation import (
    RULE_NAMES_MARKER,
    CorrelationSpec,
    build_sql,
    context_key,
    correlation_context,
    correlation_keys,
    correlation_lookback,
    correlation_summary,
    duration_seconds,
    format_duration,
    spark_interval,
    spec_from_rule,
)

VC = CorrelationSpec("value_count", ("userIdentity_arn",), "eventName", ">=", 15, 600, "Sweep")
EC = CorrelationSpec("event_count", ("caller",), None, ">=", 5, 60, "Burst")


def test_context_key():
    assert context_key("userIdentity.arn") == "userIdentity_arn"
    assert context_key("Event-Data[x]") == "Event_Data_x_"


def test_durations():
    assert duration_seconds("24h") == 86400
    assert duration_seconds("15 m") == 900
    assert duration_seconds("7 days") == 604800
    assert format_duration(87000) == "1450m"
    assert format_duration(86400) == "1d"
    assert spark_interval(600) == "10 minutes"
    assert spark_interval(90) == "90 seconds"
    with pytest.raises(ValueError):
        spark_interval(30)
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
    assert "GROUP BY window(event_time, '10 minutes'), `userIdentity_arn`" in sql
    assert "HAVING count(DISTINCT `eventName`) >= 15" in sql
    assert "count(DISTINCT `eventName`) AS value_count" in sql
    assert sql.index("IN_TIMERANGE") < sql.index(")\nSELECT")  # filter inside the CTE


def test_event_count_sql_and_no_group_by():
    sql = build_sql(EC, "t")
    assert "HAVING count(*) >= 5" in sql and "value_count" not in sql
    bare = build_sql(CorrelationSpec("event_count", (), None, ">", 3, 3600, "X"), "t")
    assert "GROUP BY window(event_time, '1 hours')\n" in bare + "\n"
    assert "IS NOT NULL" not in bare


def test_output_helpers():
    assert correlation_summary(VC) == "Sweep by {userIdentity_arn}"
    assert correlation_summary(CorrelationSpec("event_count", (), None, ">", 3, 60, "X")) == "X"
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
{extra}  condition:
    {cond}
{field_line}"""


def _load(*docs):
    col = SigmaCollection.from_yaml("".join(docs))
    col.resolve_rule_references()
    return col.rules


def test_spec_value_count():
    corr = _load(BASE, _corr("C"))[1]
    assert spec_from_rule(corr) == CorrelationSpec(
        "value_count", ("userIdentity_arn",), "eventName", ">=", 15, 600, "C"
    )


def test_spec_event_count_no_group_by():
    corr = _load(BASE, _corr("C", rtype="event_count", group_by="[]", cond="gt: 3", field=None))[1]
    assert spec_from_rule(corr) == CorrelationSpec("event_count", (), None, ">", 3, 600, "C")


def test_spec_rejects_temporal_short_and_chains():
    rules = _load(BASE, OTHER, _corr("T", rtype="temporal", ref="base, other", cond="gte: 2", field=None))
    with pytest.raises(
        ValueError,
        match=r"correlation type temporal not supported by the lakewatch format "
        r"\(supported: event_count, value_count\)",
    ):
        spec_from_rule(rules[2])
    rules = _load(BASE, _corr("S", timespan="30s"))
    with pytest.raises(ValueError, match="timespan 30s is shorter than one minute"):
        spec_from_rule(rules[1])
    rules = _load(BASE, _corr("C"), _corr("Chain", ref="c"))
    with pytest.raises(ValueError, match="reference other correlation rules are not supported yet"):
        spec_from_rule(rules[2])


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


RESERVED = ["rule", "event_time", "time", "window_start", "window_end", "event_count", "value_count", "rules"]


@pytest.mark.parametrize("name", [*RESERVED, "Event_Count"])
def test_spec_rejects_reserved_group_by_key(name):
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


def test_sql_quotes_key_identifiers():
    sql = build_sql(VC, "t")
    assert "get_json_object(context, '$.userIdentity_arn') AS `userIdentity_arn`" in sql
    assert "GROUP BY window(event_time, '10 minutes'), `userIdentity_arn`" in sql
    assert "`userIdentity_arn` IS NOT NULL AND `eventName` IS NOT NULL" in sql
    assert "HAVING count(DISTINCT `eventName`) >= 15" in sql
    assert "window.end AS window_end, `userIdentity_arn`, count(DISTINCT" in sql


def test_keys_collision_case_insensitive():
    rules = _load(
        BASE,
        _corr("C", group_by="[User]", rtype="event_count", field=None),
        _corr("D", group_by="[user]", rtype="event_count", field=None),
    )
    with pytest.raises(ValueError, match="context key user is used for fields User and user"):
        correlation_keys(rules[0])
