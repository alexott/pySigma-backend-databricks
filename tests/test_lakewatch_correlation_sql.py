"""Tests for the pure SQL builder of Lakewatch correlation rules."""

import pytest

from sigma.backends.databricks.lakewatch_correlation import (
    RULE_NAMES_MARKER,
    CorrelationSpec,
    build_sql,
    context_key,
    correlation_context,
    correlation_lookback,
    correlation_summary,
    duration_seconds,
    format_duration,
    spark_interval,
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
    assert "get_json_object(context, '$.userIdentity_arn') AS userIdentity_arn" in sql
    assert "get_json_object(context, '$.eventName') AS eventName" in sql
    assert "userIdentity_arn IS NOT NULL AND eventName IS NOT NULL" in sql
    assert "GROUP BY window(event_time, '10 minutes'), userIdentity_arn" in sql
    assert "HAVING count(DISTINCT eventName) >= 15" in sql
    assert "count(DISTINCT eventName) AS value_count" in sql
    assert sql.index("IN_TIMERANGE") < sql.index(")\nSELECT")   # filter inside the CTE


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
        "userIdentity_arn", "event_count", "value_count", "window_start", "window_end", "rules"]
    assert correlation_lookback(VC, "24h", None) == "1450m"
    assert correlation_lookback(VC, "1h", "3d") == "3d"
