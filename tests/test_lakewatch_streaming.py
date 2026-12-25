"""Tests for the Lakewatch streaming predicate checker and helpers."""

import pytest

from sigma.backends.databricks.lakewatch_streaming import (
    MAX_PREDICATE_CHARS,
    check_predicate,
    inline_placeholders,
    like_literal,
    qualify_table,
)


@pytest.mark.parametrize("expr", [
    "lower(a) = 'x'",
    "a ILIKE '%x%'",
    "a RLIKE '(?iu)^x$'",
    "lower(a) in ('x', 'y')",
    "try_variant_get(event, '$.CommandLine', 'string') ILIKE '%x%'",
    "CAST(raw:a.b AS STRING) = 'x'",
    "a IS NOT NULL",
    "NOT (a = 1 OR b <> 2)",
    "CASE WHEN a = 1 THEN true ELSE false END = true",
    "endswith(a, 'x') = true",
    "a = 'contains(x) || y[0] - 1 BETWEEN'",
    "a.b.c = 'x' AND `odd-name` = 'y'",
    "a ILIKE concat('%', b, '%')",
    "(a = 1) AND (b = 2)",
])
def test_check_predicate_accepts(expr):
    assert check_predicate(expr) is None


@pytest.mark.parametrize("expr, word", [
    ("startswith(lower(a), 'x')", "startswith"),
    ("contains(a, 'x')", "contains"),
    ("exists(arr, x -> x = 1)", "exists"),
    ("ip_cidr_contains('10.0.0.0/8', a)", "ip_cidr_contains"),
    ("a BETWEEN 1 AND 2", "BETWEEN"),
    ("a LIKE ANY ('x', 'y')", "LIKE ANY"),
    ("concat(a, b) || c = 'x'", "||"),
    ("a[0] = 1", "subscript"),
    ("a + 1 > 2", "arithmetic"),
    ("a - b > 2", "arithmetic"),
    ("a = -1", "arithmetic"),
    ("a", "predicate"),
    ("endswith(a, 'x')", "predicate"),
    ("(endswith(a, 'x'))", "predicate"),
    ("raw:a = 'x'", "cast"),
    ("x IN (SELECT y FROM t)", "SELECT"),
    ("IN_TIMERANGE(time)", "in_timerange"),
])
def test_check_predicate_rejects(expr, word):
    reason = check_predicate(expr)
    assert reason is not None and word.lower() in reason.lower()


def test_check_predicate_length():
    reason = check_predicate("a = '" + "x" * MAX_PREDICATE_CHARS + "'")
    assert reason is not None and "32768" in reason


def test_check_predicate_empty():
    assert check_predicate("  ") is not None


def test_like_literal():
    assert like_literal("C:\\Windows\\", True, False) == r"'%C:\\\\Windows\\\\'"
    assert like_literal("50%_off", True, True) == r"'%50\\%\\_off%'"
    assert like_literal("it's", False, True) == r"'it\'s%'"
    assert like_literal("x", False, False) == "'x'"


def test_qualify_table():
    assert qualify_table("t", "c", "s") == "c.s.t"
    assert qualify_table("s2.t", "c", "s") == "c.s2.t"
    assert qualify_table("c2.s2.t", "c", "s") == "c2.s2.t"


def test_inline_placeholders():
    assert inline_placeholders(
        "X on {Sigma_Entity} by {user}", {"sigma_entity": "coalesce(a, b)"}
    ) == "X on {coalesce(a, b)} by {user}"
    assert inline_placeholders("{ cmd }", {"cmd": "x.y"}) == "{x.y}"
