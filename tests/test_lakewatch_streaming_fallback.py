"""Tests for -O rule_type=auto: fallback to batch rules and the conversion report keys."""

from tests.test_lakewatch_streaming_backend import (
    CS,
    NET,
    SIMPLE,
    _backend,
    _convert_recording,
    _docs,
    _rule,
)

# --- auto fallback and report -------------------------------------------------------------

CIDR_RULE = _rule("""  sel:
    DestinationIp|cidr: 10.0.0.0/8
    SourceIp|startswith: '192.'
  condition: sel""", title="Cidr", rule_id="5f1b9c8e-3c1a-4f0e-9a43-000000000002", logsource=NET)


def _auto(**options):
    backend = _backend(rule_type="auto", **options)
    docs, messages = _convert_recording(backend, _rule(SIMPLE), CIDR_RULE)
    return backend, docs, messages


def test_auto_fallback():
    backend, docs, messages = _auto()
    assert ["streaming" in d for d in docs] == [True, False]
    batch = docs[1]["batch"]["sql"]["query"]
    assert "IN_TIMERANGE(time)" in batch and "startswith(lower(" in batch and "ILIKE" not in batch
    results = [r["results"][0] for r in backend.last_report["rules"]]
    assert [r["rule_type"] for r in results] == ["streaming", "batch"]
    assert "streaming_fallback" not in results[0]
    assert "ip_cidr_contains" in results[1]["streaming_fallback"]
    fallback = [m for m in messages if "emitted as a batch rule" in m and "not a streaming rule" in m]
    assert len(fallback) == 1 and "ip_cidr_contains" in fallback[0]


def test_auto_fallback_needs_warehouse_for_batch_only():
    backend = _backend(rule_type="auto", warehouse_id=None, collect_errors=True)
    docs, _ = _convert_recording(backend, _rule(SIMPLE), CIDR_RULE)
    assert len(docs) == 1 and "streaming" in docs[0]
    assert "warehouse" in str(backend.errors[0][1])


def test_auto_brace_expression_falls_back():
    extra = """lakewatch:
  summary: "X {x}"
  select:
    x: "concat('{', aid)"
"""
    doc = _docs(_backend(rule_type="auto"), _rule(SIMPLE, extra=extra))[0]
    assert "batch" in doc and "streaming" not in doc


def test_auto_mixed_profiles():
    sysmon = "windows_sysmon_process"
    backend = _backend(rule_type="auto", parsers=f"{CS},{sysmon}", table_name=None,
                       table_map=f"{CS}:cs_events,{sysmon}:sysmon")
    docs, _ = _convert_recording(backend, _rule(SIMPLE))
    by_profile = {d["rule_name"].split("__")[-1]: d for d in docs}
    assert "streaming" in by_profile[CS] and "batch" in by_profile[sysmon]
    results = {r["profile"].split("@")[0]: r for r in backend.last_report["rules"][0]["results"]}
    assert results[CS]["rule_type"] == "streaming"
    assert results[sysmon]["rule_type"] == "batch" and results[sysmon]["streaming_fallback"]


def test_report_summary_counts():
    backend, _, _ = _auto()
    summary = backend.last_report["summary"]
    assert summary["streaming"] == 1 and summary["batch"] == 1
    plain = _backend()
    _convert_recording(plain, _rule(SIMPLE))
    assert "streaming" not in plain.last_report["summary"] and "batch" not in plain.last_report["summary"]
    assert "rule_type" not in plain.last_report["rules"][0]["results"][0]


def test_auto_no_duplicate_warnings():
    extra = """lakewatch:
  summary: "X {x}"
  select:
    x: "concat('{', aid)"
"""
    detection = """  sel:
    ParentImage|endswith: '\\Windows\\cmd.exe'
  condition: sel"""
    backend = _backend(rule_type="auto")
    _convert_recording(backend, _rule(detection, extra=extra))
    recorded = backend.last_report["rules"][0]["results"][0]["warnings"]
    assert len([w for w in recorded if "directory dropped" in w]) == 1
