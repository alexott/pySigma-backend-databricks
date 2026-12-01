"""Tests for Sigma correlation rules in the Lakewatch format: base rules and their documents."""

import json
import warnings
from pathlib import Path
from typing import List

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConfigurationError, SigmaConversionError

from sigma.backends.databricks import DatabricksBackend

BASE = """
title: Access Denied
id: 5f1b9c8e-2222-4a2b-8c3d-000000000001
name: base
status: test
logsource:
    product: aws
    service: cloudtrail
detection:
    sel:
        errorCode: AccessDenied
    condition: sel
"""

CORR = """
---
title: Denied Sweep
id: 5f1b9c8e-2222-4a2b-8c3d-000000000002
status: test
correlation:
    type: value_count
    rules:
        - base
    group-by:
        - userIdentity.arn
    timespan: 10m
    condition:
        field: eventName
        gte: 15
"""

CORR_GENERATE = CORR.replace("    type: value_count", "    type: value_count\n    generate: true")


def backend(**kwargs) -> DatabricksBackend:
    return DatabricksBackend(parsers="aws_cloudtrail", catalog_name="c", schema_name="s",
                             warehouse_id="w", table_name="t", **kwargs)


def _docs(b: DatabricksBackend, yaml_text: str) -> List[dict]:
    """Convert with the lakewatch format; correlations are still rejected (collected) for now."""
    output = b.convert(SigmaCollection.from_yaml(yaml_text), "lakewatch")
    return [doc for doc in yaml.safe_load_all(output) if doc]


def _base(b: DatabricksBackend, yaml_text: str) -> dict:
    return next(d for d in _docs(b, yaml_text) if d["rule_name"].startswith("access_denied"))


def test_base_rule_signal_only():
    base = _base(backend(collect_errors=True), BASE + CORR)
    assert base["suppress_until_time"] == "9999-12-31T23:59:59Z"
    assert base["deduplication"] == "DEDUPLICATION_ENABLED"
    assert base["deduplication_time_window"] == "1d"
    ctx = base["output"]["context"]
    assert ctx["userIdentity_arn"] == "{sigma_corr_userIdentity_arn}"
    assert ctx["eventName"] == "{sigma_corr_eventName}"
    assert base["output"]["default_context"] is True
    sql = base["batch"]["sql"]["query"]
    assert "AS `sigma_corr_userIdentity_arn`" in sql and "AS `sigma_corr_eventName`" in sql


def test_base_rule_dedup_window_follows_run_window():
    base = _base(backend(collect_errors=True, schedule="1h", extend_lookback="30m"), BASE + CORR)
    assert base["deduplication_time_window"] == "90m"


def test_base_rule_generate_true_not_suppressed():
    base = _base(backend(collect_errors=True), BASE + CORR_GENERATE)
    assert "suppress_until_time" not in base
    assert base["deduplication"] == "DEDUPLICATION_ENABLED"
    assert base["output"]["context"]["eventName"] == "{sigma_corr_eventName}"


def test_base_rule_is_converted_in_report():
    b = backend(collect_errors=True)
    _docs(b, BASE + CORR)
    record = next(r for r in b.last_report["rules"] if r["title"] == "Access Denied")
    assert record["status"] == "converted"
    assert record["results"][0]["rule_names"]


def test_unreferenced_rule_unchanged():
    (doc,) = _docs(backend(), BASE)
    assert not {"suppress_until_time", "deduplication", "deduplication_time_window"} & doc.keys()
    assert "context" not in doc["output"]
    assert "sigma_corr_" not in doc["batch"]["sql"]["query"]


def _with_override(context: str, select: str = "{src_ip: sourceIPAddress}") -> str:
    return BASE.replace("status: test", f"status: test\nlakewatch:\n    context: {context}\n    select: {select}")


def test_override_context_merges():
    base = _base(backend(collect_errors=True), _with_override("{src: '{src_ip}'}") + CORR)
    ctx = base["output"]["context"]
    assert {"src", "userIdentity_arn", "eventName"} <= ctx.keys()
    assert ctx["src"] == "{src_ip}"
    assert base["output"]["default_context"] is False
    assert "AS `src_ip`" in base["batch"]["sql"]["query"]


def test_override_context_same_value_is_accepted():
    text = _with_override("{eventName: '{sigma_corr_eventName}'}") + CORR
    base = _base(backend(collect_errors=True), text)
    assert base["output"]["context"]["eventName"] == "{sigma_corr_eventName}"


def test_override_context_clash_fails():
    text = _with_override("{userIdentity_arn: '{src_ip}'}") + CORR
    with pytest.raises(SigmaConversionError, match="clashes with correlation key userIdentity_arn"):
        backend().convert(SigmaCollection.from_yaml(text), "lakewatch")


def test_override_select_clash_fails():
    text = _with_override("{src: '{sourceIPAddress}'}", "{sigma_corr_eventName: sourceIPAddress}") + CORR
    with pytest.raises(SigmaConversionError, match="clashes with correlation key eventName"):
        backend().convert(SigmaCollection.from_yaml(text), "lakewatch")


def test_unresolvable_key_fails_base_rule():
    text = BASE + CORR.replace("userIdentity.arn", "NoSuchField")
    with pytest.raises(SigmaConversionError, match="NoSuchField") as info:
        backend().convert(SigmaCollection.from_yaml(text), "lakewatch")
    assert "Denied Sweep" in str(info.value)
    b = backend(collect_errors=True)
    assert _docs(b, text) == []
    record = next(r for r in b.last_report["rules"] if r["title"] == "Access Denied")
    assert record["status"] == "failed"
    assert "NoSuchField" in record["reason"] and "Denied Sweep" in record["reason"]


def test_discovery_reports_unresolvable_key():
    text = BASE + CORR.replace("userIdentity.arn", "NoSuchField")
    report = DatabricksBackend().discover_parsers(SigmaCollection.from_yaml(text))
    base = next(e for e in report["rules"] if e["title"] == "Access Denied")
    assert base["convertible"] == []
    assert "NoSuchField" in base["not_convertible"]["aws_cloudtrail"]


def test_finalize_flag_is_per_format():
    b = backend()
    b.convert(SigmaCollection.from_yaml(BASE), "lakewatch")
    assert b.finalize_correlation_subqueries is True
    with pytest.raises(SigmaConfigurationError):  # parsers= is lakewatch-only; the flag is reset first
        b.convert_rule(SigmaCollection.from_yaml(BASE).rules[0], "dbsql")
    assert b.finalize_correlation_subqueries is False
    plain = DatabricksBackend()
    plain.discover_parsers(SigmaCollection.from_yaml(BASE))
    assert plain.finalize_correlation_subqueries is False


BUNDLED = (Path(__file__).parent.parent / "sigma" / "backends" / "databricks"
           / "lakewatch_schemas" / "builtin.json")


def _pack_backend(tmp_path) -> DatabricksBackend:
    data = json.loads(BUNDLED.read_text())
    entry = data["parsers"]["aws_cloudtrail"]
    entry["uuid"] = "11111111-2222-3333-4444-555555555555"
    path = tmp_path / "schemas.json"
    path.write_text(json.dumps({"parsers": {"aws_cloudtrail": entry}}))
    return DatabricksBackend(target="content_pack", parsers="aws_cloudtrail", lakewatch_schemas=str(path),
                             collect_errors=True)


def test_content_pack_skips_signal_only_base_rule(tmp_path):
    b = _pack_backend(tmp_path)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        output = b.convert(SigmaCollection.from_yaml(BASE + CORR), "lakewatch")
    assert not [d for d in yaml.safe_load_all(output) if d]
    record = next(r for r in b.last_report["rules"] if r["title"] == "Access Denied")
    assert record["status"] == "skipped"
    assert record["reason"] == "referenced by a correlation rule (content_pack)"


def test_content_pack_generate_true_base_rule_is_plain(tmp_path):
    b = _pack_backend(tmp_path)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        output = b.convert(SigmaCollection.from_yaml(BASE + CORR_GENERATE), "lakewatch")
    (doc,) = [d for d in yaml.safe_load_all(output) if d]
    body = doc["rule"]
    assert not {"suppress_until_time", "deduplication", "deduplication_time_window"} & body.keys()
    assert "context" not in body["output"]
    assert "sigma_corr_" not in body["batch"]["sql"]["query"]


def test_ocsf_mode_skips_signal_only_base_rule():
    b = DatabricksBackend(table_name="t", catalog_name="c", schema_name="s", warehouse_id="w", ocsf=True,
                          collect_errors=True)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        b.convert(SigmaCollection.from_yaml(BASE + CORR), "lakewatch")
    record = next(r for r in b.last_report["rules"] if r["title"] == "Access Denied")
    assert record["status"] == "skipped"
    assert record["reason"] == "referenced by a correlation rule (OCSF mode)"


def test_overrides_file_context_clash_fails(tmp_path):
    path = tmp_path / "overrides.yml"
    path.write_text(yaml.safe_dump({
        "5f1b9c8e-2222-4a2b-8c3d-000000000001": {
            "context": {"eventName": "{src_ip}"}, "select": {"src_ip": "sourceIPAddress"}}}))
    with pytest.raises(SigmaConversionError, match="clashes with correlation key eventName"):
        backend(overrides=str(path)).convert(SigmaCollection.from_yaml(BASE + CORR), "lakewatch")


def test_event_count_without_group_by_still_deduplicates_and_suppresses():
    corr = CORR.replace("    type: value_count", "    type: event_count").replace(
        "    group-by:\n        - userIdentity.arn\n", "").replace("        field: eventName\n", "")
    base = _base(backend(collect_errors=True), BASE + corr)
    assert base["deduplication"] == "DEDUPLICATION_ENABLED"
    assert base["suppress_until_time"] == "9999-12-31T23:59:59Z"
    assert "context" not in base["output"]
