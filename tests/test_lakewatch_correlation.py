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
    """Convert with the lakewatch format and return the rule documents."""
    output = b.convert(SigmaCollection.from_yaml(yaml_text), "lakewatch")
    return [doc for doc in yaml.safe_load_all(output) if doc]


def _base(b: DatabricksBackend, yaml_text: str) -> dict:
    return next(d for d in _docs(b, yaml_text) if d["rule_name"].startswith("access_denied"))


def test_base_rule_signal_only():
    base = _base(backend(), BASE + CORR)
    assert base["suppress_until_time"] == "9999-12-31T23:59:59Z"
    assert base["deduplication"] == "DEDUPLICATION_ENABLED"
    assert base["deduplication_time_window"] == "automatic"
    ctx = base["output"]["context"]
    assert ctx["userIdentity_arn"] == "{sigma_corr_userIdentity_arn}"
    assert ctx["eventName"] == "{sigma_corr_eventName}"
    assert base["output"]["default_context"] is True
    sql = base["batch"]["sql"]["query"]
    assert "AS `sigma_corr_userIdentity_arn`" in sql and "AS `sigma_corr_eventName`" in sql


def test_base_rule_dedup_window_is_automatic_for_any_run_window():
    # One run window (1h + 30m) is too short: rows that two runs both read would come back.
    base = _base(backend(schedule="1h", extend_lookback="30m"), BASE + CORR)
    assert base["deduplication_time_window"] == "automatic"


def test_base_rule_generate_true_not_suppressed():
    base = _base(backend(), BASE + CORR_GENERATE)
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
    base = _base(backend(), _with_override("{src: '{src_ip}'}") + CORR)
    ctx = base["output"]["context"]
    assert {"src", "userIdentity_arn", "eventName"} <= ctx.keys()
    assert ctx["src"] == "{src_ip}"
    assert base["output"]["default_context"] is False
    assert "AS `src_ip`" in base["batch"]["sql"]["query"]


def test_override_context_same_value_is_accepted():
    text = _with_override("{eventName: '{sigma_corr_eventName}'}") + CORR
    base = _base(backend(), text)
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
    base = _base(backend(), BASE + corr)
    assert base["deduplication"] == "DEDUPLICATION_ENABLED"
    assert base["suppress_until_time"] == "9999-12-31T23:59:59Z"
    assert "context" not in base["output"]


# --- correlation documents -----------------------------------------------------------------


def test_correlation_document():
    base, corr = _docs(backend(), BASE + CORR)
    sql = corr["batch"]["sql"]["query"]
    assert "FROM `c`.`__lakewatch`.`signals`" in sql
    assert f"rule_name IN ('c.s.{base['rule_name']}')" in sql
    assert "size(collect_set(`eventName`) OVER g) AS value_count" in sql
    assert "RANGE BETWEEN INTERVAL 600 SECONDS PRECEDING AND CURRENT ROW" in sql
    assert "WHERE value_count >= 15\nGROUP BY `userIdentity_arn`\nHAVING count(*) > 0" in sql
    assert corr["rule_name"] == "denied_sweep"
    assert corr["output"]["summary"] == "Denied Sweep by {userIdentity_arn}"
    assert corr["output"]["context"] == {
        "userIdentity_arn": "{userIdentity_arn}", "event_count": "{event_count}",
        "value_count": "{value_count}", "window_start": "{window_start}",
        "window_end": "{window_end}", "rules": "{rules}"}
    assert corr["output"]["event_time_column"] == "time"
    assert corr["output"]["default_context"] is False
    assert corr["timerange"]["extend_lookback"] == "1450m"
    assert corr["deduplication"] == "DEDUPLICATION_ENABLED"
    assert corr["deduplication_time_window"] == "automatic"
    assert "suppress_until_time" not in corr
    assert corr["severity"] and corr["catalog_name"] == "c"
    assert corr["annotations"]["sigma_id"] == "5f1b9c8e-2222-4a2b-8c3d-000000000002"
    assert "correlation" not in corr and "sigma_id" not in corr and "sigma_id" not in base
    assert "__SIGMA_CORRELATION_RULE_NAMES__" not in sql


def test_correlation_document_metadata_and_order():
    corr_text = CORR.replace("status: test", "status: stable\nlevel: high\ndescription: Many denials\n"
                             "references:\n    - https://example.com/x\ntags:\n    - attack.t1110")
    docs = _docs(backend(), BASE + corr_text)
    assert [d["rule_name"] for d in docs] == ["access_denied__aws_cloudtrail", "denied_sweep"]
    corr = docs[1]
    assert corr["description"] == "Many denials"
    assert corr["severity"] == "High"
    assert corr["references"] == ["https://example.com/x"]
    assert corr["mitre"]
    assert "sigma_profile" not in corr["annotations"]


def test_correlation_summary_override_attribute():
    corr_text = CORR.replace("status: test", "status: test\nlakewatch:\n    summary: 'Sweep {userIdentity_arn}'\n"
                             "    context: {n: '{value_count}'}")
    _, corr = _docs(backend(), BASE + corr_text)
    assert corr["output"]["summary"] == "Sweep {userIdentity_arn}"
    assert corr["output"]["context"] == {"n": "{value_count}"}
    assert corr["output"]["default_context"] is False


def test_correlation_summary_override_file(tmp_path):
    path = tmp_path / "overrides.yml"
    path.write_text(yaml.safe_dump({"5f1b9c8e-2222-4a2b-8c3d-000000000002": {"summary": "File {rules}"}}))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        _, corr = _docs(backend(overrides=str(path)), BASE + CORR)
    assert corr["output"]["summary"] == "File {rules}"
    assert not [w for w in caught if "unknown Sigma ids" in str(w.message)]


def test_correlation_override_unknown_placeholder_fails():
    corr_text = CORR.replace("status: test", "status: test\nlakewatch:\n    summary: 'Sweep {nope}'")
    with pytest.raises(SigmaConversionError, match=r"placeholder \{nope\}"):
        _docs(backend(), BASE + corr_text)


def test_correlation_override_select_fails():
    corr_text = CORR.replace("status: test", "status: test\nlakewatch:\n    select: {a: eventName}")
    with pytest.raises(SigmaConversionError, match="select"):
        _docs(backend(), BASE + corr_text)


def test_event_count_document():
    corr = CORR.replace("    type: value_count", "    type: event_count").replace(
        "        field: eventName\n", "")
    _, doc = _docs(backend(schedule="1h", extend_lookback="2h"), BASE + corr)
    sql = doc["batch"]["sql"]["query"]
    assert "WHERE event_count >= 15\nGROUP BY `userIdentity_arn`\nHAVING count(*) > 0" in sql
    assert "value_count" not in doc["output"]["context"]
    assert doc["timerange"]["extend_lookback"] == "2h"
    assert doc["deduplication_time_window"] == "automatic"


CT_SCHEMA = {"parsers": {"fx_ct": {"uuid": "u-fx", "version": 1, "paths": {
    "eventName": {"type": "STRING", "storage": "column"},
    "eventType": {"type": "STRING", "storage": "column"},
    "errorCode": {"type": "STRING", "storage": "column"},
    "userIdentity": {"type": "VARIANT", "storage": "column"},
    "userIdentity.arn": {"type": "STRING", "storage": "variant"},
}}}}


def _two_profile_backend(tmp_path, **kwargs) -> DatabricksBackend:
    schema_file = tmp_path / "schema.json"
    schema_file.write_text(json.dumps(CT_SCHEMA))
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    fields = {f: f for f in ("eventName", "errorCode", "userIdentity.arn")}
    for pid in ("p_ct", "p_ct2"):
        (profiles / f"{pid}.yml").write_text(yaml.safe_dump({
            "profile": pid, "version": 1, "parser": "fx_ct", "fields": fields,
            "logsources": [{"match": {"product": "aws", "service": "cloudtrail"},
                            "conditions": {"eventType": "AwsApiCall"}}]}))
    return DatabricksBackend(parsers="p_ct,p_ct2", table_map="p_ct:t1,p_ct2:t2", catalog_name="c",
                             schema_name="s", warehouse_id="w", lakewatch_schemas=str(schema_file),
                             lakewatch_profiles_dir=str(profiles), **kwargs)


def test_two_profiles_and_suffix(tmp_path):
    other = BASE.replace("000000000001", "000000000009").replace("name: base", "name: other")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        docs = _docs(_two_profile_backend(tmp_path), other + "---" + BASE + CORR)
    names = [d["rule_name"] for d in docs]
    assert names == ["access_denied__p_ct", "access_denied__p_ct2", "access_denied__p_ct_2",
                     "access_denied__p_ct2_2", "denied_sweep"]
    sql = docs[-1]["batch"]["sql"]["query"]
    assert "rule_name IN ('c.s.access_denied__p_ct_2', 'c.s.access_denied__p_ct2_2')" in sql


def _ocsf_backend(**kwargs) -> DatabricksBackend:
    return DatabricksBackend(table_name="t", catalog_name="c", schema_name="s", warehouse_id="w", ocsf=True,
                             **kwargs)


@pytest.mark.parametrize("case", ["content_pack", "ocsf"])
def test_content_pack_and_ocsf_rejected(tmp_path, case):
    text = BASE + CORR
    message = {"content_pack": "target=content_pack", "ocsf": "OCSF mode"}[case]

    def make(collect: bool) -> DatabricksBackend:
        if case == "content_pack":
            b = _pack_backend(tmp_path)
            b.collect_errors = collect
            return b
        return _ocsf_backend(collect_errors=collect)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with pytest.raises(SigmaConversionError, match=message):
            make(False).convert(SigmaCollection.from_yaml(text), "lakewatch")
        b = make(True)
        b.convert(SigmaCollection.from_yaml(text), "lakewatch")
    record = next(r for r in b.last_report["rules"] if r["title"] == "Denied Sweep")
    assert record["status"] == "failed"
    assert message in record["reason"]


def test_no_converted_base_rule():
    text = BASE + CORR.replace("userIdentity.arn", "NoSuchField")
    b = backend(collect_errors=True)
    assert _docs(b, text) == []
    record = next(r for r in b.last_report["rules"] if r["title"] == "Denied Sweep")
    assert record["status"] == "failed"
    assert "no converted base rules" in record["reason"]


def test_no_converted_base_rule_raises_without_collect():
    text = BASE.replace("status: test", "status: deprecated") + CORR
    with pytest.raises(SigmaConversionError, match="no converted base rules"):
        backend().convert(SigmaCollection.from_yaml(text), "lakewatch")


def test_report_statuses():
    b = backend(collect_errors=True)
    _docs(b, BASE + CORR)
    records = {r["title"]: r for r in b.last_report["rules"]}
    assert records["Access Denied"]["status"] == "converted"
    assert records["Access Denied"]["results"][0]["rule_names"] == ["access_denied__aws_cloudtrail"]
    corr = records["Denied Sweep"]
    assert corr["status"] == "converted"
    assert corr["results"][0]["rule_names"] == ["denied_sweep"]
    assert corr["logsource"] is None
    assert b.last_report["summary"]["by_logsource"]["correlation"]["converted"] == 1


def test_correlation_sql_size_checked_after_fill(monkeypatch):
    import sigma.backends.databricks.databricks as module
    monkeypatch.setattr(module, "V2_SQL_MAX_BYTES", 700)
    b = backend(collect_errors=True)
    docs = _docs(b, BASE + CORR)
    assert docs == []  # the signal-only base rule goes with its failed correlation
    record = next(r for r in b.last_report["rules"] if r["title"] == "Denied Sweep")
    assert record["status"] == "failed" and "Lakewatch limit" in record["reason"]


@pytest.mark.parametrize("catalog, table, literal", [
    ("c'x", "FROM `c'x`.`__lakewatch`.`signals`", "rule_name IN ('c\\'x.s.access_denied__aws_cloudtrail')"),
    ("c`x\\y", "FROM `c``x\\y`.`__lakewatch`.`signals`",
     "rule_name IN ('c`x\\\\y.s.access_denied__aws_cloudtrail')"),
])
def test_catalog_is_escaped(catalog, table, literal):
    b = DatabricksBackend(parsers="aws_cloudtrail", catalog_name=catalog, schema_name="s", warehouse_id="w",
                          table_name="t")
    _, corr = _docs(b, BASE + CORR)
    sql = corr["batch"]["sql"]["query"]
    assert table in sql
    assert literal in sql


def test_base_rule_failed_for_one_profile_is_noted(tmp_path):
    schema = json.loads(json.dumps(CT_SCHEMA))
    narrow = json.loads(json.dumps(CT_SCHEMA["parsers"]["fx_ct"]))
    narrow["uuid"] = "u-fx2"
    del narrow["paths"]["userIdentity.arn"]
    del narrow["paths"]["userIdentity"]
    schema["parsers"]["fx_ct2"] = narrow
    b = _two_profile_backend(tmp_path, collect_errors=True)
    (tmp_path / "schema.json").write_text(json.dumps(schema))
    p2 = yaml.safe_load((tmp_path / "profiles" / "p_ct2.yml").read_text())
    p2["parser"] = "fx_ct2"
    del p2["fields"]["userIdentity.arn"]
    (tmp_path / "profiles" / "p_ct2.yml").write_text(yaml.safe_dump(p2))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        docs = _docs(b, BASE + CORR)
    assert [d["rule_name"] for d in docs] == ["access_denied__p_ct", "denied_sweep"]
    assert "rule_name IN ('c.s.access_denied__p_ct')" in docs[1]["batch"]["sql"]["query"]
    corr = next(r for r in b.last_report["rules"] if r["title"] == "Denied Sweep")
    assert corr["status"] == "converted"
    assert corr["results"][0]["note"] == "base rules missing for: Access Denied (p_ct2@1)"


def test_profile_scoped_override_of_correlation_warns(tmp_path):
    path = tmp_path / "overrides.yml"
    path.write_text(yaml.safe_dump({"5f1b9c8e-2222-4a2b-8c3d-000000000002": {
        "aws_cloudtrail": {"summary": "Scoped"}, "default": {"summary": "Default {rules}"}}}))
    with pytest.warns(UserWarning, match="5f1b9c8e-2222-4a2b-8c3d-000000000002.*aws_cloudtrail"):
        _, corr = _docs(backend(overrides=str(path)), BASE + CORR)
    assert corr["output"]["summary"] == "Default {rules}"


def test_rejected_correlation_id_counts_as_unknown_override(tmp_path):
    path = tmp_path / "overrides.yml"
    path.write_text(yaml.safe_dump({"5f1b9c8e-2222-4a2b-8c3d-000000000002": {"summary": "x"}}))
    b = _pack_backend(tmp_path)
    b.overrides = str(path)
    with pytest.warns(UserWarning, match="overrides for unknown Sigma ids"):
        b.convert(SigmaCollection.from_yaml(BASE + CORR), "lakewatch")


# --- final review fixes ------------------------------------------------------------------------

UNRELATED = BASE.replace("Access Denied", "Unrelated Rule").replace("name: base", "name: unrelated").replace(
    "000000000001", "000000000003").replace("AccessDenied", "Throttling")


@pytest.mark.parametrize("collect", [False, True])
def test_correlation_before_its_base_rule(collect):
    # pySigma 2.x sorts rules topologically: the base rule moves ahead of its correlation.
    text = CORR.lstrip("\n-") + "---" + UNRELATED + "---" + BASE
    b = backend(collect_errors=collect)
    docs = _docs(b, text)
    assert [d["rule_name"] for d in docs] == ["access_denied__aws_cloudtrail", "denied_sweep",
                                              "unrelated_rule__aws_cloudtrail"]
    assert "rule_name IN ('c.s.access_denied__aws_cloudtrail')" in docs[1]["batch"]["sql"]["query"]
    record = next(r for r in b.last_report["rules"] if r["title"] == "Denied Sweep")
    assert record["status"] == "converted"


def _alias_corr(alias: str) -> str:
    return CORR.replace("    group-by:\n        - userIdentity.arn",
                        f"    aliases:\n        {alias}:\n            base: sourceIPAddress\n"
                        f"    group-by:\n        - {alias}")


@pytest.mark.parametrize("alias, key", [("1src", "_1src"), ("src-ip", "src_ip")])
def test_alias_key_matches_correlation_sql(alias, key):
    base, corr = _docs(backend(), BASE + _alias_corr(alias))
    assert base["output"]["context"][key] == f"{{sigma_corr_{key}}}"
    assert f"AS `sigma_corr_{key}`" in base["batch"]["sql"]["query"]
    assert f"get_json_object(context, '$.{key}')" in corr["batch"]["sql"]["query"]


def test_reserved_group_by_key_fails():
    with pytest.raises(SigmaConversionError, match="group-by key time clashes with a column"):
        _docs(backend(), BASE + _alias_corr("time"))


@pytest.mark.parametrize("collect", [False, True])
def test_missing_schema_name_is_a_configuration_error(collect):
    # The parsed-mode setup rejects it for base rules and correlations alike, even under -s.
    b = DatabricksBackend(parsers="aws_cloudtrail", catalog_name="c", warehouse_id="w", table_name="t",
                          collect_errors=collect)
    with pytest.raises(SigmaConfigurationError, match="schema_name"):
        b.convert(SigmaCollection.from_yaml(CORR.lstrip("\n-") + "---" + BASE), "lakewatch")


def test_plain_conversion_error_of_correlation_is_collected(monkeypatch):
    def fail(self, core):
        raise SigmaConversionError("no workspace document")
    monkeypatch.setattr(DatabricksBackend, "_workspace_document", fail)
    b = backend(collect_errors=True)
    b.convert(SigmaCollection.from_yaml(BASE + CORR), "lakewatch")
    record = next(r for r in b.last_report["rules"] if r["title"] == "Denied Sweep")
    assert record["status"] == "failed" and "no workspace document" in record["reason"]


# --- Sigma spec compliance -------------------------------------------------------------------


def _convert_recording(text: str, **kwargs):
    b = backend(**kwargs)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        docs = _docs(b, text)
    return b, docs, [str(w.message) for w in caught if issubclass(w.category, UserWarning)]


def test_sub_minute_timespan_converts():
    b, docs, _ = _convert_recording(BASE + CORR.replace("timespan: 10m", "timespan: 10s"))
    sql = docs[1]["batch"]["sql"]["query"]
    assert "RANGE BETWEEN INTERVAL 10 SECONDS PRECEDING AND CURRENT ROW" in sql


def test_list_field_converts():
    text = BASE + CORR.replace("        field: eventName\n",
                               "        field:\n            - eventName\n            - sourceIPAddress\n")
    _, (base, corr), _ = _convert_recording(text)
    assert base["output"]["context"]["sourceIPAddress"] == "{sigma_corr_sourceIPAddress}"
    assert base["output"]["context"]["eventName"] == "{sigma_corr_eventName}"
    sql = corr["batch"]["sql"]["query"]
    assert "size(collect_set(struct(`eventName`, `sourceIPAddress`)) OVER g) AS value_count" in sql


@pytest.mark.parametrize("cond, op", [("neq: 15", "<>"), ("lt: 15", "<"), ("lte: 15", "<="),
                                      ("eq: 15", "=")])
def test_low_condition_converts_with_warning(cond, op):
    text = BASE + CORR.replace("gte: 15", cond)
    b, (_, corr), caught = _convert_recording(text, collect_errors=True)
    assert f"WHERE value_count {op} 15" in corr["batch"]["sql"]["query"]
    message = (f"correlation Denied Sweep: condition value_count {op} 15 on a sliding window "
               "can match far more than intended")
    assert caught.count(message) == 1
    record = next(r for r in b.last_report["rules"] if r["title"] == "Denied Sweep")
    assert record["status"] == "converted"
    assert record["results"][0]["warnings"] == [message]


def test_gte_condition_has_no_warning():
    _, _, caught = _convert_recording(BASE + CORR)
    assert not [m for m in caught if "sliding window" in m]


OTHER_BASE = BASE.replace("000000000001", "000000000009").replace("name: base", "name: other").replace(
    "Access Denied", "Other Denied")
TEMPORAL_CORR = """
---
title: Both Denied
id: 5f1b9c8e-2222-4a2b-8c3d-000000000003
status: test
correlation:
    type: temporal
    rules:
        - base
        - other
    group-by:
        - userIdentity.arn
    timespan: 5m
"""


def test_temporal_document():
    docs = _docs(backend(), BASE + "---" + OTHER_BASE + TEMPORAL_CORR)
    sql = docs[-1]["batch"]["sql"]["query"]
    assert "WHEN 'c.s.access_denied__aws_cloudtrail' THEN 'base'" in sql
    assert "WHEN 'c.s.other_denied__aws_cloudtrail' THEN 'other'" in sql
    assert "WHERE rule_count >= 2" in sql
    assert "rule_count" in docs[-1]["output"]["context"]
    assert "__SIGMA_CORRELATION" not in sql


def test_temporal_two_profiles_one_label(tmp_path):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        docs = _docs(_two_profile_backend(tmp_path), BASE + "---" + OTHER_BASE + TEMPORAL_CORR)
    sql = docs[-1]["batch"]["sql"]["query"]
    assert sql.count("THEN 'base'") == 2
    assert "WHEN 'c.s.access_denied__p_ct' THEN 'base' WHEN 'c.s.access_denied__p_ct2' THEN 'base'" in sql


def test_extended_temporal_converts_with_warning():
    text = BASE + "---" + OTHER_BASE + """
---
title: Ext
id: 5f1b9c8e-2222-4a2b-8c3d-000000000004
status: test
correlation:
    type: temporal
    group-by:
        - userIdentity.arn
    timespan: 5m
    condition: "base and not other"
"""
    _, docs, caught = _convert_recording(text)
    sql = docs[-1]["batch"]["sql"]["query"]
    assert any("'not' condition" in m for m in caught)
    assert "access_denied__aws_cloudtrail" in sql and "other_denied__aws_cloudtrail" in sql
    assert "array_contains(window_rules, 'base')" in sql
    assert "rule_count" not in sql


def test_low_temporal_condition_warns():
    text = BASE + "---" + OTHER_BASE + TEMPORAL_CORR + "    condition:\n        lt: 2\n"
    _, _, caught = _convert_recording(text)
    assert any("condition rule_count < 2" in m for m in caught)


def test_warning_points_at_caller():
    text = BASE + CORR.replace("gte: 15", "lt: 15")
    b = backend()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        _docs(b, text)
    w = next(w for w in caught if "sliding window" in str(w.message))
    assert w.filename == __file__  # the caller of convert, not pySigma or the backend


def test_value_sum_document():
    corr = CORR.replace("type: value_count", "type: value_sum").replace("field: eventName", "field: sourceIPAddress")
    base_doc, doc = _docs(backend(), BASE + corr)
    assert "sourceIPAddress" in base_doc["output"]["context"]
    assert doc["output"]["context"]["value_sum"] == "{value_sum}"
    assert "value_count" not in doc["output"]["context"]
    assert "WHERE value_sum >= 15" in doc["batch"]["sql"]["query"]


def test_value_percentile_document():
    corr = CORR.replace("type: value_count", "type: value_percentile").replace(
        "        field: eventName\n", "        field: sourceIPAddress\n        percentile: 95\n")
    _, doc = _docs(backend(), BASE + corr)
    assert doc["output"]["context"]["value_percentile"] == "{value_percentile}"
    assert "percentile(`sourceIPAddress`, 0.95) OVER g AS value_percentile" in doc["batch"]["sql"]["query"]


def test_two_correlation_types_share_base_rule():
    corr_sum = CORR.replace("type: value_count", "type: value_sum").replace(
        "field: eventName", "field: sourceIPAddress")
    corr_cnt = (CORR.replace("type: value_count", "type: event_count").replace("        field: eventName\n", "")
                .replace("000000000002", "000000000003").replace("userIdentity.arn", "userIdentity.type")
                .replace("Denied Sweep", "Other Sweep"))
    base_doc = _base(backend(), BASE + corr_sum + corr_cnt)
    context = base_doc["output"]["context"]
    assert {"sourceIPAddress", "userIdentity_arn", "userIdentity_type"} <= set(context)


# --- Chains: a correlation that references other correlations ----------------------------------

FAILED_LOGIN = """
title: Failed Login
id: 5f1b9c8e-3333-4a2b-8c3d-000000000001
name: failed_login
status: test
logsource:
    product: aws
    service: cloudtrail
detection:
    sel:
        errorCode: AccessDenied
    condition: sel
"""
SUCCESSFUL_LOGIN = """
---
title: Successful Login
id: 5f1b9c8e-3333-4a2b-8c3d-000000000002
name: successful_login
status: test
logsource:
    product: aws
    service: cloudtrail
detection:
    sel:
        eventName: ConsoleLogin
    condition: sel
"""
MANY_FAILED_LOGINS = """
---
title: Many Failed Logins
id: 5f1b9c8e-3333-4a2b-8c3d-000000000003
name: many_failed_logins
status: test
correlation:
    type: event_count
    rules:
        - failed_login
    group-by:
        - userIdentity.arn
    timespan: 10m
    condition:
        gte: 5
"""
# Parent over the child and a base rule.
BRUTE_FORCE = """
---
title: Brute Force
id: 5f1b9c8e-3333-4a2b-8c3d-000000000004
name: brute_force
status: test
correlation:
    type: temporal
    rules:
        - many_failed_logins
        - successful_login
    group-by:
        - userIdentity.arn
    timespan: 1h
"""
CHAIN = FAILED_LOGIN + SUCCESSFUL_LOGIN + MANY_FAILED_LOGINS + BRUTE_FORCE


def _by_name(docs: List[dict], prefix: str) -> dict:
    return next(d for d in docs if d["rule_name"].startswith(prefix))


def test_chain_child_suppressed():
    b = backend()
    docs = _docs(b, CHAIN)
    child = _by_name(docs, "many_failed_logins")
    assert child["suppress_until_time"] == "9999-12-31T23:59:59Z"
    assert child["deduplication"] == "DEDUPLICATION_ENABLED"
    assert child["output"]["context"]["userIdentity_arn"] == "{userIdentity_arn}"
    record = next(r for r in b.last_report["rules"] if r["title"] == "Many Failed Logins")
    assert record["results"][0]["note"] == "signals only: suppressed, feeds a correlation rule (generate: false)"
    parent = _by_name(docs, "brute_force")
    assert "suppress_until_time" not in parent


def test_chain_child_generate_true_alerts():
    text = CHAIN.replace("    type: temporal\n", "    type: temporal\n    generate: true\n")
    b = backend()
    child = _by_name(_docs(b, text), "many_failed_logins")
    assert "suppress_until_time" not in child
    record = next(r for r in b.last_report["rules"] if r["title"] == "Many Failed Logins")
    assert "note" not in record["results"][0]


def test_chain_parent_reads_child_signals():
    docs = _docs(backend(), CHAIN)
    sql = _by_name(docs, "brute_force")["batch"]["sql"]["query"]
    assert "'c.s.many_failed_logins'" in sql
    assert "WHEN 'c.s.many_failed_logins' THEN 'many_failed_logins'" in sql
    assert "WHEN 'c.s.successful_login__aws_cloudtrail' THEN 'successful_login'" in sql
    assert "__SIGMA_CORRELATION" not in sql


def test_chain_context_clash_with_override_fails():
    text = MANY_FAILED_LOGINS.replace("status: test", "status: test\nlakewatch:\n    context: {userIdentity_arn: x}")
    b = backend(collect_errors=True)
    b.convert(SigmaCollection.from_yaml(FAILED_LOGIN + SUCCESSFUL_LOGIN + text + BRUTE_FORCE), "lakewatch")
    record = next(r for r in b.last_report["rules"] if r["title"] == "Many Failed Logins")
    assert record["status"] == "failed" and "clashes with" in record["reason"]


def test_chain_key_not_output_column_fails_parent_only():
    text = BRUTE_FORCE.replace("userIdentity.arn", "eventName")
    b = backend(collect_errors=True)
    b.convert(SigmaCollection.from_yaml(FAILED_LOGIN + SUCCESSFUL_LOGIN + MANY_FAILED_LOGINS + text), "lakewatch")
    assert {str(r.title) for r, _ in b.errors} == {"Brute Force"}
    record = next(r for r in b.last_report["rules"] if r["title"] == "Brute Force")
    assert record["status"] == "failed"
    assert "key eventName is not an output column of correlation Many Failed Logins" in record["reason"]
    assert "useridentity_arn" not in record["reason"] and "userIdentity_arn" in record["reason"]
    # the child and, transitively, the base rules only fed the failed correlations
    for title in ("Many Failed Logins", "Failed Login", "Successful Login"):
        skipped = next(r for r in b.last_report["rules"] if r["title"] == title)
        assert skipped["status"] == "skipped" and skipped["reason"] == "its correlation rules failed"


def test_chain_override_context_clash_is_case_insensitive():
    text = MANY_FAILED_LOGINS.replace("status: test", "status: test\nlakewatch:\n    context: {useridentity_arn: x}")
    b = backend(collect_errors=True)
    b.convert(SigmaCollection.from_yaml(FAILED_LOGIN + SUCCESSFUL_LOGIN + text + BRUTE_FORCE), "lakewatch")
    assert {str(r.title) for r, _ in b.errors} == {"Many Failed Logins", "Brute Force"}
    assert "clashes with correlation key userIdentity_arn" in str(b.errors[0][1])


def test_chain_child_with_two_parents_gets_union_of_keys():
    child = MANY_FAILED_LOGINS.replace(
        "        - userIdentity.arn\n", "        - userIdentity.arn\n        - eventName\n").replace(
        "status: test", "status: test\nlakewatch:\n    context: {n: '{event_count}'}")
    other = BRUTE_FORCE.replace("userIdentity.arn", "eventName").replace(
        "5f1b9c8e-3333-4a2b-8c3d-000000000004", "5f1b9c8e-3333-4a2b-8c3d-000000000099").replace(
        "title: Brute Force", "title: Brute Force 2").replace("name: brute_force", "name: brute_force_2")
    docs = _docs(backend(), FAILED_LOGIN + SUCCESSFUL_LOGIN + child + BRUTE_FORCE + other)
    context = _by_name(docs, "many_failed_logins")["output"]["context"]
    assert context == {"n": "{event_count}", "userIdentity_arn": "{userIdentity_arn}", "eventName": "{eventName}"}


REPEATED = """
---
title: Repeated Bursts
id: 5f1b9c8e-3333-4a2b-8c3d-000000000005
name: repeated_bursts
status: test
correlation:
    type: event_count
    rules:
        - many_failed_logins
    group-by:
        - userIdentity.arn
    timespan: 1h
    condition:
        gte: 2
"""
TOP = BRUTE_FORCE.replace("- many_failed_logins", "- repeated_bursts")


def test_chain_order_and_depth3():
    # Parents before children in the file: names are filled children first.
    text = TOP + REPEATED + MANY_FAILED_LOGINS + SUCCESSFUL_LOGIN + "---" + FAILED_LOGIN
    b = backend(collect_errors=True)
    out = b.convert(SigmaCollection.from_yaml(text), "lakewatch")
    assert not b.errors
    docs = {d["rule_name"]: d for d in yaml.safe_load_all(out) if d}
    top = docs["brute_force"]["batch"]["sql"]["query"]
    mid = docs["repeated_bursts"]["batch"]["sql"]["query"]
    low = docs["many_failed_logins"]["batch"]["sql"]["query"]
    assert "WHEN 'c.s.repeated_bursts' THEN 'repeated_bursts'" in top
    assert "rule_name IN ('c.s.many_failed_logins')" in mid
    assert "rule_name IN ('c.s.failed_login__aws_cloudtrail')" in low
    assert not any("__SIGMA_CORRELATION" in d["batch"]["sql"]["query"] for d in docs.values())
    # timespan + schedule (24h) per chain level
    assert docs["brute_force"]["timerange"]["extend_lookback"] == "73h"
    assert docs["repeated_bursts"]["timerange"]["extend_lookback"] == "49h"
    assert docs["many_failed_logins"]["timerange"]["extend_lookback"] == "1450m"


def test_chain_failed_child():
    text = MANY_FAILED_LOGINS.replace("status: test", "status: test\nlakewatch:\n    summary: 'x {nope}'")
    b = backend(collect_errors=True)
    out = b.convert(SigmaCollection.from_yaml(FAILED_LOGIN + SUCCESSFUL_LOGIN + text + BRUTE_FORCE), "lakewatch")
    names = [d["rule_name"] for d in yaml.safe_load_all(out) if d]
    assert "many_failed_logins" not in names and "brute_force" not in names
    assert {str(r.title) for r, _ in b.errors} == {"Many Failed Logins", "Brute Force"}
    parent = next(r for r in b.last_report["rules"] if r["title"] == "Brute Force")
    assert parent["status"] == "failed"
    assert "no converted base rules: Many Failed Logins" in parent["reason"]


def test_chain_failed_child_only_ref_fails_parent():
    text = MANY_FAILED_LOGINS.replace("status: test", "status: test\nlakewatch:\n    summary: 'x {nope}'")
    top = TOP.replace("        - successful_login\n", "        - many_failed_logins\n")
    b = backend(collect_errors=True)
    b.convert(SigmaCollection.from_yaml(FAILED_LOGIN + text + REPEATED + top), "lakewatch")
    reasons = {r["title"]: r.get("reason", "") for r in b.last_report["rules"]}
    assert "no converted base rules" in reasons["Repeated Bursts"]
    assert {str(r.title) for r, _ in b.errors} == {"Many Failed Logins", "Repeated Bursts", "Brute Force"}


def test_temporal_over_unconverted_base_rule_fails():
    unmatched = SUCCESSFUL_LOGIN.replace("product: aws\n    service: cloudtrail", "product: nosuchproduct")
    b = backend(collect_errors=True)
    b.convert(SigmaCollection.from_yaml(FAILED_LOGIN + unmatched + BRUTE_FORCE.replace(
        "- many_failed_logins", "- failed_login")), "lakewatch")
    assert {str(r.title) for r, _ in b.errors} == {"Successful Login", "Brute Force"}
    parent = next(r for r in b.last_report["rules"] if r["title"] == "Brute Force")
    assert parent["status"] == "failed" and "no converted base rules: Successful Login" in parent["reason"]


def test_chain_cycle_fails():
    cycle = """
title: A
name: a
status: test
correlation:
    type: event_count
    rules: [b]
    group-by: [userIdentity.arn]
    timespan: 10m
    condition:
        gte: 2
---
title: B
name: b
status: test
correlation:
    type: event_count
    rules: [a]
    group-by: [userIdentity.arn]
    timespan: 10m
    condition:
        gte: 2
"""
    b = backend(collect_errors=True)
    b.convert(SigmaCollection.from_yaml(cycle), "lakewatch")
    assert len(b.errors) == 2
    assert all("correlation reference cycle" in str(e) for _, e in b.errors)


def test_spec_example_chain():
    text = FAILED_LOGIN + SUCCESSFUL_LOGIN + MANY_FAILED_LOGINS + BRUTE_FORCE.replace(
        "type: temporal", "type: temporal_ordered")
    docs = _docs(backend(), text)
    parent = _by_name(docs, "brute_force")
    sql = parent["batch"]["sql"]["query"]
    assert "s2 AS (" in sql and "'many_failed_logins, successful_login' AS rules" in sql
    assert "WHEN 'c.s.many_failed_logins' THEN 'many_failed_logins'" in sql
    assert "__SIGMA_CORRELATION" not in sql
    assert list(parent["output"]["context"]) == ["userIdentity_arn", "window_start", "window_end", "rules"]


def test_ordered_over_unconverted_base_rule_fails():
    unmatched = SUCCESSFUL_LOGIN.replace("product: aws\n    service: cloudtrail", "product: nosuchproduct")
    b = backend(collect_errors=True)
    b.convert(SigmaCollection.from_yaml(FAILED_LOGIN + unmatched + BRUTE_FORCE.replace(
        "- many_failed_logins", "- failed_login").replace("type: temporal", "type: temporal_ordered")), "lakewatch")
    parent = next(r for r in b.last_report["rules"] if r["title"] == "Brute Force")
    assert parent["status"] == "failed" and "no converted base rules: Successful Login" in parent["reason"]


# --- C1 cleanup ---------------------------------------------------------------------------------


def test_rejected_correlation_drops_signal_only_base():
    text = BASE + CORR.replace("userIdentity.arn", "time")
    b = backend(collect_errors=True)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        docs = _docs(b, text)
    assert docs == []
    base = next(r for r in b.last_report["rules"] if r["title"] == "Access Denied")
    assert base["status"] == "skipped"
    assert base["reason"] == "its correlation rules failed"


def test_signal_only_base_kept_when_a_correlation_converts():
    text = BASE + CORR + CORR.replace("userIdentity.arn", "time").replace("000000000002", "000000000003").replace(
        "Denied Sweep", "Bad Sweep")
    docs = _docs(backend(collect_errors=True), text)
    assert [d["rule_name"] for d in docs] == ["access_denied__aws_cloudtrail", "denied_sweep"]


def test_base_rule_with_no_profile_is_noted():
    other = BASE.replace("000000000001", "000000000009").replace("name: base", "name: other").replace(
        "Access Denied", "Other Denied").replace("product: aws\n    service: cloudtrail", "product: nowhere")
    text = BASE + "---" + other + CORR.replace("        - base\n", "        - base\n        - other\n").replace(
        "type: value_count", "type: event_count").replace("        field: eventName\n", "")
    b = backend(collect_errors=True)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        docs = _docs(b, text)
    assert any(d["rule_name"] == "denied_sweep" for d in docs)
    record = next(r for r in b.last_report["rules"] if r["title"] == "Denied Sweep")
    assert "Other Denied (no profile matches)" in record["results"][0]["note"]


def test_discovery_content_pack_signal_only_base(tmp_path):
    b = _pack_backend(tmp_path)
    report = b.discover_parsers(SigmaCollection.from_yaml(BASE + CORR))
    base = next(e for e in report["rules"] if e["title"] == "Access Denied")
    assert base["note"] == "referenced by a correlation rule (content_pack, would be skipped)"
    assert base["not_convertible"] == {}


def test_keyless_event_count_lt_warns():
    text = BASE + CORR.replace("type: value_count", "type: event_count").replace(
        "    group-by:\n        - userIdentity.arn\n", "").replace("        field: eventName\n", "").replace(
        "gte: 15", "lt: 3")
    _, (_, corr), caught = _convert_recording(text)
    assert "PARTITION BY" not in corr["batch"]["sql"]["query"]
    assert any("sliding window" in m for m in caught)


def test_value_median_document():
    text = BASE + CORR.replace("type: value_count", "type: value_median").replace(
        "field: eventName", "field: sourceIPAddress")
    _, doc = _docs(backend(), text)
    assert doc["output"]["context"]["value_median"] == "{value_median}"
    assert "percentile(`sourceIPAddress`, 0.5) OVER g AS value_median" in doc["batch"]["sql"]["query"]


QUOTED_NAME = FAILED_LOGIN.replace("name: failed_login", 'name: "fail\'ed\\\\x"')
QUOTED_LABEL = "'fail\\'ed\\\\x'"  # the SQL literal of fail'ed\x


def test_rule_label_escaped_the_same_in_case_and_filters():
    parent = """
---
title: Quoted Parent
id: 5f1b9c8e-3333-4a2b-8c3d-000000000077
status: test
correlation:
    type: temporal_ordered
    rules:
        - "fail'ed\\\\x"
        - successful_login
    group-by:
        - userIdentity.arn
    timespan: 1h
"""
    docs = _docs(backend(), QUOTED_NAME + SUCCESSFUL_LOGIN + parent)
    sql = _by_name(docs, "quoted_parent")["batch"]["sql"]["query"]
    assert f"THEN {QUOTED_LABEL}" in sql
    assert f"sigma_rule = {QUOTED_LABEL}" in sql
    assert f"{QUOTED_LABEL[:-1]}, successful_login' AS rules" in sql


def test_render_extended_uses_sql_string_literal():
    from sigma.correlations import SigmaRuleReference

    from sigma.backends.databricks.lakewatch_correlation import render_extended

    sql, _ = render_extended(SigmaRuleReference("r"), {"r": "fail'ed\\x"})
    assert sql == f"array_contains(window_rules, {QUOTED_LABEL})"


def test_drop_decision_follows_signal_only_not_suppression_marker(monkeypatch):
    # A generate: true rule whose document carries suppress_until_time (e.g. through an override)
    # still alerts, so it must not be dropped when its correlations fail.
    original = DatabricksBackend._drop_failed_signal_only

    def mark_suppressed(self, documents, final, used, base_names):
        for _, doc in final.values():
            doc["suppress_until_time"] = "9999-12-31T23:59:59Z"
        return original(self, documents, final, used, base_names)

    monkeypatch.setattr(DatabricksBackend, "_drop_failed_signal_only", mark_suppressed)
    parent = BRUTE_FORCE.replace("userIdentity.arn", "eventName").replace(
        "    type: temporal", "    type: temporal\n    generate: true")
    b = backend(collect_errors=True)
    b.convert(SigmaCollection.from_yaml(FAILED_LOGIN + SUCCESSFUL_LOGIN + MANY_FAILED_LOGINS + parent), "lakewatch")
    by_title = {r["title"]: r for r in b.last_report["rules"]}
    assert by_title["Brute Force"]["status"] == "failed"
    assert by_title["Many Failed Logins"]["status"] != "skipped"
    assert by_title["Successful Login"]["status"] != "skipped"


def test_chained_aggregate_of_child_count_column_gets_alias_hint():
    parent = """
---
title: Sum Of Counts
id: 5f1b9c8e-3333-4a2b-8c3d-000000000088
status: test
correlation:
    type: value_sum
    rules:
        - many_failed_logins
    group-by:
        - userIdentity.arn
    timespan: 1h
    condition:
        field: event_count
        gte: 10
"""
    b = backend(collect_errors=True)
    b.convert(SigmaCollection.from_yaml(FAILED_LOGIN + MANY_FAILED_LOGINS + parent), "lakewatch")
    record = next(r for r in b.last_report["rules"] if r["title"] == "Sum Of Counts")
    assert record["status"] == "failed"
    assert "; use an alias (aliases: {n: {many_failed_logins: event_count}}) and field: n" in record["reason"]
