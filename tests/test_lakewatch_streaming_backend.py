"""Tests for -O rule_type=streaming|auto: rendering, documents, fallback and report."""

import warnings

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConfigurationError

from sigma.backends.databricks import DatabricksBackend

CS = "crowdstrike_fdr_event"
CMD = "try_variant_get(event, '$.CommandLine', 'string')"


def _rule(detection: str, title: str = "T", rule_id: str = "5f1b9c8e-3c1a-4f0e-9a43-1d2e3f4a5b6c",
          logsource: str = "{product: windows, category: process_creation}", extra: str = "") -> str:
    return f"""
title: {title}
id: {rule_id}
status: test
logsource: {logsource}
detection:
{detection}
{extra}
"""


def _backend(**options) -> DatabricksBackend:
    defaults = {"catalog_name": "c", "schema_name": "s", "parsers": CS, "table_name": "cs_events",
                "warehouse_id": "w"}
    defaults.update(options)
    return DatabricksBackend(**{k: v for k, v in defaults.items() if v is not None})


def _docs(backend, *rules):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        out = backend.convert(SigmaCollection.from_yaml("\n---\n".join(rules)), "lakewatch")
    return [yaml.safe_load(d) for d in out.split("\n---\n") if d.strip()]


def _predicate(doc) -> str:
    """Return the streaming predicate, or the rule condition of a batch query."""
    if "streaming" in doc:
        return doc["streaming"]["predicate"]["expression"]
    return doc["batch"]["sql"]["query"].split("WHERE IN_TIMERANGE(time)\n  AND ", 1)[1]


SIMPLE = """  sel:
    CommandLine|contains: 'C:\\Win_x%'
  condition: sel"""


def test_rule_type_invalid():
    with pytest.raises(SigmaConfigurationError, match="batch, streaming or auto"):
        DatabricksBackend(rule_type="x")


def test_rule_type_default_batch():
    assert DatabricksBackend().rule_type == "batch"
    assert DatabricksBackend(rule_type=" Streaming ").rule_type == "streaming"


def test_rule_type_needs_parsed_mode():
    backend = DatabricksBackend(rule_type="streaming", ocsf=True, catalog_name="c", schema_name="s",
                                table_name="t", warehouse_id="w")
    with pytest.raises(SigmaConfigurationError, match="-O parsers"):
        _docs(backend, _rule(SIMPLE))


def test_streaming_ilike_escapes():
    pred = _predicate(_docs(_backend(rule_type="streaming"), _rule(SIMPLE))[0])
    assert f"{CMD} ILIKE '%C:\\\\\\\\Win\\\\_x\\\\%%'" in pred


def test_streaming_startswith_endswith():
    detection = """  sel:
    CommandLine|startswith: 'abc'
    ParentImage|endswith: '\\cmd.exe'
  condition: sel"""
    pred = _predicate(_docs(_backend(rule_type="streaming"), _rule(detection))[0])
    assert f"{CMD} ILIKE 'abc%'" in pred
    assert "try_variant_get(event, '$.ParentBaseFileName', 'string') ILIKE '%\\\\\\\\cmd.exe'" in pred
    assert "startswith(" not in pred and "endswith(" not in pred and "contains(" not in pred


def test_streaming_keeps_eq_and_rlike():
    detection = """  sel:
    CommandLine: 'Abc'
  k:
    CommandLine|contains: ['aa', 'bb', 'cc']
  w:
    CommandLine: 'a*b'
  condition: sel and k and w"""
    pred = _predicate(_docs(_backend(rule_type="streaming"), _rule(detection))[0])
    assert f"lower({CMD}) = 'abc'" in pred
    assert f"{CMD} rlike '(?iu).*(aa|bb|cc).*'" in pred
    assert f"{CMD} rlike '(?isu)^a.*b$'" in pred


def test_streaming_field_equals_field_endswith():
    detection = """  sel:
    CommandLine|fieldref|endswith: CommandLine
  condition: sel"""
    pred = _predicate(_docs(_backend(rule_type="streaming"), _rule(detection))[0])
    assert f"endswith(lower({CMD}), lower({CMD}))" in pred
    assert "ILIKE" not in pred


@pytest.mark.parametrize("modifier, function", [("contains", "contains"), ("startswith", "startswith")])
def test_streaming_field_equals_field_not_streamable(modifier, function):
    # The other field's value would be a LIKE pattern: a backslash in it fails at run time
    # (INVALID_FORMAT.ESC_IN_THE_MIDDLE, checked on lw-field 2026-12-25), so these stay batch.
    detection = f"""  sel:
    CommandLine|fieldref|{modifier}: CommandLine
  condition: sel"""
    backend = _backend(rule_type="streaming", collect_errors=True)
    assert _docs(backend, _rule(detection)) == []
    assert f"{function}() is not allowed" in str(backend.errors[0][1])


def test_batch_unchanged():
    pred = _predicate(_docs(_backend(warehouse_id="w"), _rule(SIMPLE))[0])
    assert f"contains(lower({CMD}), 'c:\\\\win_x%')" in pred


ENTITY = "coalesce(nullif(ComputerName, ''), aid)"


def _convert_recording(backend, *rules):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        out = backend.convert(SigmaCollection.from_yaml("\n---\n".join(rules)), "lakewatch")
    docs = [yaml.safe_load(d) for d in out.split("\n---\n") if d.strip()]
    return docs, [str(w.message) for w in caught]


def test_streaming_workspace_document():
    doc = _docs(_backend(rule_type="streaming"), _rule(SIMPLE))[0]
    assert list(doc)[:3] == ["catalog_name", "schema_name", "rule_name"]
    keys = list(doc)
    assert keys.index("schedule") < keys.index("streaming") < keys.index("output")
    assert doc["schedule"] == {"enabled": False}
    assert doc["streaming"] == {
        "source": {"table": "c.s.cs_events"},
        "predicate": {"expression": doc["streaming"]["predicate"]["expression"]},
    }
    assert "IN_TIMERANGE" not in doc["streaming"]["predicate"]["expression"]
    for key in ("batch", "timerange", "deduplication", "deduplication_time_window", "suppress_until_time"):
        assert key not in doc
    assert doc["output"]["event_time_column"] == "time"
    assert doc["output"]["default_context"] is True


def test_streaming_table_qualification():
    doc = _docs(_backend(rule_type="streaming", table_name="other.cs"), _rule(SIMPLE))[0]
    assert doc["streaming"]["source"]["table"] == "c.other.cs"


def test_streaming_no_warehouse_needed():
    doc = _docs(_backend(rule_type="streaming", warehouse_id=None), _rule(SIMPLE))[0]
    assert "streaming" in doc


def test_streaming_summary_inlines_entity():
    doc = _docs(_backend(rule_type="streaming"), _rule(SIMPLE, title="Encoded {x}"))[0]
    assert doc["output"]["summary"] == f"Encoded (x) on {{{ENTITY}}}"


def test_streaming_select_alias_inlined_and_unused_dropped():
    extra = """lakewatch:
  summary: "Cmd {cmd} on {sigma_entity}"
  context:
    c: "{cmd}"
  select:
    cmd: CommandLine
    parent: "upper(aid)"
"""
    docs, messages = _convert_recording(_backend(rule_type="streaming"), _rule(SIMPLE, extra=extra))
    output = docs[0]["output"]
    assert output["summary"] == f"Cmd {{{CMD}}} on {{{ENTITY}}}"
    assert output["context"] == {"c": f"{{{CMD}}}"}
    assert any("parent" in m and "dropped" in m for m in messages)


def test_streaming_brace_expression_mismatch():
    extra = """lakewatch:
  summary: "X {x}"
  select:
    x: "concat('{', aid)"
"""
    backend = _backend(rule_type="streaming", collect_errors=True)
    assert _docs(backend, _rule(SIMPLE, extra=extra)) == []
    assert "brace" in str(backend.errors[0][1])


CIDR = """  sel:
    DestinationIp|cidr: 10.0.0.0/8
  condition: sel"""
NET = "{product: windows, category: network_connection}"


def test_streaming_rejects_cidr():
    backend = _backend(rule_type="streaming", collect_errors=True)
    assert _docs(backend, _rule(CIDR, logsource=NET)) == []
    message = str(backend.errors[0][1])
    assert "not a streaming rule" in message and "ip_cidr_contains" in message


def test_streaming_content_pack():
    doc = _docs(_backend(rule_type="streaming", target="content_pack", catalog_name=None, schema_name=None,
                         table_name=None, warehouse_id=None), _rule(SIMPLE))[0]
    assert doc["metadata"]["rule_kind"] == "v2"
    rule = doc["rule"]
    assert rule["streaming"]["source"] == {"table": "{{table.events}}"}
    assert "schedule" not in rule and "batch" not in rule


BASE = """
title: Base
id: 5f1b9c8e-2222-4a2b-8c3d-000000000001
name: base
status: test
logsource: {product: windows, category: process_creation}
detection:
  sel:
    CommandLine|contains: 'x'
  condition: sel
---
title: Corr
id: 5f1b9c8e-2222-4a2b-8c3d-000000000002
status: test
correlation:
  type: event_count
  rules:
    - base
  group-by:
    - CommandLine
  timespan: 10m
  condition:
    gte: 5
"""


def test_streaming_correlation_base_rules_batch():
    docs, messages = _convert_recording(_backend(rule_type="streaming"), BASE)
    assert len(docs) == 2 and all("batch" in d and "streaming" not in d for d in docs)
    assert "contains(lower(" in docs[0]["batch"]["sql"]["query"]
    assert any(m.startswith("rule 'Base'") and "feeds a correlation rule, emitted as a batch rule" in m
               for m in messages)


def test_streaming_extend_lookback_warning():
    _, messages = _convert_recording(_backend(rule_type="streaming", extend_lookback="30m"), _rule(SIMPLE))
    assert messages.count("extend_lookback is ignored for streaming rules") == 1

