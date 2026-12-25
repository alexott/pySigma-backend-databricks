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


def test_streaming_field_equals_field():
    detection = """  sel:
    CommandLine|fieldref|contains: CommandLine
  condition: sel"""
    pred = _predicate(_docs(_backend(rule_type="streaming"), _rule(detection))[0])
    assert f"{CMD} ILIKE concat('%', " in pred
    assert "contains(" not in pred


def test_batch_unchanged():
    pred = _predicate(_docs(_backend(warehouse_id="w"), _rule(SIMPLE))[0])
    assert f"contains(lower({CMD}), 'c:\\\\win_x%')" in pred
