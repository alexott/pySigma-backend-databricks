"""Line breaks in descriptions: pySigma 2.1 and later remove them, the backend reads them from the rule file."""

import warnings

import yaml
from sigma.collection import SigmaCollection

from sigma.backends.databricks import DatabricksBackend
from sigma.backends.databricks.lakewatch_maps import original_text

RULE = """title: Mitsu Files Written
id: d2be8aa4-645e-5d7a-a14d-04ad7d7ce8fb
status: test
description: |
    Detects files Mitsu writes. Sessions (the conversation and the
    Intel record) go to ~/.local/share/mitsu/sessions/.
logsource:
    product: linux
    category: file_event
detection:
    sel:
        TargetFilename|contains: '/mitsu/sessions/'
    condition: sel
"""

JOINED = ("Detects files Mitsu writes. Sessions (the conversation and theIntel record) "
          "go to ~/.local/share/mitsu/sessions/.")
KEPT = ("Detects files Mitsu writes. Sessions (the conversation and the\n"
        "Intel record) go to ~/.local/share/mitsu/sessions/.\n")


def _docs(collection):
    backend = DatabricksBackend(parsers="linux_sysmon_splunk_file", table_name="t", catalog_name="c",
                                schema_name="s", warehouse_id="w")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        output = backend.convert(collection, "lakewatch")
    return [d for d in yaml.safe_load_all(output) if d]


def test_pysigma_removes_line_breaks():
    # The behaviour this works around; if pySigma keeps them again, original_text is a no-op.
    rule = SigmaCollection.from_yaml(RULE).rules[0]
    assert rule.description in (JOINED, KEPT)


def test_rule_file_keeps_line_breaks(tmp_path):
    path = tmp_path / "rule.yml"
    path.write_text(RULE, encoding="utf-8")
    (doc,) = _docs(SigmaCollection.load_ruleset([str(path)]))
    assert doc["description"] == KEPT
    assert doc["objective"] == KEPT


def test_rule_file_other_control_characters_removed(tmp_path):
    # A double-quoted YAML string can hold escape characters: only the tab and the line break stay.
    path = tmp_path / "rule.yml"
    head, tail = RULE.split("description: |")[0], RULE.split("logsource:")[1]
    text = head + 'description: "a\\tb\\ec\\nd"\n' + "logsource:" + tail
    path.write_text(text, encoding="utf-8")
    rule = SigmaCollection.load_ruleset([str(path)]).rules[0]
    assert rule.description == "abcd"
    assert original_text(rule, "description") == "a\tbc\nd"


def test_rule_from_text_unchanged():
    rule = SigmaCollection.from_yaml(RULE).rules[0]
    assert original_text(rule, "description") == rule.description


def test_rule_file_changed_after_loading(tmp_path):
    path = tmp_path / "rule.yml"
    path.write_text(RULE, encoding="utf-8")
    rule = SigmaCollection.load_ruleset([str(path)]).rules[0]
    path.write_text(RULE.replace("Mitsu writes", "Mitsu creates"), encoding="utf-8")
    original_text.__globals__["_rule_file_docs"].cache_clear()
    assert original_text(rule, "description") == rule.description


def test_rule_file_missing(tmp_path):
    path = tmp_path / "rule.yml"
    path.write_text(RULE, encoding="utf-8")
    rule = SigmaCollection.load_ruleset([str(path)]).rules[0]
    path.unlink()
    original_text.__globals__["_rule_file_docs"].cache_clear()
    assert original_text(rule, "description") == rule.description
