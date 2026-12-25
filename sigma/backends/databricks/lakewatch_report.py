"""Lakewatch conversion report: per-result recording, field resolution, warning capture and lint."""

from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

import yaml
from sigma.exceptions import SigmaConfigurationError
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule

from sigma.backends.databricks.schema_catalog import ParserSchema

if TYPE_CHECKING:
    from sigma.pipelines.databricks.lakewatch.profile import LogsourceBlock, Profile


class LakewatchApproximateWarning(UserWarning):
    """A conversion that only approximates the rule (raw keyword search, JSON text of a VARIANT)."""


class LakewatchPrunedWarning(UserWarning):
    """Unsupported fields were dropped from the rule, so the converted rule is narrower than written."""


class LakewatchStreamingWarning(UserWarning):
    """A rule didn't fit a streaming rule (``-O rule_type=auto``) and was emitted as a batch rule."""


def _collect_fields(detection: Any, found: List[str]) -> None:
    if isinstance(detection, SigmaDetection):
        for item in detection.detection_items:
            _collect_fields(item, found)
    elif isinstance(detection, SigmaDetectionItem):
        if detection.field is not None and detection.field not in found:
            found.append(detection.field)
        for value in detection.value:
            if isinstance(value, SigmaDetection):
                _collect_fields(value, found)


def rule_fields(rule: SigmaRule) -> List[str]:
    """Distinct detection-item field names of the rule (keywords excluded), in first-use order."""
    found: List[str] = []
    for detection in rule.detection.detections.values():
        _collect_fields(detection, found)
    return found


def _top_level_columns(schema: ParserSchema) -> Dict[str, str]:
    """Lower-case name -> declared name of the top-level columns of a parser schema."""
    columns: Dict[str, str] = {}
    for path, info in schema.paths.items():
        if info.storage == "column":
            name = path.split(".", 1)[0].replace("[]", "")
            columns.setdefault(name.lower(), name)
    return columns


def describe_fields(
    profile: "Profile", block: "LogsourceBlock", schema: ParserSchema, fields: Sequence[str]
) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    """Resolve each field the way the profile pipeline does; return the fields mapping and lint messages."""
    explicit = {**profile.fields, **block.fields}
    merged = profile.mappings_for(block)
    exact = {k: v for k, v in merged.items() if not k.endswith(".*")}
    prefixes = {k[:-1]: v for k, v in merged.items() if k.endswith(".*")}
    lenient = profile.event_data_any(block)
    unsupported = {u.lower() for u in block.unsupported} if lenient else set(block.unsupported)
    columns = _top_level_columns(schema)
    result: Dict[str, Dict[str, Any]] = {}
    lint: List[str] = []
    for name in fields:
        if (name.lower() if lenient else name) in unsupported:
            result[name] = {"targets": [], "resolution": "unmapped"}
            continue
        key: Optional[str] = name if name in exact else None
        if key is None and lenient:
            key = next((k for k in exact if k.lower() == name.lower()), None)
        if key is not None:
            resolution = "mapped" if key in explicit else "event_data"
            result[name] = {"targets": list(exact[key].targets), "resolution": resolution}
            continue
        prefix = next((p for p in prefixes if name.startswith(p) and len(name) > len(p)), None)
        if prefix is not None:
            rest = name[len(prefix):]
            result[name] = {"targets": [t[:-1] + rest for t in prefixes[prefix].targets], "resolution": "prefix"}
            continue
        if lenient and "[" not in name and "]" not in name:
            col = profile.event_data_column
            result[name] = {"targets": [f"{col}[{name}]"], "resolution": "lenient"}
            declared = columns.get(name.lower())
            if declared is not None:
                lint.append(
                    f"field {name} is read from {col}[{name}] by event_data any, but {declared} "
                    f"is a top-level column of parser {profile.parser}; map it explicitly")
            continue
        result[name] = {"targets": [], "resolution": "unmapped"}
    return result, lint


class ConversionReport:
    """Collects per-rule and per-profile-result records of one Lakewatch conversion."""

    def __init__(self) -> None:
        """Create an empty report."""
        self._rules: List[Dict[str, Any]] = []
        self._index: Dict[int, int] = {}
        self._keep: List[Any] = []  # keeps rules alive so that id() stays unique
        self._results: Dict[str, Dict[str, Any]] = {}

    def _rule_record(self, rule: Any) -> Tuple[int, Dict[str, Any]]:
        position = self._index.get(id(rule))
        if position is None:
            ls = getattr(rule, "logsource", None)
            source = getattr(rule, "source", None)
            path = getattr(source, "path", None)
            rule_id = getattr(rule, "id", None)
            record: Dict[str, Any] = {
                "sigma_id": str(rule_id) if rule_id is not None else None,
                "title": getattr(rule, "title", None),
                "source": str(path) if path is not None else None,
                "logsource": (
                    {"product": ls.product, "category": ls.category, "service": ls.service}
                    if ls is not None else None),
                "status": None,
                "reason": None,
                "results": [],
            }
            position = len(self._rules)
            self._index[id(rule)] = position
            self._keep.append(rule)
            self._rules.append(record)
        return position, self._rules[position]

    def ensure_record(self, rule: Any) -> None:
        """Create the rule record now (keeps input order for rules that produce no result)."""
        self._rule_record(rule)

    def result(self, rule: Any, profile_ref: Optional[str]) -> Tuple[str, Dict[str, Any]]:
        """Create the rule record on first use and a new result; return ``(report_key, result)``."""
        position, record = self._rule_record(rule)
        result: Dict[str, Any] = {
            "profile": profile_ref,
            "status": "converted",
            "rule_names": [],
            "reason": None,
            "approximate": False,
            "pruned": [],
            "fields": {},
            "warnings": [],
            "lint": [],
        }
        key = f"{position}:{len(record['results'])}"
        record["results"].append(result)
        self._results[key] = result
        return key, result

    def rule_failed(self, rule: Any, reason: str) -> None:
        """Mark the rule as failed with ``reason`` (the first reason wins)."""
        _, record = self._rule_record(rule)
        record["status"] = "failed"
        if record["reason"] is None:
            record["reason"] = reason

    def set_rule_name(self, report_key: str, rule_name: str) -> None:
        """Record a final (deduplicated) rule name of the result."""
        self._results[report_key]["rule_names"].append(rule_name)

    def clear_rule_names(self, report_key: str) -> None:
        """Forget the final rule names of a result (its document was dropped)."""
        self._results[report_key]["rule_names"].clear()

    def failed_profiles(self, rule: Any) -> List[Optional[str]]:
        """Profiles of the failed results of ``rule`` (empty when the rule has no record)."""
        position = self._index.get(id(rule))
        if position is None:
            return []
        return [r["profile"] for r in self._rules[position]["results"] if r["status"] == "failed"]

    def add_note(self, report_key: str, note: str) -> None:
        """Set the ``note`` of a result."""
        self._results[report_key]["note"] = note

    def fail_result(self, report_key: str, reason: str) -> None:
        """Mark the result as failed with ``reason``."""
        result = self._results[report_key]
        result["status"] = "failed"
        result["reason"] = reason

    def mark_skipped(self, report_key: str, reason: str) -> None:
        """Mark the result as skipped (the caller does so only when all its envelopes were skipped)."""
        result = self._results[report_key]
        result["status"] = "skipped"
        result["reason"] = reason

    def add_errors(self, errors: Sequence[Tuple[Any, Exception]]) -> None:
        """Add failed records for rules without one; give a failed-less rule its error reason."""
        for rule, error in errors:
            known = id(rule) in self._index
            _, record = self._rule_record(rule)
            if not known:
                record["status"] = "failed"
            if record["reason"] is None and not any(r["status"] == "failed" for r in record["results"]):
                record["status"] = "failed"
                record["reason"] = str(error)

    @staticmethod
    def _settle(record: Dict[str, Any]) -> None:
        """Set the rule-level status and reason from the results (converted > skipped > failed)."""
        results = record["results"]
        if any(r["status"] == "converted" for r in results):
            record["status"], record["reason"] = "converted", None
            return
        failed = next((r["reason"] for r in results if r["status"] == "failed"), None)
        if failed is not None or any(r["status"] == "failed" for r in results):
            record["status"] = "failed"
            record["reason"] = failed if failed is not None else record["reason"]
        elif results and all(r["status"] == "skipped" for r in results):
            record["status"], record["reason"] = "skipped", results[0]["reason"]
        elif record["status"] is None:
            record["status"] = "failed"
            if record["reason"] is None:
                record["reason"] = "no result was produced"

    def to_dict(self) -> Dict[str, Any]:
        """Return the completed report: summary first, then the rules in input order."""
        totals = {"converted": 0, "failed": 0, "skipped": 0}
        pruned = 0
        by_logsource: Dict[str, Dict[str, int]] = {}
        for record in self._rules:
            self._settle(record)
            totals[record["status"]] += 1
            if any(r["status"] == "converted" and r["pruned"] for r in record["results"]):
                pruned += 1
            ls = record["logsource"]
            key = "correlation" if ls is None else (
                f"{ls['product'] or '-'}/{ls['category'] or '-'}/{ls['service'] or '-'}")
            bucket = by_logsource.setdefault(key, {"converted": 0, "failed": 0, "skipped": 0})
            bucket[record["status"]] += 1
        summary: Dict[str, Any] = {"rules": len(self._rules), **totals, "pruned": pruned}
        typed = [r for record in self._rules for r in record["results"] if "rule_type" in r]
        if typed:  # -O rule_type=streaming|auto: converted results per rule type
            for kind in ("streaming", "batch"):
                summary[kind] = sum(1 for r in typed if r["rule_type"] == kind and r["status"] == "converted")
        summary["by_logsource"] = dict(sorted(by_logsource.items()))
        return {"summary": summary, "rules": self._rules}


def pruned_line(count: int) -> Optional[str]:
    """End-of-run line about rules narrowed by pruning, or None when no rule was pruned."""
    if not count:
        return None
    return (f"{count} rule(s) narrowed by dropped unsupported fields "
            "(see \"pruned\" in conversion_report.yaml)")


def write_report(report: Dict[str, Any], directory: Path) -> None:
    """Write ``conversion_report.yaml`` into ``directory``."""
    try:
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "conversion_report.yaml").write_text(
            yaml.safe_dump(report, sort_keys=False, allow_unicode=True), encoding="utf-8")
    except OSError as e:
        raise SigmaConfigurationError(f"cannot write conversion_report.yaml to {directory}: {e}") from None


def discovery_summary(rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize discovery rule entries: counts per profile, the commonest failure reasons, the option."""
    counts: Dict[str, int] = {}
    reasons: Dict[str, int] = {}
    for entry in rules:
        if str(entry.get("note", "")).startswith("status "):
            continue  # deprecated or unsupported: would be skipped, so it counts for nothing
        for profile in entry.get("convertible", []):
            counts[profile] = counts.get(profile, 0) + 1
        for reason in entry.get("not_convertible", {}).values():
            reasons[reason] = reasons.get(reason, 0) + 1
    convertible = {profile: counts[profile] for profile in sorted(counts) if counts[profile] > 0}
    top = sorted(reasons.items(), key=lambda item: (-item[1], item[0]))[:20]
    return {
        "rules": len(rules),
        "convertible_rules": convertible,
        "failure_reasons": dict(top),
        "suggested_option": ("-O parsers=" + ",".join(convertible)) if convertible else None,
    }
