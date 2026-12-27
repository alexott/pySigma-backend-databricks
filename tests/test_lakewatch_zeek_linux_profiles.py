"""Tests for the Zeek and Linux Sysmon profiles, the any_product block option and the Okta client fields."""

import json
import warnings

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaTransformationError

from sigma.backends.databricks import DatabricksBackend
from sigma.backends.databricks.databricks import LakewatchConversionError
from sigma.pipelines.databricks.lakewatch.profile import ProfileError, load_profiles


def _rule(logsource, detection):
    return SigmaCollection.from_yaml(
        f"""
title: T
status: test
logsource:
{logsource}
detection:
{detection}
"""
    ).rules[0]


def _ls(**kw):
    return "\n".join(f"    {k}: {v}" for k, v in kw.items())


def _sel(field, value="x"):
    return f"    sel:\n        {field}: '{value}'\n    condition: sel"


def _convert(parser, logsource, detection):
    backend = DatabricksBackend(parsers=parser, table_name="t", catalog_name="c", schema_name="s", warehouse_id="w")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        queries = backend.convert_rule(_rule(logsource, detection), "lakewatch")
    assert len(queries) == 1
    return json.loads(queries[0])["sql"]


def _convert_error(parser, logsource, detection):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with pytest.raises((SigmaTransformationError, LakewatchConversionError)) as exc:
            _convert(parser, logsource, detection)
    return str(exc.value)


def _convertible(logsource, detection):
    collection = SigmaCollection([_rule(logsource, detection)])
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return DatabricksBackend().discover_parsers(collection)["rules"][0]["convertible"]


# --- any_product --------------------------------------------------------------------------------


def test_generic_process_creation_reaches_both_sysmon_profiles():
    found = _convertible(_ls(category="process_creation"), _sel("CommandLine|contains"))
    assert "windows_sysmon_process" in found
    assert "linux_sysmon_splunk_process" in found
    # 4688 has no any_product block
    assert "windows_security_process" not in found


def test_product_still_selects_one_platform():
    linux = _convertible(_ls(product="linux", category="process_creation"), _sel("CommandLine|contains"))
    assert "linux_sysmon_splunk_process" in linux and "windows_sysmon_process" not in linux
    macos = _convertible(_ls(product="macos", category="process_creation"), _sel("CommandLine|contains"))
    assert "linux_sysmon_splunk_process" not in macos and "windows_sysmon_process" not in macos


def test_generic_file_event_reaches_both_sysmon_profiles():
    found = _convertible(_ls(category="file_event"), _sel("TargetFilename|endswith"))
    assert {"windows_sysmon_file", "linux_sysmon_splunk_file"} <= set(found)


def test_generic_rule_without_any_product_does_not_match():
    # file_delete blocks have no any_product
    found = _convertible(_ls(category="file_delete"), _sel("TargetFilename|endswith"))
    assert "linux_sysmon_splunk_file" not in found and "windows_sysmon_file" not in found


def _profile_dir(tmp_path, block):
    (tmp_path / "p.yml").write_text(
        "profile: p\nversion: 1\nparser: aws_cloudtrail\nfields: {eventName: eventName}\nlogsources:\n" + block
    )
    return tmp_path


def test_any_product_must_be_boolean(tmp_path):
    d = _profile_dir(tmp_path, "  - match: {product: aws, service: cloudtrail}\n    any_product: 'yes'\n")
    with pytest.raises(ProfileError, match="any_product"):
        load_profiles([str(d)])


def test_any_product_needs_a_product(tmp_path):
    d = _profile_dir(tmp_path, "  - match: {service: cloudtrail}\n    any_product: true\n")
    with pytest.raises(ProfileError, match="needs a 'product'"):
        load_profiles([str(d)])


# --- linux_sysmon_splunk_process / _file ----------------------------------------------------------

LX_PROC = "linux_sysmon_splunk_process"
LX_FILE = "linux_sysmon_splunk_file"


def test_linux_process_creation():
    sql = _convert(LX_PROC, _ls(product="linux", category="process_creation"), _sel("CommandLine|contains", "nmap"))
    assert "lower(EventID) = '1'" in sql
    assert "e._Name = 'CommandLine'" in sql and "'nmap'" in sql


def test_linux_original_file_name_is_pruned():
    detection = (
        "    sel:\n        - Image|endswith: '/nmap'\n        - OriginalFileName: 'nmap'\n    condition: sel"
    )
    sql = _convert(LX_PROC, _ls(product="linux", category="process_creation"), detection)
    assert "OriginalFileName" not in sql and "e._Name = 'Image'" in sql


def test_linux_file_event():
    sql = _convert(LX_FILE, _ls(product="linux", category="file_event"), _sel("TargetFilename|startswith", "/tmp/"))
    assert "lower(EventID) = '11'" in sql and "e._Name = 'TargetFilename'" in sql


# --- zeek_http ------------------------------------------------------------------------------------

ZH = "zeek_http"


@pytest.mark.parametrize(
    "category, field, column",
    [
        ("proxy", "c-uri", "uri"),
        ("proxy", "c-useragent", "user_agent"),
        ("proxy", "cs-host", "host"),
        ("proxy", "cs-method", "method"),
        ("webserver", "cs-uri-query", "uri"),
        ("webserver", "cs-user-agent", "user_agent"),
        ("webserver", "cs-referer", "referrer"),
        ("webserver", "c-ip", "id_orig_h"),
    ],
)
def test_zeek_http_aliases(category, field, column):
    assert f"lower({column}) = 'x'" in _convert(ZH, _ls(category=category), _sel(field))


def test_zeek_http_zeek_names():
    sql = _convert(ZH, _ls(product="zeek", service="http"), _sel("user_agent"))
    assert "lower(user_agent) = 'x'" in sql


def test_zeek_http_uri_with_scheme_fails():
    assert "without the scheme" in _convert_error(ZH, _ls(category="proxy"), _sel("c-uri|startswith", "http://a/"))


def test_zeek_http_uri_contains_scheme_converts():
    # a scheme inside the URI (an SSRF payload in the query) is a value the column holds
    assert "'http://a/'" in _convert(ZH, _ls(category="proxy"), _sel("c-uri|contains", "http://a/"))


# cs-uri-stem is the path: the part of uri before the first '?', for every modifier.
@pytest.mark.parametrize("field", ["cs-uri-stem", "c-uri-stem"])
@pytest.mark.parametrize("modifier,value,expected", [
    ("", "/a.php", "lower(substring_index(uri, '?', 1)) = '/a.php'"),
    ("|endswith", ".php", "endswith(lower(substring_index(uri, '?', 1)), '.php')"),
    ("|startswith", "/admin", "startswith(lower(substring_index(uri, '?', 1)), '/admin')"),
    ("|contains", "zz", "contains(lower(substring_index(uri, '?', 1)), 'zz')"),
    ("|re", "^/x/[0-9]+$", "substring_index(uri, '?', 1) rlike '^/x/[0-9]+$'"),
])
def test_zeek_http_uri_stem_is_the_path(field, modifier, value, expected):
    assert expected in _convert(ZH, _ls(category="webserver"), _sel(f"{field}{modifier}", value))


def test_zeek_http_uri_stem_with_scheme_fails():
    assert "without the scheme" in _convert_error(ZH, _ls(category="webserver"), _sel("cs-uri-stem", "http://a/x"))


def test_zeek_http_uri_stem_field_reference_fails():
    detection = "    sel:\n        cs-uri-stem|fieldref: cs-uri-query\n    condition: sel"
    assert "field reference" in _convert_error(ZH, _ls(category="webserver"), detection)


def test_zeek_http_uri_keeps_the_query():
    sql = _convert(ZH, _ls(category="webserver"), _sel("cs-uri|endswith", "&t=v10"))
    assert "endswith(lower(uri), '&t=v10')" in sql and "substring_index" not in sql


def test_zeek_http_headers_pruned():
    detection = (
        "    sel:\n        - cs-user-agent|contains: 'bot'\n        - cs-headers|contains: 'X-Bot'\n    condition: sel"
    )
    sql = _convert(ZH, _ls(category="webserver"), detection)
    assert "user_agent" in sql and "X-Bot".lower() not in sql


# --- zeek_dns ---------------------------------------------------------------------------------------

ZD = "zeek_dns"


def test_zeek_dns_query_name():
    assert "endswith(lower(query), '.oast.fun')" in _convert(
        ZD, _ls(category="dns_query"), _sel("QueryName|endswith", ".oast.fun")
    )


def test_zeek_dns_record_type():
    assert "lower(qtype_name) = 'txt'" in _convert(ZD, _ls(category="dns"), _sel("record_type", "TXT"))


def test_zeek_dns_image_fails_closed():
    detection = "    sel:\n        QueryName: 'a.example'\n        Image|endswith: '\\\\curl.exe'\n    condition: sel"
    assert "not supported" in _convert_error(ZD, _ls(category="dns_query"), detection)


# --- okta_system_log ------------------------------------------------------------------------------------


def test_okta_raw_user_agent():
    sql = _convert("okta_system_log", _ls(product="okta", service="okta"),
                   _sel("client.userAgent.rawUserAgent|contains", "artex"))
    assert "client.userAgent.rawUserAgent" in sql and "'artex'" in sql
