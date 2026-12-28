# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.3.1] - 2026-12-28

### Added

- **`before` value transform**: matches the part of a column before the first separator,
  rendered as `substring_index(<column>, sep, 1)`. See
  [Writing profiles](docs/writing-profiles.md#value-transforms).
- **`azure_monitor_activity`: `identity.*`** reads keys of the `identity` VARIANT column, for
  example `identity.claims.idtyp`, which Sigma rules use to tell application identities from users.

### Changed

- **Zeek HTTP: `c-uri-stem` and `cs-uri-stem` are the path**, the part of `uri` before the first
  `?`. Equality, `endswith` and `re` now convert (they failed before), and `contains` no longer
  matches in the query string.
- **Correlation dedup windows.** Correlation rules and their base rules get
  `deduplication_time_window: automatic` instead of their run window (`schedule` plus
  `extend_lookback`), which was shorter than the rows that overlapping runs both read: those rows
  came back as new signals.

### Fixed

- **Line breaks in descriptions.** pySigma 2.1 and later remove all control characters from rule metadata,
  so the lines of a description ran together ("the\nIntel" became "theIntel"). For a rule loaded
  from a file, the backend reads the description again from the file and keeps its tabs and line
  breaks.

## [0.3.0] - 2026-12-26

### Added

- **Lakewatch streaming rules** (GitHub issue #142). `-O rule_type=streaming` emits
  [streaming rules](https://docs.databricks.com/aws/en/lakewatch/detections/streaming-detection-rules)
  (`streaming: {source, predicate}`), which check each new row as it arrives, and fails the rules
  whose condition doesn't fit the streaming predicate allowlist. `-O rule_type=auto` emits a
  streaming rule where it fits and a batch rule otherwise, with a `LakewatchStreamingWarning`.
  `startswith`/`endswith`/`contains` render as `ILIKE` in streaming predicates; summaries inline
  the entity and `select` expressions; correlation rules and their base rules stay batch rules.
  Streaming rules need no `warehouse_id`. The conversion report has `rule_type` and
  `streaming_fallback` per result. `lakewatch-rule-deploy` deploys streaming rules: no warehouse,
  `--catalog`/`--schema` retarget `streaming.source.table`, and a change of rule type is a conflict.

### Changed

- **pySigma 2.x.** The backend now requires `pysigma>=2.4.0,<3.0.0` (was `<2.0.0`), and
  works with `sigma-cli` 4.1+. Rules are converted with pySigma 2.x defaults: a
  correlation's base rules are now emitted before the correlation, whatever their order in
  the input, and malformed rules (for example a `1 of` pattern that matches no selection)
  now fail instead of being dropped silently.
- **Python 3.11 is now the minimum supported version** (was 3.10), as pySigma 2.x
  requires Python 3.11+.
- **Content-pack documents use `metadata.rule_kind: v2`** (was `panther`). The content
  marketplace accepts `panther` only until every published pack carries `v2`.

## [0.2.1] - 2026-12-02

### Added

- **Correlation rules in the `lakewatch` format.** `event_count` and `value_count`
  correlations convert to a Lakewatch rule over `` `<catalog>`.`__lakewatch`.`signals` ``
  with a sliding window (`RANGE BETWEEN INTERVAL <seconds> SECONDS PRECEDING AND CURRENT
  ROW`) per group: a burst is found wherever it starts. All Sigma conditions (`gt`, `gte`,
  `lt`, `lte`, `eq`, `neq`) and timespans in seconds are supported; a `value_count` with a
  list `field` counts distinct value combinations. `lt`, `lte`, `neq` and `eq` convert
  with a `UserWarning`, as a sliding window can match far more than intended with
  them. This is for `target=workspace` in parsed mode (`-O parsers=...`).  `content_pack`
  and OCSF mode are rejected with a reason, and so is a `group-by` or value key named like
  a column the correlation SQL adds (`rule`, `time`, `event_count`, ...). See the README
  section "Correlation rules (Lakewatch)".
- **More correlation types in the `lakewatch` format:** `temporal`, `temporal_ordered`,
  `value_sum`, `value_avg`, `value_percentile` and `value_median`. The numeric types read
  values with `try_cast(... AS DOUBLE)` and drop signals with a missing or non-numeric
  value; `value_median` is rendered as `percentile(<field>, 0.5)`. `temporal_ordered`
  supports only `gte <number of rules>` and costs one window pass per step after the
  first.
- **Extended `temporal` conditions** (`a and b`, `a or (b and c)`, `not`).
- **Correlation chains:** a correlation can reference another correlation. When the parent
  has `generate: false` (the default), a referenced child correlation is emitted
  suppressed. The parent's keys must be child output columns, a chained `event_count`
  counts child signals, and the lookback grows by the schedule per chain level.  Reference
  cycles fail with `correlation reference cycle`.
- A parent can't use a child's output column (`event_count`) directly as `field` or
  `group-by`: the error suggests an alias.
- A base rule of a correlation writes the context keys the correlation needs (`group-by`,
  value and alias fields, as `sigma_corr_<key>` select columns). It is deduplicated over
  its run window, and suppressed (`suppress_until_time`) when the correlation has
  `generate: false`.
- Discovery notes a correlation rule as `correlation rule: converted with the lakewatch format for workspace targets`.
- **Zeek and Linux Sysmon profiles** for the custom parsers of the Lakewatch parser pack:
  `zeek_http` (`category: proxy` and `webserver`, `product: zeek` `service: http`),
  `zeek_dns` (`category: dns_query` and `dns`, `product: zeek` `service: dns`),
  `linux_sysmon_splunk_process` and `linux_sysmon_splunk_file` (`product: linux`). Their
  schemas are bundled as `lakewatch_schemas/zeek_custom.json` and
  `linux_sysmon_custom.json`.
- **`any_product: true`** on a profile block also matches a Sigma rule with no product (a
  generic rule). It is set on the Windows Sysmon `process_creation`, `file_event`,
  `dns_query` and `network_connection` blocks and on the Linux Sysmon `process_creation`
  and `file_event` blocks, so cross-platform rules convert for both.
- `okta_system_log` maps `client.userAgent.rawUserAgent`, `client.userAgent.browser`,
  `client.userAgent.os`, `client.device`, `client.zone` and the country and city of
  `client.geographicalContext`.
- **`-O prune_unsupported=true|false`** (default `true`;
  `DatabricksBackend(prune_unsupported=...)`  in Python). Fields that a profile lists as
  `unsupported` are dropped where that only narrows the rule (an OR alternative, an AND
  branch inside an OR). The rule still fails if the field is under a negation, or if
  nothing is left. This applies to Lakewatch parsed-table mode.
- A pruned rule is visible: it issues a `LakewatchPrunedWarning`, its result in
  `conversion_report.yaml` has a `pruned` list (every result has the key, `[]` when
  nothing was dropped), and the rule document gets a `sigma_pruned_fields` annotation, in
  workspace and content-pack output.
- `conversion_report.yaml` has a `summary.pruned` count of the rules narrowed by
  pruning. When it isn't zero, the run ends with a line `<n> rule(s) narrowed by dropped
  unsupported fields (see "pruned" in conversion_report.yaml)`: appended to the `# Wrote
  ...` line with `output_dir`, a closing `LakewatchPrunedWarning` otherwise.
- The failure message says why a rule with an unsupported field fails: `(it is under a negation, so it can't be dropped)` or
  `(nothing is left once it's dropped)`.

### Changed

- Rules that a correlation references are emitted as signal-only rules (suppressed, with a
  `note` starting with `signals only` in the report) instead of being skipped. In
  `content_pack` and OCSF mode, a `generate: false` base rule is still skipped.
- Rules that used to fail on an unsupported field, mostly `OriginalFileName`, now convert
  in a narrower form by default. They miss what only the dropped field would catch
  (renamed binaries, for `OriginalFileName`). Parser discovery counts such rules as
  convertible. Pass `-O prune_unsupported=false` for the old behavior. On SigmaHQ
  `rules/`, the number of rules each profile converts went from 932 to 1432 on
  `carbonblack_endpoint_event`, 1201 to 1764 on `sentinelone_deep_visibility`, 486 to 1078
  on `windows_security_process` (4688) and 1306 to 1394 on `crowdstrike_fdr_event`. The
  rule-level total is unchanged at 2850 of 3164, because those rules already converted on
  Sysmon.

### Fixed

- `window` and the other output and helper columns (`sigma_rule`, `start`, `prev_start`,
  `is_new`, `rule_count`, `value_sum`, `value_avg`, `value_percentile`, `value_median`,
  ...) are reserved: a `group-by` or value key named like them fails.
- Signal-only rules (suppressed base rules and child correlations) whose correlations all failed
  are no longer emitted; the report lists them as skipped with `its correlation rules failed`.
- `target=content_pack` discovery reports signal-only base rules as skipped, not `not_convertible`.
- The `base rules missing for` note lists base rules that have no matching profile.
- The sliding-window `UserWarning` points at the caller instead of backend internals.
- Parser discovery checks the Lakewatch query size limit (65536 bytes). A rule whose query
  is too large is now listed as `not_convertible` with the same reason the conversion
  gives, instead of as convertible.

## [0.2.0] - 2026-11-27

### Breaking changes

- **Parsed tables are the default for `-f lakewatch`.** Rules are converted against the columns
  of a Lakewatch parser's table instead of OCSF gold tables, so `-f lakewatch` without `-p ocsf`
  needs `-O parsers=...`. Without it, no rules are converted: parser discovery runs and reports
  which profiles can convert the rules. To keep the OCSF behavior, pass `-O ocsf=true`, or
  `-p ocsf`, which still selects OCSF.
- The Lakewatch v1 rule format (`kind: Rule` YAML) was removed.
- The `lakewatch_v2` format was renamed to `lakewatch`, with no alias: `-f lakewatch_v2` fails
  with the unknown-format error.
- The `compute_group` and `lookback` options were removed. Passing either is now a configuration
  error. To widen the time window, use `-O extend_lookback=...`.
- The failure message for unbound keywords changed.
- `warehouse_id` is required for workspace rules; conversion fails without it.
- `lakewatch-rule-deploy --warehouse-id` (and `deploy(warehouse_id=...)` in Python) replaces `batch.warehouse_id` in every rule (it was the
  validation warehouse only).
- `fieldref|startswith`, `fieldref|endswith` and `fieldref|contains` now convert in every output
  format.
- The SQL for named entries (`Field[Name]`) has a fallback for single-object values.

### Added

- A Lakewatch rule whose SQL is over the server's 65,536-byte limit fails at conversion
  (`query is N bytes, ...`) and shows up in the conversion report.
- Equality lists on one field render as `IN (...)`, and `|cidr` lists as one
  `exists(array(...), ...)`, so a long list repeats the field expression once. Number lists merge
  into `IN` only for Lakewatch parsed tables (typed columns).
- **Implied `eq` in the `modifiers` allowlist:** a field with no comparison modifier
  (`contains`, `startswith`, `endswith`, `re`, `cidr`, `gt`, `gte`, `lt`, `lte`, `neq`, `exists`, `fieldref`)
  is now checked as `eq`, so `field|all` alone fails unless the profile lists `eq`.
- **`join` transform:** matches two scalar columns joined with a non-empty `sep`, rendered as
  `concat_ws(sep, nullif(a, ''), nullif(b, ''))`. `null` on a joined field fails to convert.
- **Arrays inside a VARIANT:** a declared array inside a VARIANT column matches any element, rendered as
  `exists(try_variant_get(col, '$.path', 'ARRAY<VARIANT>' or 'ARRAY<<elem>>'), x0 -> ...)`. Arrays the
  schema doesn't declare get no such rendering.
- **`entries` profile key:** named entries with configurable `name` and `value` members (`value` may be a
  list, coalesced as strings) and `ignore_case`. It works on a top-level VARIANT, a top-level
  `ARRAY<STRUCT>` and a one-level declared VARIANT array, and for `entity`. `[*]` isn't supported on a
  declared column and fails with an error that mentions `entries`.
- **Azure Lakewatch profiles:** built-in `azure_audit`, `azure_signin`, `azure_monitor_activity`
  and `azure_identity_protection` profiles for the `product: azure` services `auditlogs`,
  `signinlogs`, `activitylogs` and `riskdetection`. The SigmaHQ `cloud/azure` rules go from 0/123
  to 102/123 convertible. PIM rules have no Lakewatch parser, sign-in `Status`,
  `ActivityDetails` and `properties.message` aren't supported, and array fields support only `|contains`, matched
  approximately against the JSON text.
- **Microsoft 365 Lakewatch profiles:** built-in `microsoft365_audit_general`,
  `microsoft365_audit_azure_active_directory` and `microsoft365_audit_exchange` profiles for the
  `product: m365` services `audit` and `exchange`. The SigmaHQ `cloud/m365` rules
  go from 0/19 to 5/19 convertible. `threat_management` and `threat_detection` alert rules aren't
  supported yet, `OperationProperties` isn't mapped, and in the Exchange profile only `status: success` is mapped.
- **GCP and Google Workspace Lakewatch profiles:** built-in `gcp_audit_log` and
  `google_workspace_reports` profiles for `product: gcp` (`service: gcp.audit`, `google_workspace.admin` and `google_workspace.login`). The SigmaHQ `cloud/gcp` rules go from 0/26 to 25/26 convertible.
  Keyword searches aren't supported, and in `google_workspace_reports` only the `admin` and `login` service values are mapped.
- **Web Lakewatch profiles:** built-in `cloudflare_http_request`, `gcp_http_load_balancer`, `akamai_waf` and
  `aws_waf_web_acl` profiles for `category: webserver`, and `zscaler_zia_web_log` and `ciscoumbrella_proxy`
  profiles for `category: proxy`. The SigmaHQ `webserver` and `proxy` rules convert on 51 to 72 of 86 and 47 of 56
  rules per profile. Keyword searches fail except on Zscaler (approximate, over `to_json(event)`), unmapped fields fail, and the GCP, Zscaler and Umbrella whole-URL fields allow only
  the modifiers `contains`, `endswith`, `re` and `all` (`all` in combination with them).
- `lakewatch-rule-deploy` command (installed with the `deploy` extra: `pip install
  "pySigma-backend-databricks[deploy]"`). It creates or updates the workspace rules written by
  `-f lakewatch` in a Databricks workspace, with `--dry-run`, `--validate-only` and `--force`.
- Lakewatch parsed-table mode: mapping profiles that convert Sigma rules to the output tables of
  Lakewatch parsers, selected with `-O parsers=...`. Related options:
  - `-O table_name` and `-O table_map` set the tables to read from;
  - `-O lakewatch_profiles_dir` adds user profiles;
  - `-O lakewatch_schemas` adds parser schemas.
- Built-in profiles:
  - AWS CloudTrail;
  - Okta System Log;
  - CrowdStrike FDR;
  - SentinelOne Deep Visibility;
  - Carbon Black endpoint events;
  - Windows Event Log: Sysmon, Security, PowerShell, the channel parsers, a catch-all, and the
    header-only `windows_event_logs`.
- Conversion report: with `-O output_dir`, `conversion_report.yaml` is written into the output
  directory, in workspace and content-pack mode. It lists the status of each rule (converted,
  failed or skipped) with the reason, the profile results with the rule names, how each field was
  resolved, the captured warnings, an `approximate` flag and lint hints, and totals by logsource.
  In Python, `backend.last_report` has the same structure.
- Parser discovery: without `-O parsers`, `-f lakewatch` reports which profiles can convert each
  rule and suggests a `-O parsers=...` value. `DatabricksBackend.discover_parsers()` does the same
  in Python.
- Schema-aware field rendering: STRUCT access, `try_variant_get()` for VARIANT keys, `exists()`
  over arrays, and named entries such as `EventData[Name]`.
- Profile value transforms (base name, hashes, registry paths, `to_hex`, `first_set` and others),
  field selection by condition, and routing by EventID.
- Keyword search over a profile's raw event source.
- The `-O output_dir` option, which writes one `<rule_name>.yaml` per rule.
- `-O target=content_pack|workspace` for `-f lakewatch` (default `workspace`). `content_pack`
  creates Lakewatch content-pack rule documents, with a deterministic UUIDv4
  `content_resource_id` per rule and a parser uuid from the schema catalog. Content-pack
  documents have no `converter_version` annotation, so converter releases don't bump every
  rule's version. With `-O output_dir` pointed at a pack's `rules/` directory
  it writes `<name>/<name>.yaml`, merges `revisions.yaml` (content hashes and versions, edited as
  text) and writes an `appIndex.rules.yaml` fragment.
- Profile `entity` key. Each query selects it as `sigma_entity`, and the default alert summary is
  `<title> on {sigma_entity}`. All built-in profiles define one.
- Summary overrides: the `lakewatch:` rule attribute and `-O overrides=<file>` set `summary`,
  `context` and `select` (extra output columns) per rule. The overrides file may be scoped by
  profile, and settings merge per key.
- The tools `scripts/scaffold_profile.py`, `scripts/describe_to_schema.py` and
  `scripts/gen_lakewatch_v2_schemas.py`.
- The Lakewatch v2 rule format (#129), aligned with the current v2 rule contract (#140):
  - Unity Catalog governed documents, with the `catalog_name` and `schema_name` options;
  - `IN_TIMERANGE(time)` filtering;
  - the `warehouse_id`, `extend_lookback` and `enabled` options;
  - `runbook` and provenance `annotations`.
- OCSF array and free-form fields are rendered with `exists()` and the JSON path syntax (#128).

### Changed

- ASCII string literals are lowercased by the converter (`lower(F) = 'v'` instead of `lower(F) = lower('V')`);
  non-ASCII literals keep `lower()`. Subclasses that override `contains_expression`,
  `startswith_expression` or `endswith_expression` now receive the already case-folded value (`{value}`
  is no longer wrapped in `lower()` by the templates).
- **Documentation:** the README now covers installation, a Lakewatch quick start, the main options
  and deployment. The details moved to `docs/`: `lakewatch-output.md`, `discovery-and-reports.md`,
  `built-in-profiles.md`, `writing-profiles.md`, `deploying.md` and `ocsf.md`.
- **Profiles use the new features:** `akamai_waf` and `aws_waf_web_acl` map `cs-uri-query` through `join`
  (path and query joined with `?`), converting 60 and 51 of the 86 SigmaHQ `webserver` rules. A rule with
  `cs-uri-query: null` (one corpus rule, CVE-2026-63030) fails to convert on these two profiles, because a
  joined field is never NULL. `aws_waf_web_acl` maps `cs-user-agent`, `cs-referer` and `cs-host` to the
  `httpRequest.headers` entries (`entries`, case-insensitive). `gcp_audit_log` matches the
  `authorizationInfo` array any-element, and `google_workspace_reports` maps `setting_name` and `new_value` to the
  `parameters` entries (`value` or `boolValue`).

### Fixed

- OCSF class uids of the application classes (#128).

## [0.1.7] - 2026-10-19

### Changed

- The `|cidr` modifier uses the built-in Databricks IP functions `ip_cidr_contains` and
  `try_ip_as_binary`, which need Databricks Runtime 18.2+ (#127).
- Updated pySigma to 1.5.1.

### Added

- Support for the `|exists` modifier (#120).

### Fixed

- SQL escaping of regular expressions and matching of wildcards (#120).

## [0.1.6] - 2026-10-08

### Added

- Experimental Lakewatch output format (v1 rules) with OCSF gold-table resolution (#109).
- Explicit registration of the processing pipelines.

### Changed

- Updated pySigma to 1.5.

### Fixed

- The release workflow.

## [0.1.5] - 2026-01-04

The first release published to PyPI.

### Added

- The `default`, `dbsql` and `detection_yaml` output formats, and the `snake_case` processing
  pipeline.
- Support for unbound keyword rules (#37).
- Field-to-field comparisons (`fieldref`) (#35).
- ORs of string matches on the same field are optimized into one regular expression (#36).

### Changed

- Support for pySigma 1.0 and sigma-cli 2.0.

### Fixed

- Rules without a `status` (#35).

[Unreleased]: https://github.com/alexott/pySigma-backend-databricks/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/alexott/pySigma-backend-databricks/compare/v0.1.7...v0.2.0
[0.1.7]: https://github.com/alexott/pySigma-backend-databricks/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/alexott/pySigma-backend-databricks/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/alexott/pySigma-backend-databricks/releases/tag/v0.1.5
