# ChronoForensics — WP4.3.3: Android Call Log Database Parser

- **Package Version:** `0.1.0`
- **Parser Identifier:** `android_call_log` (`0.1.0`)
- **Python Target:** `3.10.10` (`>=3.10,<3.11`)
- **SQLite Library Observed:** `3.39.4`
- **Implementation Status:** Implemented and verified against synthetic fixtures (`104 passed`).

---

## 1. Objective and Scope

WP4.3.3 implements a read-only Android Call Log SQLite database parser in [`src/chronoforensics/parsers/android/call_log.py`](../../src/chronoforensics/parsers/android/call_log.py), exported via [`chronoforensics.parsers.android`](../../src/chronoforensics/parsers/android/__init__.py) and [`chronoforensics.parsers`](../../src/chronoforensics/parsers/__init__.py).

It integrates directly with WP4.1 shared data contracts (`TimestampRecord`, `TimelineEntry`, `Event`, `event_id`, `timeline_entry_id`, `EvidenceIntegrityStatus`, `StorageOrigin`, `ZeroTimestampPolicy`, `SubMicrosecondPolicy`) and WP4.2 evidence preservation (`SqliteViewPreparation`, `EvidenceRegistry`, `OperationAuditRecord`, `build_integrity_record`).

**Explicit Scope Boundary:** WP4.3.3 is an evidence-extraction component for the Android Call Log (`calls` table). It does **not** perform human-activity attribution, cross-source correlation, device clock correction, contradiction detection, timeline reconstruction, WAL frame-level commit reconstruction, or remote/contact/geolocation lookups.

---

## 2. Supported Input and Evidence Preparation

`parse_android_call_log_view()` accepts **only** a prepared WP4.2 `SqliteViewPreparation` (`main_baseline` or `wal_aware`) created from acquired, hash-verified working copies (a conventional Android database filename is `calllog.db`, though paths, package ownership, and storage locations vary across Android builds and are treated as examples rather than requirements):

- Passing raw `str` or `Path` paths raises `TypeError`.
- `build_integrity_record()` validates `view.main_db_path` against `view.source_main_sha256` before opening SQLite, rejecting symlinks, non-regular files, missing files, digest mismatches (`FAILED`), and unstable metadata (`UNVERIFIED`).
- When an optional `EvidenceRegistry` is supplied, `VERIFIED` integrity states and registered SHA-256 digests are enforced across the main database and any `wal_aware` sidecars (`source_wal_artifact_id`, `source_shm_artifact_id`).
- Selected `main_baseline` (`excludes_sidecars=True`) and `wal_aware` (`excludes_sidecars=False`) views are preserved strictly without silent view switching.

---

## 3. Schema Inspection

`inspect_call_log_schema()` executes `PRAGMA database_list`, queries `sqlite_master` (`type IN ('table', 'view')`), inspects `PRAGMA table_info("calls")`, and reads `PRAGMA foreign_key_list("calls")`:

- Discovered objects are recorded in `discovered_tables`.
- Exact base table `calls` is required; missing `calls`, `calls` defined as a `VIEW`, or case-variant ambiguity returns `OperationOutcome.FAILED`.
- Declared SQLite foreign keys on `calls` are inspected dynamically without inventing unverified foreign-key relationships; orphan references on declared FKs emit `relationship_warnings` while keeping every row intact.
- A canonical SHA-256 `schema_digest` is computed from the `calls` column definitions and declared foreign keys.

---

## 4. Required and Optional Columns

- **Minimum Required Columns:** `_id`, `date`, `type`. Missing any of these fails schema validation (`OperationOutcome.FAILED`).
- **Important Optional Columns (Warn if Absent):** `number`, `duration`. Their absence is recorded via `number_column_present=False` and `duration_column_present=False` (with `duration.status="COLUMN_ABSENT"`) and emits schema warnings without failing parsing (`OperationOutcome.SUCCESS`).
- **Supported Optional Columns:** `presentation`, `subscription_id`, `phone_account_component_name`, `phone_account_id`, `features`, `geocoded_location`, `countryiso`, `name`, `numbertype`, `numberlabel`, `new`, `is_read`, `is_voicemail`, `via_number`, `transcription`, `block_reason`, `call_screening_app_name`, `call_screening_component_name`, `post_dial_digits`, `add_for_all_users`, `missed_reason`, `priority`, `subject`, `last_modified`, `composer_photo_uri`, `location`.
- **Unknown / Future / OEM Columns:** Preserved deterministically per row in sorted `raw_columns` and `extra_raw_columns` without assigning speculative semantics.

---

## 5. Timestamp Interpretation

- **Call Log `date` is interpreted as Unix epoch milliseconds** (`TimestampUnit.MILLISECONDS`, `TimestampEpoch.UNIX_1970`) via WP4.1 `interpret_timestamp()` using exact isolated `Decimal` arithmetic.
- Original raw values are preserved in `TimestampRecord.raw_value` separately from `normalized_utc`.
- **No device-clock correction is performed**, and device timezones are not inferred or applied.
- Distinct handling is enforced for:
  - `NULL` (`TimestampInterpretationStatus.NULL`, `normalized_utc=None`, row warning)
  - Numeric zero `0` (obeys `date_zero_policy`, defaulting to `ZeroTimestampPolicy.UNINTERPRETED`; `ZERO_SENTINEL` only when explicitly configured—never silently mapped to Unix epoch)
  - Negative pre-1970 values (normalized relative to `1970-01-01T00:00:00Z` when representable, with pre-1970 warning)
  - Malformed strings, overflow integers, and sub-microsecond inputs (preserved raw as `UNINTERPRETED` with row error `PARTIALLY_PARSED`)
  - Unsupported scalar types such as `BLOB` or `bool` (row rejected via `CallLogRowRejection`)
- **`last_modified` is not the occurrence timestamp:** When present, `calls.last_modified` is parsed independently into `last_modified_timestamp` (`last_modified_zero_policy`), is never combined with `date`, and is never assumed to have identical semantics across Android releases or OEMs.

---

## 6. Duration Interpretation

- **Duration (`calls.duration`) is measured in seconds, not an epoch timestamp.**
- Represented exclusively by `CallLogDurationValue` (`unit=TimestampUnit.SECONDS`) and **never** passed through `interpret_timestamp()` or converted into an absolute event time.
- Distinguishes `VALID_DURATION` (positive integer seconds), `ZERO_DURATION` (`0`), `NULL`, `NEGATIVE_DURATION` (raw preserved with warning, `seconds=None`), `UNINTERPRETED` (non-integer malformed value with row error), and `COLUMN_ABSENT`.
- **Evidentiary limits:** A stored duration value does **not** independently prove that a human conversation occurred, that a person answered or spoke, that the call was audible, that the dialler remained in the foreground, or that displayed duration universally equals human conversation time.

---

## 7. Call Type and Presentation Handling

- Raw `calls.type` integers are preserved verbatim in `AndroidCallLogRecord.raw_type`, with optional decoded labels (`ANDROID_CALL_TYPE_LABELS`: `1: INCOMING_TYPE`, `2: OUTGOING_TYPE`, `3: MISSED_TYPE`, `4: VOICEMAIL_TYPE`, `5: REJECTED_TYPE`, `6: BLOCKED_TYPE`, `7: ANSWERED_EXTERNALLY_TYPE`).
- Unknown integers are preserved with `type_label=None` and a row warning, without mapping unfamiliar values to known categories or rejecting the row. `NULL` or non-integer `type` values produce a `CallLogRowRejection`.
- `calls.presentation` follows the same conservative handling (`ANDROID_CALL_PRESENTATION_LABELS`: `1: PRESENTATION_ALLOWED` .. `5: PRESENTATION_UNAVAILABLE`), preserving unknown integers with `presentation_label=None` and a warning.
- Stored `type`, `presentation`, `number`, and `name` values do **not** establish that a number was displayed, dialled by a human, or verified as the caller's true identity.

---

## 8. Additional Metadata and Redaction

- Preserves SIM/subscription metadata (`subscription_id`, accepting int or text), phone account fields, country/geocoded location, contact metadata (`name`, `numbertype`, `numberlabel`), read/new/voicemail flags, screening/block/missed-call metadata, features, priority, subject, Unicode transcription, post-dial digits, `composer_photo_uri`, `location`, and any unknown raw columns.
- Performs no contact resolution, phone-number lookups, geolocation lookups, remote requests, or external file access.
- Sensitive values (phone numbers, contact names, transcriptions, subjects, geocoded locations, composer photo URIs) are redacted from operational warnings, errors, `CallLogRowRejection`, `OperationAuditRecord`, and materialized `TimelineEntry`/`Event` attributes.

---

## 9. Row Validation and Outcomes

- **`SUCCESS`:** Verified view, valid `calls` schema (missing optional columns warn only), all discovered rows `PARSED` (including empty valid `calls` table with `0` rows).
- **`PARTIAL`:** Some valid rows alongside one or more `PARTIALLY_PARSED` rows (e.g., malformed string timestamp/duration/presentation, overflow timestamp) or `REJECTED` rows (e.g., `NULL`/non-int/duplicate `_id`, `NULL`/non-int `type`, `BLOB` in `date`). Malformed rows are never silently discarded.
- **`FAILED`:** Missing or ambiguous `calls` table, missing required columns, SQLite failure, view digest mismatch, or all discovered rows rejected.
- **`UNVERIFIED`:** View metadata changed during verification/parsing or registry reports `EvidenceIntegrityStatus.UNVERIFIED`.

---

## 10. Provenance and Deterministic IDs

- Every `AndroidCallLogRecord` binds a frozen `CallLogProvenance` (`source_artifact_id`, `source_db_sha256`, `evidence_view_kind`, `excludes_sidecars`, `source_wal_artifact_id`, `source_shm_artifact_id`, `table_name="calls"`, `row_primary_key`, `row_locator`, `parser_name`, `parser_version`, `schema_digest`, honest `storage_origin`—`SQLITE_MAIN` when `excludes_sidecars` or no WAL is present, `UNKNOWN` on WAL-aware views).
- Deterministic SHA-256 identifiers (`ev_<sha256>`, `te_<sha256>`) are derived via WP4.1 `event_id()` and `timeline_entry_id()` over canonical payloads containing parser identity, view/artifact provenance, `schema_digest`, `row_locator`, and sorted `raw_columns`.
- Records are emitted ordered deterministically by `_id` ascending (key ordering, not chronological proof).

---

## 11. Audit Integration

`parse_android_call_log_view()` emits a deterministic WP4.2 `OperationAuditRecord` (`op_<sha256>`, `operation_type="parse_android_call_log"`) recording input artifact IDs, UTC timestamps, `tool_version`, `python_version`, `sqlite_version`, `verification_outcome`, `errors`, `limitations`, `discovered_tables`, `schema_digest`, `storage_origin`, and row counters. Prohibited fields (`authenticity_score`, `confidence_score`, `tampering_probability`, `human_operator_id`) and sensitive row values never appear.

---

## 12. Evidence Preservation

1. Pre-parse `FileMetadataSnapshot`s and SHA-256 verification are captured on the prepared view.
2. Only authorized view files are copied into an isolated `tempfile.TemporaryDirectory`, with copied SHA-256 digests re-verified.
3. SQLite opens **only** the disposable copy via `file:<disp_db>?mode=ro` with `uri=True` (never `immutable=1`, and never issuing writes or checkpoints).
4. Post-parse `FileMetadataSnapshot`s confirm prepared view files remained untouched.

---

## 13. Test Fixtures and Actual Results

Verified exclusively on synthetic temporary SQLite databases in [`tests/parsers/android/test_call_log.py`](../../tests/parsers/android/test_call_log.py) covering Fixtures A through J:

- **Focused Call Log suite (`.\.venv\Scripts\python.exe -m pytest tests/parsers/android/test_call_log.py -v`):** **`10 passed`** (`0` failed, `0` skipped).
- **Full repository suite (`.\.venv\Scripts\python.exe -m pytest -q`):** **`104 passed`** (`0` failed, `0` skipped — `1` bootstrap + `47` WP4.1 contracts + `21` WP4.2 core + `13` WP4.3.1 SMS + `12` WP4.3.2 Chrome History + `10` WP4.3.3 Call Log).

---

## 14. Android Version, OEM, and Forensic Limitations

- **Synthetic tests do not prove universal Android/OEM compatibility.** Call Log schemas, column types (`subscription_id`, `location`, OEM custom fields), `type`/`presentation` enums, and `last_modified` population vary across Android OS releases and OEM builds.
- **Call-log entries do not independently establish human action or conversation.** A record does not prove a human initiated or answered a call, spoke, held the device, or viewed the dialler, nor does a stored contact name verify caller identity.
- **Missing records do not establish that an event did not occur.**
- **No device-clock correction is performed.**
- WAL-aware SQLite queries merge main DB pages and committed WAL frames locally without row-level frame origin attribution (`StorageOrigin.UNKNOWN`).

---

## 15. `calllog_shadow` and DE-to-CE Migration Limitations

- WP4.3.3 does **not** assume `calllog_shadow` exists, does not assume its schema matches `calls`, does not infer DE-to-CE migration or deletion from its absence, and does not merge shadow records into primary `calls` records.
- If `calllog_shadow` is observed in `sqlite_master`, `CallLogSchemaSummary.shadow_table_observed` is set `True` and an explicit warning is emitted.
- Complete coverage across device-encrypted (DE) and credential-encrypted (CE) storage is explicitly not claimed.

---

## 16. Explicitly Deferred Work

- Remaining Android artefact parsers (Notification History, UsageStats, BatteryStats).
- `calllog_shadow` / DE-to-CE migration reconstruction (pending validated implementation evidence).
- Independent WAL transaction/frame reconstruction.
- Device clock modelling, timeline/event-graph construction, cross-source correlation, contradiction detection, and competing hypotheses.
