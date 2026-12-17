# ChronoForensics — WP4.3.1: Android SMS Database Parser (`mmssms.db`)

- **Package Version:** `0.1.0`
- **Parser Identifier:** `android_mmssms_sms` (`0.1.0`)
- **Python Target:** `3.10.10` (`>=3.10,<3.11`)
- **SQLite Library Observed:** `3.39.4`
- **Implementation Status:** Implemented and verified against synthetic fixtures (`82 passed`).

---

## 1. Objective and Scope

WP4.3.1 implements the first Android artefact parser for ChronoForensics: a read-only parser for Android SMS Provider SQLite databases (`mmssms.db`) in [`src/chronoforensics/parsers/android/sms.py`](../../src/chronoforensics/parsers/android/sms.py), exported via [`chronoforensics.parsers.android`](../../src/chronoforensics/parsers/android/__init__.py) and [`chronoforensics.parsers`](../../src/chronoforensics/parsers/__init__.py).

It integrates directly with WP4.1 shared data contracts (`TimestampRecord`, `TimelineEntry`, `Event`, `event_id`, `timeline_entry_id`, `EvidenceIntegrityStatus`, `StorageOrigin`, `ZeroTimestampPolicy`) and WP4.2 evidence preservation (`SqliteViewPreparation`, `EvidenceRegistry`, `OperationAuditRecord`, `build_integrity_record`).

**Explicit Scope Boundary:** WP4.3.1 covers the Android `sms` table only. It does **not** parse MMS tables, Call Log, Chrome History, Notifications, UsageStats, or BatteryStats, does **not** reconstruct WAL frames independently, and does **not** perform clock correction or cross-source correlation.

---

## 2. Input Evidence Requirements

`parse_android_sms_view()` requires a prepared WP4.2 `SqliteViewPreparation` (`main_baseline` or `wal_aware`) created from acquired, hash-verified working copies:

- **Raw Path Rejection:** Passing raw `str` or `Path` objects raises `TypeError`; original evidence paths are never opened directly.
- **Regular File & Hash Verification:** Before opening SQLite, `build_integrity_record()` validates `view.main_db_path` against `view.source_main_sha256`, rejecting symlinks, non-regular files, missing files, digest mismatches (`FAILED`), and unstable metadata (`UNVERIFIED`).
- **Registry Cross-Check:** When an optional `EvidenceRegistry` is supplied, registered `Artifact` verification states (`VERIFIED` vs `UNVERIFIED`/`FAILED`) and sidecar SHA-256 digests (`source_wal_artifact_id`, `source_shm_artifact_id`) are enforced before inspection.
- **No Silent View Switching:** `main_baseline` (`excludes_sidecars=True`) and `wal_aware` (`excludes_sidecars=False`) views are preserved strictly as prepared.

---

## 3. Read-Only Handling

To prevent SQLite sidecar creation or mutation beside preserved evidence or view directories:

1. Pre-parse metadata snapshots (`capture_file_metadata()`) and SHA-256 verification are recorded for the prepared view files.
2. Only the files belonging to the selected `SqliteViewPreparation` are copied into an isolated `tempfile.TemporaryDirectory`, with copied SHA-256 digests re-verified.
3. SQLite opens **only** the disposable copy via `file:<disposable_db>?mode=ro` with `uri=True` (never `immutable=1`, and never issuing `VACUUM`, `REINDEX`, checkpoints, journal changes, or writes).
4. Post-parse metadata snapshots confirm preserved view files remained untouched.

---

## 4. Database Schema Discovery

`inspect_sms_schema()` executes `PRAGMA database_list`, queries `sqlite_master` (`type IN ('table', 'view')`), and inspects `PRAGMA table_info("sms")`:

- Discovered schema objects are recorded cleanly (`discovered_tables`).
- Only an exact base table named `sms` is accepted; missing `sms`, `sms` defined as a SQL `VIEW`, or ambiguous case-conflicting definitions are rejected (`OperationOutcome.FAILED`) without guessing or substituting unfamiliar tables.
- A canonical SHA-256 `schema_digest` is computed from all column definitions (`cid`, `name`, `declared_type`, `notnull`, `default_value`, `primary_key_index`).

---

## 5. Supported and Optional Columns

- **Minimum Required Columns:** `_id`, `date`, `type`. Missing any required column fails database validation (`OperationOutcome.FAILED`).
- **Important Columns (Warn if Absent):** `address`, `date_sent`. Their absence from the schema emits a warning and is explicitly recorded via `address_column_present=False` and `date_sent_column_present=False` (never silently fabricated).
- **Supported Optional Columns:** `thread_id`, `person`, `protocol`, `read`, `status`, `reply_path_present`, `subject`, `body`, `service_center`, `locked`, `error_code`, `creator`, `seen`, `subscription_id`, `phone_id`. Missing optional columns trigger schema warnings without failing parsing (`OperationOutcome.SUCCESS`).
- **Unknown Additional Columns:** Preserved deterministically per row in sorted `raw_columns` and `extra_raw_columns` pairs without assigning speculative semantics.

---

## 6. SMS Type Interpretation

Raw integer values in `sms.type` are always preserved in `SmsRecord.raw_type` alongside `SmsRecord.type_label` using standard `Telephony.TextBasedSmsColumns` constants (`0: ALL`, `1: INBOX`, `2: SENT`, `3: DRAFT`, `4: OUTBOX`, `5: FAILED`, `6: QUEUED`). Unsupported integers map to `"UNKNOWN_SMS_TYPE"` and attach a row-level warning retaining `type=<val>`.

Message bodies (`SmsRecord.body`) are preserved verbatim without trimming, Unicode normalization, or newline alteration, and are excluded from routine warnings, errors, `SmsRowRejection`, `OperationAuditRecord`, and materialized `TimelineEntry`/`Event` metadata.

---

## 7. `date` Versus `date_sent`

`sms.date` (`occurrence_timestamp: TimestampRecord`) and `sms.date_sent` (`sent_timestamp: TimestampRecord | None`) are preserved and normalized independently using WP4.1 `interpret_timestamp()` (`TimestampUnit.MILLISECONDS`, `TimestampEpoch.UNIX_1970`, isolated 64-digit `Decimal` arithmetic—no float conversion and no implicit device clock correction).

- `date_sent` is never assumed to universally represent SMSC network time across devices, carriers, or Android builds.
- `SmsRecord.to_timeline_entries()` emits distinct `TimelineEntry` objects anchored to `:date` and `:date_sent` when present.

---

## 8. Zero and NULL Handling

- **SQL `NULL`:** Produces `TimestampInterpretationStatus.NULL` (`normalized_utc=None`) without failing the row or database; a `NULL` `date` attaches a row warning.
- **Integer Zero (`0`):** Obeys `date_zero_policy` and `date_sent_zero_policy` (both default to `ZeroTimestampPolicy.UNINTERPRETED`, producing `TimestampInterpretationStatus.UNINTERPRETED` with `raw_value=0`, `normalized_utc=None`). Only when explicitly configured (e.g., `ZeroTimestampPolicy.SENTINEL`) does `0` become `ZERO_SENTINEL`. Zero is never silently mapped to Unix epoch.
- **Negative Timestamps:** Normalized relative to `1970-01-01T00:00:00Z` when representable, preserving `raw_value` and emitting a pre-1970 row warning.

---

## 9. Provenance Model

Each `SmsRecord` carries a frozen `SmsProvenance` linking directly to:
- `source_artifact_id` (`art_...`), `source_db_sha256`, `evidence_view_kind`, `view_main_db_path`, `excludes_sidecars`, `source_wal_artifact_id`, `source_shm_artifact_id`
- `table_name` (`"sms"`), `row_primary_key` (`_id`), `row_locator` (`sqlite:sms:_id=<id>`)
- `parser_name`, `parser_version`, `schema_digest`, optional `user_id`
- Honest `storage_origin`: `StorageOrigin.SQLITE_MAIN` when `excludes_sidecars=True` or no WAL is present, and `StorageOrigin.UNKNOWN` when a WAL-aware SQLite query merges main pages and committed WAL frames without per-row frame origin attribution.

---

## 10. Deterministic Identifiers

Identifiers reuse WP4.1 canonical SHA-256 builders (`contracts/identifiers.py`) with zero UUIDs, wall-clock values, or randomness:
- `SmsRecord.event_id`: `ev_<sha256>` via `event_id(...)`
- `SmsRecord.occurrence_timeline_entry_id`: `te_<sha256>` via `timeline_entry_id(..., timestamp_field="date")`
- `SmsRecord.sent_timeline_entry_id`: `te_<sha256>` via `timeline_entry_id(..., timestamp_field="date_sent")`

Canonical payloads incorporate parser identity, source artifact ID, view kind/sidecar IDs, `source_db_sha256`, `schema_digest`, row primary key/locator, and sorted `raw_columns`. Records are emitted deterministically ordered by `_id` ascending (explicitly documented as key ordering, not chronological proof).

---

## 11. Error and Partial-Result Handling

- **`SUCCESS`:** View verified, valid `sms` schema (optional missing columns emit warnings only), all rows cleanly `PARSED`.
- **`PARTIAL`:** Some rows valid while one or more rows are `PARTIALLY_PARSED` (e.g., unparseable string timestamp preserved as `UNINTERPRETED`, non-critical optional column type mismatch) or `REJECTED` (e.g., `NULL`/non-int `_id`, duplicate `_id`, `NULL`/non-int `type`, `BLOB` in `date`), recorded with `row_locator` and without dropping valid rows.
- **`FAILED`:** Missing/ambiguous `sms` table, missing required columns, SQLite open failure, view digest mismatch, or all discovered rows rejected.
- **`UNVERIFIED`:** View file unstable during verification or registry reports `EvidenceIntegrityStatus.UNVERIFIED`.

---

## 12. Audit Trail

`parse_android_sms_view()` emits a deterministic WP4.2 `OperationAuditRecord` (`op_<sha256>`, `operation_type="parse_android_sms"`) capturing `input_artifact_ids`, UTC start/completion times, `tool_version`, `python_version`, `sqlite_version`, `verification_outcome`, `errors`, `limitations`, row counters (`rows_discovered`, `rows_parsed`, `rows_partially_parsed`, `rows_rejected`), and `schema_digest`. No prohibited forensic fields (`authenticity_score`, `confidence_score`, `tampering_probability`, `human_operator_id`) or examiner identifiers exist anywhere in the output.

---

## 13. Synthetic Fixtures and Actual Test Results

Verified exclusively on synthetic temporary SQLite databases in [`tests/parsers/android/test_sms.py`](../../tests/parsers/android/test_sms.py) covering Fixtures A through J:

- Executed suite (`.\.venv\Scripts\python.exe -m pytest -v`):
  - **13 passed** in `tests/parsers/android/test_sms.py` (standard schema + unknown OEM column + `TimelineEntry`/`Event` mapping, missing optional/important columns, positive/zero/`NULL`/negative timestamps, unknown SMS type `99`, invalid schemas, malformed partial/rejected rows without body leaks, WAL dual-view preservation + tamper/unverified view rejection, determinism & hash-sensitive provenance, and empty table handling).
  - **82 passed total** across the full repository suite (`1` bootstrap + `47` WP4.1 contracts + `21` WP4.2 core + `13` WP4.3.1 SMS parser).

---

## 14. Android, OEM, and Version Limitations

- **Schema & Behavior Variation:** Android `mmssms.db` table schemas, column availability (`creator`, `subscription_id`, `phone_id`, OEM custom columns), and `date_sent` population rules vary across Android OS releases and OEM customizations. Synthetic tests do **not** establish universal device compatibility.
- **WAL Frame Attribution:** `wal_aware` SQLite queries reflect merged local SQLite read-only visibility and do not classify individual rows as `SQLITE_MAIN` vs `SQLITE_WAL_COMMITTED` vs uncommitted WAL tail.
- **Evidentiary Meaning:** An SMS database record indicates stored database state at inspection time; it does **not** establish physical human authorship, sending, receipt, or reading actions, nor does parser success prove historical database authenticity.

---

## 15. Explicitly Deferred Work

- Other Android artefact parsers (Call Log, Chrome History, Notification History, UsageStats, BatteryStats).
- Independent WAL frame/commit-boundary reconstruction.
- Clock jump modelling, timezone reconciliation, and timeline event-graph construction.
- Cross-source correlation rules, contradiction detection, competing hypotheses, and JSON Schema generation/validation.
