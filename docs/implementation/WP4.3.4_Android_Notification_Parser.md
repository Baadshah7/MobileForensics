# ChronoForensics — WP4.3.4: Android Notification Artefact Parsers

- **Package Version:** `0.1.0`
- **Python Target:** `3.10.10` (`>=3.10,<3.11`)
- **SQLite Library Observed:** `3.39.4`
- **Implementation Status:** Explicitly limited, research-grounded implementation (`113 passed`).

---

## 1. Scope and Objectives

WP4.3.4 implements two strictly separated read-only Android notification artefact components:

1. **Component A — Notification SQLiteLog (`notification_log.db`):** [`src/chronoforensics/parsers/android/notification_log.py`](../../src/chronoforensics/parsers/android/notification_log.py) (`parse_android_notification_log_view()`, `inspect_notification_log_schema()`, `decode_inspected_notification_log_event()`).
2. **Component B — Android Notification History (Protobuf/AtomicFiles):** [`src/chronoforensics/parsers/android/notification_history.py`](../../src/chronoforensics/parsers/android/notification_history.py) (`inspect_android_notification_history_file()`, `inspect_android_notification_history_directory()`).

Both modules are exported through [`chronoforensics.parsers.android`](../../src/chronoforensics/parsers/android/__init__.py) and [`chronoforensics.parsers`](../../src/chronoforensics/parsers/__init__.py) and reuse WP4.1 shared contracts and WP4.2 acquisition/integrity/audit infrastructure without modification.

**Explicit Scope Boundary:** WP4.3.4 does **not** merge Notification SQLiteLog and Notification History, does **not** guess unvalidated SQLite column names or protobuf schemas, does **not** perform device clock correction or cross-source correlation, and does **not** begin WP4.3.5.

---

## 2. Architecture and Component Separation

- **Separate Modules & Models:** `notification_log.py` operates strictly on WP4.2 `SqliteViewPreparation` objects (`main_baseline` and `wal_aware`), whereas `notification_history.py` operates strictly on binary filesystem files/directories (`StorageOrigin.FILESYSTEM_ARTIFACT`) and never treats Notification History as SQLite.
- **Separate Provenance & Audit Trails:** Each source emits distinct `OperationAuditRecord` types (`parse_android_notification_log` vs `inspect_android_notification_history` / `inspect_android_notification_history_batch`), preserving separate artifact IDs, SHA-256 digests, and `user_id` profile boundaries.

---

## 3. Validated Source Schema and Version Assumptions

### Validated in Available Research / Prompt Specification
- **Notification SQLiteLog:** Conventional database name `notification_log.db` (non-mandatory example), conventional table `log`, and inspected AOSP event integers (`1: POST`, `2: CLICK`, `3: REMOVE`, `4: DISMISS`).
- **Notification History:** Protobuf-based files persisted via AtomicFiles under version-dependent paths such as `/data/system_ce/<user_id>/notification_history/history/`; optional feature (disabled by default with 24-hour retention in an inspected AOSP revision, not hardcoded as universal).

### Unavailable in Repository Documentation (Missing WP2 Evidence)
- `Chronoforensics Technical Research.docx` (§2.4) provides only high-level concepts, and WP2 Android Evidence Validation v1.0.1 is unavailable in the repository.
- Consequently, **validated mandatory column names, timestamp column name/unit/epoch for `notification_log.db` (`log`), and the protobuf message/field schema for Notification History are unavailable**.
- Rather than inventing unverified columns or protobuf field numbers, both components halt semantic decoding at the evidence boundary and emit `OperationOutcome.UNVERIFIED` (or `FAILED` on structural/integrity errors).

---

## 4. Event Mappings and Evidence Limitations

`INSPECTED_AOSP_NOTIFICATION_EVENT_LABELS` (`1: POST`, `2: CLICK`, `3: REMOVE`, `4: DISMISS`) is exposed via `decode_inspected_notification_log_event()`, preserving unknown integers with `decoded_label=None`.

- **POST** does not prove the notification was displayed to or seen by a human.
- **CLICK** does not establish that an inline action or `RemoteInput` callback occurred.
- **REMOVE** may represent programmatic cancellation rather than user dismissal.
- **DISMISS** must only be interpreted under validated, version-specific implementation semantics.
- Missing SQLiteLog or Notification History entries never establish that a notification never existed or that the feature was disabled.

---

## 5. Timestamp Semantics

- Because `notification_log.db` (`log`) timestamp column names, units, and epochs are not validated in available WP2 documentation, WP4.3.4 retains all raw column values verbatim in `AndroidNotificationLogRecord.raw_columns` and records `timestamp_interpretation_status=TimestampInterpretationStatus.UNINTERPRETED`, `timestamp_unit=TimestampUnit.UNKNOWN`, and `timestamp_epoch=TimestampEpoch.UNKNOWN` rather than guessing units/epochs or substituting current time.
- No device clock correction is performed.

---

## 6. Provenance and Integrity Handling

- **SQLiteLog:** Accepts only `SqliteViewPreparation`, verifies `EvidenceRegistry` and `build_integrity_record()` digests/stability, stages disposable copies inside `tempfile.TemporaryDirectory`, opens SQLite strictly with `?mode=ro` (`uri=True`, never `immutable=1`), verifies post-parse `FileMetadataSnapshot` stability, assigns `StorageOrigin.SQLITE_MAIN` on `main_baseline` and `StorageOrigin.UNKNOWN` on `wal_aware` views, and generates deterministic SHA-256 `ev_...` identifiers.
- **Notification History:** Verifies regular-file safety, SHA-256 digests, `EvidenceRegistry` states, and pre/post `FileMetadataSnapshot` stability while reading strictly in binary `'rb'` mode. Never modifies original files or leaks raw host paths or sensitive payload text into logs, warnings, errors, or audit output.
- No prohibited fields (`authenticity_score`, `confidence_score`, `tampering_probability`, `human_operator_id`) exist anywhere in either component.

---

## 7. Notification History Format Identification and Decoder Status

- **Decoder Status:** **Not implemented (strictly gated by missing protobuf schema).** Zero speculative notification records are decoded (`decoded_records == ()`).
- **Format Identification Implemented:**
  - `EMPTY_FILE` (0-byte file -> `OperationOutcome.UNVERIFIED`)
  - `MISSING_FILE` (`ABSENT_UNOBSERVED` -> `OperationOutcome.FAILED`)
  - `UNSUPPORTED_FORMAT` (SQLite, XML, JSON, ZIP, PDF, ELF magic bytes -> `OperationOutcome.FAILED`)
  - `TRUNCATED_OR_MALFORMED_WIRE` (invalid varints, out-of-bounds `LEN` payloads, invalid wire types, unclosed `SGROUP` -> `OperationOutcome.FAILED`)
  - `PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE` (valid binary protobuf wire framing with observed `(field_number, wire_type)` counts only -> `OperationOutcome.UNVERIFIED`)

---

## 8. Unsupported / Unresolved Schema Requirements

Before implementing full semantic decoders for WP4.3.4, validated WP2 evidence is required for:
1. Exact `notification_log.db` (`log` table) column definitions, primary-key rules, event-code column, and timestamp unit/epoch across target Android releases/OEMs.
2. Protobuf `.proto` schema (`NotificationHistoryProto` / `HistoricalNotification`) field numbers, wire types, nested messages, timestamp unit/epoch, multi-update semantics, and AtomicFiles rollover behaviour.

---

## 9. Test Coverage and Actual Results

Verified exclusively on synthetic temporary fixtures (not physical Android devices):

- **Focused Notification SQLiteLog tests ([`tests/parsers/android/test_notification_log.py`](../../tests/parsers/android/test_notification_log.py)):** **`5 passed`** (`0` failed, `0` skipped).
- **Focused Notification History tests ([`tests/parsers/android/test_notification_history.py`](../../tests/parsers/android/test_notification_history.py)):** **`4 passed`** (`0` failed, `0` skipped).
- **Combined Notification suite (`.\.venv\Scripts\python.exe -m pytest tests/parsers/android/test_notification_log.py tests/parsers/android/test_notification_history.py -v`):** **`9 passed`**.
- **Full repository suite (`.\.venv\Scripts\python.exe -m pytest -q`):** **`113 passed`** (`0` failed, `0` skipped — `1` bootstrap + `47` WP4.1 contracts + `21` WP4.2 core + `13` WP4.3.1 SMS + `12` WP4.3.2 Chrome + `10` WP4.3.3 Call Log + `5` WP4.3.4 Notification SQLiteLog + `4` WP4.3.4 Notification History).

---

## 10. Known Limitations

- **Validated behaviour:** Read-only view verification, disposable SQLite staging, dynamic `log` schema & FK inspection, raw row/provenance preservation, protobuf binary wire-framing validation, file integrity preservation, and user/profile isolation.
- **Version-specific behaviour:** `log` table presence, `POST`/`CLICK`/`REMOVE`/`DISMISS` integers, `/data/system_ce/<user_id>/notification_history/history/` path, and default 24-hour retention are specific to inspected AOSP revisions.
- **Unverified / deferred behaviour:** `notification_log.db` column/timestamp semantics, Notification History protobuf message decoding, WAL commit-boundary frame attribution, physical Android device validation, and cross-source correlation.

---

## 11. Deferred Work

- Full WP4.3.4 semantic column & protobuf record decoding once validated WP2 schema/proto evidence is provided.
- Remaining WP4.3+ parsers (UsageStats, BatteryStats) and WP4.4+ clock-correction, timeline graph, and correlation modules.

---

## 12. Commit References

- **Baseline Commit:** `e26fea10f2605520e571ed0901dc985feed9f5f6` (`WP4.3.3: implement Android Call Log parser`)
- **WP4.3.4 Implementation Commit:** Recorded on `main` as `WP4.3.4: implement Android notification artefact parser` (see repository `git log`).
