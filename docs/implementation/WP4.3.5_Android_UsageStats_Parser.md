# ChronoForensics — WP4.3.5: Android UsageStats and UsageEvents Inspection

- **Package Version:** `0.1.0`
- **Parser Identifier:** `android_usage_stats` (`0.1.0`)
- **Python Target:** `3.10.10` (`>=3.10,<3.11`)
- **SQLite Library Observed:** `3.39.4`
- **Implementation Status:** Explicitly limited, schema-gated implementation (verified after final edit; see §14).

---

## 1. Objectives and Scope

WP4.3.5 implements read-only, integrity-preserving inspection for Android UsageStats artefacts in [`src/chronoforensics/parsers/android/usage_stats.py`](../../src/chronoforensics/parsers/android/usage_stats.py), exported via [`chronoforensics.parsers.android`](../../src/chronoforensics/parsers/android/__init__.py) and [`chronoforensics.parsers`](../../src/chronoforensics/parsers/__init__.py).

It integrates directly with WP4.1 shared contracts (`Artifact`, `MarkerObservationStatus`, `EvidenceIntegrityStatus`, `StorageOrigin`, `TimestampInterpretationStatus`, `TimestampUnit`, `TimestampEpoch`) and WP4.2 preservation/audit APIs (`build_integrity_record`, `EvidenceRegistry`, `OperationAuditRecord`, `OperationOutcome`).

**Explicit Scope Boundary:** Because the repository's WP2 Android Evidence Validation documentation is unavailable, WP4.3.5 implements safe format identification, integrity preservation, per-user isolation, and `USER_UNLOCKED` / BFU-AFU semantic guardrails without decoding guessed XML/protobuf schemas or fabricating UsageStats/UsageEvents records. WP4.3.6 and subsequent milestones are not started.

---

## 2. Aggregate UsageStats Versus UsageEvents Distinction

- **Component A — Aggregate UsageStats (`UsageStatsAggregateInspection`):** Represents summary/accumulated usage containers via `inspect_android_usage_stats_aggregate_file()`, kept strictly separate from event-level evidence. Aggregate foreground totals never establish continuous foreground activity, screen viewing, or human operator identity.
- **Component B — UsageEvents (`UsageEventsInspection`):** Represents event-stream containers via `inspect_android_usage_events_file()`, explicitly carrying `UserUnlockedMarkerAssessment` and separate `operation_type="inspect_android_usage_events"` audit provenance.
- `inspect_android_usage_stats_directory()` inspects files in a single-user directory without recursing across interval/profile subdirectories and keeps `aggregate_inspections` and `event_inspections` separate.

---

## 3. Validated Android Versions and Source Formats

- **Available in Repository Documentation:** High-level concepts in `Chronoforensics Technical Research.docx`, WP4.1 `MarkerObservationStatus` (`OBSERVED`, `ABSENT_UNOBSERVED`, `UNKNOWN` for CRIT-06), and the inspected-context internal constant `USER_UNLOCKED = 28`.
- **Unavailable in Repository Documentation:** Validated on-disk XML/protobuf `IntervalStats` schemas, per-API-level field layouts, exact storage paths across Android OS releases/OEM builds, and validated event-code tables (e.g., activity lifecycle, screen interactive, keyguard, shutdown, startup integers).
- **Strict Format Gate:** Under WP4.3.5 §3, no decoder is built from guessed XML tags, guessed protobuf field numbers, or unverified API-to-disk assumptions.

---

## 4. Storage Structure and Format Identification

`_inspect_common_usage_file()` reads verified regular files strictly in binary `'rb'` mode (bounded to 16 MiB for structural scanning) and classifies formats conservatively:
- `EMPTY_FILE` (0 bytes -> `OperationOutcome.UNVERIFIED`)
- `MISSING_FILE` (`ABSENT_UNOBSERVED` -> `OperationOutcome.FAILED`)
- `UNSUPPORTED_FORMAT` (SQLite, ZIP, PDF, ELF, JSON headers -> `OperationOutcome.FAILED`)
- `XML_WELL_FORMED_SCHEMA_UNAVAILABLE` (DTD/ENTITY-safe `ElementTree` structural summary -> `OperationOutcome.UNVERIFIED`, `aggregate_records=()`, `usage_events=()`)
- `PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE` (binary wire-tag framing summary `(field_number, wire_type)` without field-name guesses -> `OperationOutcome.UNVERIFIED`, `aggregate_records=()`, `usage_events=()`)
- `TRUNCATED_OR_MALFORMED_CONTENT` (malformed XML, XML `<!DOCTYPE`/`<!ENTITY`, or truncated/invalid protobuf wire framing -> `OperationOutcome.FAILED`)

---

## 5. Supported Fields and Event Mappings

- `INSPECTED_INTERNAL_USER_UNLOCKED_EVENT_TYPE = 28` is documented as an inspected-context internal marker only (`is_verified_mapping=False` for universal cross-version decoding).
- `preserve_raw_usage_event_code()` preserves any integer verbatim without inventing undocumented labels for activity lifecycle, screen, keyguard, shutdown, startup, or OEM-specific codes.

---

## 6. Timestamp Semantics

- Because on-disk UsageStats/UsageEvents timestamp field names, units, and epochs are not established in repository WP2 evidence, all inspections record `timestamp_interpretation_status=TimestampInterpretationStatus.UNINTERPRETED`, `timestamp_unit=TimestampUnit.UNKNOWN`, and `timestamp_epoch=TimestampEpoch.UNKNOWN`.
- No numeric field is guessed as Unix milliseconds, and no device-clock correction is performed.

---

## 7. Lifecycle Event Limitations

- Individual activity lifecycle records (when later decoded under validated schemas) cannot be merged automatically into continuous foreground intervals.
- Multi-window and picture-in-picture configurations do not behave as a single foreground application, and isolated lifecycle events never prove human screen viewing or physical interaction.

---

## 8. Screen and Keyguard Limitations

- Screen-interactive states (e.g., `PowerManager.isInteractive()` equivalents) do not prove human interaction or device unlock.
- Keyguard shown/hidden states do not identify which human used the device.

---

## 9. Shutdown and Startup Semantics

- Shutdown and startup markers represent framework persistence/recording events rather than exact physical power-loss or boot-completion instants.
- Missing shutdown/startup records never establish that no reboot occurred.

---

## 10. `USER_UNLOCKED` and BFU/AFU Limitations

Enforced in code via `UserUnlockedMarkerAssessment` and `evaluate_user_unlocked_observation()`:
- Missing `USER_UNLOCKED` -> `MarkerObservationStatus.ABSENT_UNOBSERVED` (`bfu_established=False`, `afu_established=False`, `locked_state_established=False`, `deletion_or_tampering_established=False`).
- Unrelated application events never infer AFU or device unlock.
- Observed `USER_UNLOCKED = 28` retains `human_identity_established=False` and `semantic_status="UNVERIFIED_VERSION_SEMANTICS"`.

---

## 11. Retention and Flush Behaviour

- Periodic persistence/flush intervals (such as a 20-minute flush in specific implementations), daily file caps, and retention/pruning durations are version- and OEM-dependent and are never hardcoded as universal Android behaviour.
- Missing daily files or missing UsageEvents never establish application inactivity, feature disablement, or tampering.

---

## 12. Clock-Jump and Pruning Limitations

- Clock-change effects on time-bucketed storage and pruning remain unmodeled in WP4.3.5 and belong to later clock-analysis and correlation work packages.

---

## 13. Provenance and Integrity Safeguards

- Validates regular-file safety (rejecting symlinks), SHA-256 digests, `EvidenceRegistry` states, and pre/post `FileMetadataSnapshot` stability.
- Original evidence files are never modified; raw host filesystem paths never appear in public JSON/audit outputs; prohibited forensic fields (`authenticity_score`, `confidence_score`, `tampering_probability`, `human_operator_id`) are absent; user/profile boundaries (`user_id`) are enforced strictly.

---

## 14. Synthetic Test Coverage

Verified exclusively on synthetic format-identification and semantic-guardrail fixtures in [`tests/parsers/android/test_usage_stats.py`](../../tests/parsers/android/test_usage_stats.py) (explicitly **not** claimed as Android-compatible `IntervalStats` schemas or physical-device validation):

- **Focused UsageStats suite (`.\.venv\Scripts\python.exe -m pytest tests/parsers/android/test_usage_stats.py -v`):** **`4 passed`** (`0` failed, `0` skipped).
- **Full repository suite (`.\.venv\Scripts\python.exe -m pytest -q`):** **`117 passed`** (`0` failed, `0` skipped).

---

## 15. Known Limitations

- Unavailable WP2 on-disk XML/protobuf schemas and per-version event integer tables.
- Unvalidated OEM/Android-version persistence, flush, and pruning variations.
- No physical Android-device validation performed.

---

## 16. Deferred Experiments

- Physical/emulator acquisition and validation of Android UsageStats XML and protobuf (`IntervalStatsProto`) schemas across target API levels.
- Experimental verification of flush intervals, retention/pruning boundaries, clock-jump side effects, and `USER_UNLOCKED = 28` persistence behaviour.
- Future BatteryStats parser (`WP4.3.6+`), clock-jump engine, timeline/event-graph reconstruction, and cross-source correlation.

---

## 17. Commit References

- **Baseline Commit:** `2a76a1c6d6732054e969539ed9abacd84fcb5216` (`WP4.3.4: implement Android notification artefact parser`)
- **WP4.3.5 Commit:** Committed on `main` as `WP4.3.5: implement Android UsageStats parser` (see repository `git log`).
