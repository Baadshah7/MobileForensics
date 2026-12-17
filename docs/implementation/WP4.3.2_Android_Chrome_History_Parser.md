# ChronoForensics — WP4.3.2: Android Chrome History Database Parser

- **Package Version:** `0.1.0`
- **Parser Identifier:** `android_chrome_history` (`0.1.0`)
- **Python Target:** `3.10.10` (`>=3.10,<3.11`)
- **SQLite Library Observed:** `3.39.4`
- **Implementation Status:** Implemented and verified against synthetic fixtures (`94 passed`).

---

## 1. Objective and Scope

WP4.3.2 implements the read-only Android Chrome `History` database parser in [`src/chronoforensics/parsers/android/chrome.py`](../../src/chronoforensics/parsers/android/chrome.py), exported via [`chronoforensics.parsers.android`](../../src/chronoforensics/parsers/android/__init__.py) and [`chronoforensics.parsers`](../../src/chronoforensics/parsers/__init__.py).

It extracts Chromium browsing tables (`urls`, `visits`, `downloads`, `downloads_url_chains`, `keyword_search_terms`, `visit_source`) into frozen, provenance-bound structures using WP4.1 shared data contracts (`TimestampRecord`, `TimelineEntry`, `Event`, `event_id`, `timeline_entry_id`, `EvidenceIntegrityStatus`, `StorageOrigin`, `ZeroTimestampPolicy`) and WP4.2 evidence-preservation APIs (`SqliteViewPreparation`, `EvidenceRegistry`, `OperationAuditRecord`, `build_integrity_record`).

**Explicit Scope Boundary:** WP4.3.2 performs read-only database extraction only. It does **not** perform timeline reconstruction, device clock correction, cross-source correlation, WAL frame-level commit reconstruction, or remote URL/file fetching.

---

## 2. Evidence Input Requirements

`parse_android_chrome_history_view()` requires a prepared WP4.2 `SqliteViewPreparation` (`main_baseline` or `wal_aware`) backed by verified working copies (a typical original Android path is `/data/user/0/com.android.chrome/app_chrome/Default/History`, though this path varies across profiles and distributions):

- Rejects raw `str`/`Path` inputs (`TypeError`).
- Verifies `view.main_db_path` against `view.source_main_sha256` using `build_integrity_record()` (rejecting symlinks, non-regular files, missing files, hash mismatches, and unstable metadata).
- Cross-checks optional `EvidenceRegistry` verification states (`VERIFIED` required) and sidecar SHA-256 digests (`source_wal_artifact_id`, `source_shm_artifact_id`).
- Preserves the selected `main_baseline` (`excludes_sidecars=True`) or `wal_aware` (`excludes_sidecars=False`) view without silent view substitution.

---

## 3. Read-Only Preservation Approach

1. Captures pre-parse metadata snapshots (`capture_file_metadata()`) and SHA-256 hashes of the prepared view files.
2. Copies only the view's authorized files into a `tempfile.TemporaryDirectory` and verifies copied digests.
3. Opens SQLite **only** on the disposable copy with `file:<disp_db>?mode=ro` and `uri=True` (never `immutable=1`, and never issuing writes, checkpoints, `VACUUM`, `REINDEX`, or journal-mode edits).
4. Verifies post-parse metadata snapshots to ensure preserved view files and sidecars remained completely unmodified.

---

## 4. Schema Discovery

`inspect_chrome_schema()` queries `PRAGMA database_list`, `sqlite_master`, and `PRAGMA table_info(...)`:

- **Required Tables:** `urls` (`id`, `url`) and `visits` (`id`, `url`, `visit_time`). Missing required tables, non-table views, or missing required columns on `urls`/`visits` yield `OperationOutcome.FAILED`.
- **Optional Tables:** `downloads` (`id`), `downloads_url_chains` (`id`, `chain_index`, `url`), `keyword_search_terms` (`keyword_id`, `url_id`, `term`), `visit_source` (`id`, `source`). Absence emits schema warnings without failing valid `urls`/`visits` extraction (`OperationOutcome.SUCCESS`). If an optional table is present without its own required columns, that optional table is disabled with an error (`OperationOutcome.PARTIAL`) while preserving `urls` and `visits`.
- **Unfamiliar Tables & Unknown Columns:** Recorded in `unfamiliar_tables` / `unknown_columns` and preserved verbatim in sorted `raw_columns` / `extra_raw_columns` without speculative semantic interpretation.
- Computes a canonical SHA-256 `schema_digest` over all inspected known table schemas.

---

## 5. URL Records

`ChromeUrlRecord` preserves `url_id`, raw unmodified `url` string, `title`, `visit_count`, `typed_count`, `last_visit_timestamp`, `hidden`, `favicon_id`, and all raw columns without fetching remote URLs or rewriting strings. Each URL record is kept distinct from individual visit records.

---

## 6. Visit Records

`ChromeVisitRecord` extracts `visit_id`, `url_id`, `visit_timestamp`, `visit_duration`, `from_visit`, `opener_visit`, `transition`, `segment_id`, `incremented_omnibox_typed_score`, `is_known_to_sync`, `consider_for_most_visited`, `originator_cache_guid`, `originator_visit_id`, `originator_from_visit`, `originator_opener_visit`, `publicly_routable`, `external_referrer_url`, `visited_link_id`, and `app_id` where present. Materialization helpers (`to_timeline_entries()`, `to_event()`) construct WP4.1 `TimelineEntry` (`te_...`) and `Event` (`ev_...`) records without copying sensitive URL text into attributes.

---

## 7. Transition Semantics

`decode_chrome_transition()` retains `raw_value` verbatim inside `ChromeTransitionInfo` while masking 32-bit `ui::PageTransition` components (`0xFF` core code `LINK`..`KEYWORD_GENERATED`, documented qualifier bits `0x00800000`..`0x80000000`, and `unknown_bits_mask` for unrecognized/high bits). Unknown core codes or unknown bits attach explicit warnings and require version-aware Chromium interpretation.

---

## 8. WebKit Epoch Conversion

WebKit epoch timestamps (`urls.last_visit_time`, `visits.visit_time`, `downloads.start_time`, `downloads.end_time`, `downloads.last_access_time`) are stored in microseconds since `1601-01-01T00:00:00Z` (offset `11,644,473,600` seconds / `11,644,473,600,000,000` microseconds from Unix epoch `1970-01-01T00:00:00Z`) and converted via WP4.1 `interpret_timestamp(..., unit=TimestampUnit.MICROSECONDS, epoch=TimestampEpoch.WEBKIT_1601)` using isolated 64-digit `Decimal` arithmetic:

- SQL `NULL` -> `TimestampInterpretationStatus.NULL`.
- Integer `0` -> obeys `zero_policy` (`UNINTERPRETED` by default; `ZERO_SENTINEL` only when explicitly specified — never silently treated as a valid `1601` or `1970` event).
- Negative values preserve `raw_value` with pre-1601 warnings; non-numeric strings or int64 range overflows preserve `raw_value` as `UNINTERPRETED` and mark the row `PARTIALLY_PARSED`.
- No device clock correction or timezone conversion is performed.

---

## 9. Duration Handling

`visits.visit_duration` is represented separately by `ChromeDurationValue` (`unit=TimestampUnit.MICROSECONDS`, `status` in `VALID_DURATION`, `NULL`, `ZERO_DURATION`, `NEGATIVE_DURATION`, `UNINTERPRETED`) and is never passed into `interpret_timestamp()`.

---

## 10. Download Records and URL Chains

When present, `downloads` and ordered `downloads_url_chains` (`ORDER BY id, chain_index`) are extracted into `ChromeDownloadRecord` and `ChromeDownloadUrlChainRecord`, preserving raw `state`, `danger_type`, `interrupt_reason`, `hash` bytes, paths, timestamps, and chain URLs without accessing referenced filesystem paths or fetching remote resources. When `downloads_url_chains` is missing, download records remain intact with a relationship warning.

---

## 11. Search-Term Extraction

When `keyword_search_terms` is present, `ChromeKeywordSearchTermRecord` extracts `keyword_id`, `url_id`, verbatim Unicode `term`, and `normalized_term` without claiming human entry or silently merging into `visits`.

---

## 12. Visit Source and Sync Metadata

When `visit_source` is present, `ChromeVisitSourceRecord` retains `visit_id` and unmodified `raw_source` integer without inventing unverified version-specific enum labels. Sync metadata (`is_known_to_sync`, `originator_*`, `visit_source`) is preserved raw.

---

## 13. Relational Integrity and Orphan Handling

`_check_relational_integrity()` validates cross-table IDs (`visits.url -> urls.id`, `visits.from_visit -> visits.id`, `visits.opener_visit -> visits.id`, `downloads_url_chains.id -> downloads.id`, `keyword_search_terms.url_id -> urls.id`, `visit_source.id -> visits.id`) and cycle detection in `from_visit`, emitting `relationship_warnings` while keeping every orphaned, self-referential, or cyclic row preserved.

---

## 14. Provenance and Deterministic Identity

Every row binds a frozen `ChromeProvenance` (`source_artifact_id`, `source_db_sha256`, `evidence_view_kind`, `table_name`, `row_primary_key`, `row_locator`, `schema_digest`, parser metadata, honest `storage_origin` — `SQLITE_MAIN` when `excludes_sidecars` or no WAL present, `UNKNOWN` on WAL-aware views) and deterministic WP4.1 SHA-256 identifiers (`event_id`, `timeline_entry_id`). Outputs are ordered deterministically by primary key without asserting chronological order.

---

## 15. Parser Statuses, Privacy, and Audit Trail

- `OperationOutcome` distinguishes `SUCCESS`, `PARTIAL` (any `PARTIALLY_PARSED`/`REJECTED` rows or disabled optional table), `FAILED` (required table/column incompatibility, corrupt DB, hash mismatch), and `UNVERIFIED` (unstable view metadata or `UNVERIFIED` Artifact).
- Raw URLs and search terms are excluded from errors, warnings, rejection summaries, and `OperationAuditRecord` (`op_<sha256>`). Prohibited fields (`authenticity_score`, `confidence_score`, `tampering_probability`, `human_operator_id`) are absent.

---

## 16. Synthetic Tests and Actual Results

Verified exclusively on temporary synthetic SQLite databases in [`tests/parsers/android/test_chrome.py`](../../tests/parsers/android/test_chrome.py) covering Fixtures A through N:

- **Focused Chrome History suite (`.\.venv\Scripts\python.exe -m pytest tests/parsers/android/test_chrome.py -v`):** **`12 passed`** (`0` failed, `0` skipped).
- **Full repository suite (`.\.venv\Scripts\python.exe -m pytest -q`):** **`94 passed`** (`0` failed, `0` skipped — `1` bootstrap + `47` WP4.1 contracts + `21` WP4.2 core + `13` WP4.3.1 SMS + `12` WP4.3.2 Chrome History).

---

## 17. Android, Chromium Version, and Forensic Limitations

- Chromium History schemas, columns, transition flags, and `visit_source` enums evolve across Chromium versions and Android builds; synthetic tests do **not** guarantee universal Chrome/OEM compatibility.
- **A URL row is not an individual visit.**
- **A visit row is not proof of a human action.**
- **`TYPED` is not proof of keyboard input.**
- **`LINK` is not proof of a human click.**
- **A download record does not prove a local file exists or is intact.**
- **A search-term row does not prove human authorship.**
- **Sync origin (`is_known_to_sync` / `visit_source`) does not establish local human activity.**
- **WebKit epoch conversion does not correct device-clock manipulation.**
- **Missing records or optional tables do not prove browsing did not occur.**
- WAL-aware query results merge main DB pages and committed WAL frames locally without row-level frame attribution (`StorageOrigin.UNKNOWN`).

---

## 18. Explicitly Deferred Work

- Remaining Android artefact parsers (Call Log, Notification History, UsageStats, BatteryStats).
- Independent WAL transaction/frame reconstruction.
- Device clock modelling, timeline/event-graph construction, cross-source correlation, contradiction detection, and competing hypotheses.
