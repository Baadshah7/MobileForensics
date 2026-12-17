# ChronoForensics — WP4.2: Evidence Integrity, Acquisition & SQLite Preservation

- **Package Version:** `0.1.0`
- **Python Target:** `3.10.10` (`>=3.10,<3.11`)
- **SQLite Library Observed:** `3.39.4`
- **Implementation Status:** Audited and accepted for WP4.2 (`69 passed`).

---

## 1. Objective and Scope

WP4.2 implements the read-only evidence integrity, working-copy acquisition, artifact registration, and isolated SQLite dual-view structural inspection foundation on top of the WP4.1 shared data contracts (`Artifact`, `AuditManifest`, `EvidenceIntegrityStatus`, `StorageOrigin`, `artifact_id`, canonical serialization).

**Core Principle:** Original evidence files are never opened in write mode, altered, renamed, deleted, or opened directly by SQLite.

**Explicit Scope Boundary:** WP4.2 does not parse Android domain records (SMS, Call Log, Chrome, Notifications, UsageStats, BatteryStats), does not reconstruct SQLite WAL transactions/frames, and does not perform timeline construction or correlation.

---

## 2. Module Architecture

```text
src/chronoforensics/core/
├── __init__.py             # Public WP4.2 core exports
├── integrity.py            # Bounded-chunk SHA-256, lstat snapshots, OperationAuditRecord
├── acquisition.py          # Read-only working-copy acquisition, path safety, atomic publication
├── evidence_registry.py    # Deterministic Artifact registration & SQLite sidecar relationships
└── sqlite_evidence.py      # Triad group acquisition, baseline & WAL-aware views, RO inspection
```

---

## 3. Evidence Lifecycle

1. **Original Evidence (Immutable Input):** Inspected via `os.lstat` and opened strictly in binary `'rb'` mode. Never modified or opened by SQLite.
2. **Acquired Working Copy:** Stream-copied to a temporary file inside the target directory, fsynced, independently hashed, compared against source digest, checked for source metadata stability, and published atomically without overwriting existing files.
3. **Evidence Registry Entry:** Registered as a WP4.1 `Artifact` (`art_`) with deterministic ID, SHA-256, byte size, `StorageOrigin`, `EvidenceIntegrityStatus`, and explicit SQLite sidecar relationships (`SqliteGroupRecord`).
4. **Inspection Views (`main_baseline` and `wal_aware`):** Separate hash-verified view directories created from acquired working copies.
5. **Disposable Inspection Copy:** Before running `sqlite3.connect(...?mode=ro, uri=True)`, `inspect_sqlite_view()` copies the prepared view into a temporary disposable directory so even read-only SQLite sidecar indexing/creation cannot touch preserved working copies or view files.

---

## 4. Original Versus Working-Copy Separation

- Originals are never opened with `sqlite3.connect()`, never subjected to `VACUUM`, `REINDEX`, WAL checkpointing, journal recovery, or schema modification.
- Every `AcquisitionResult` separates `source_path` / `source_sha256` from `destination_path` / `destination_sha256` and `acquired_artifact`.
- A working copy is an operational examination copy only; it is **not** a substitute for preserving the original evidence.

---

## 5. SHA-256 Integrity Design

Implemented in [`integrity.py`](../../src/chronoforensics/core/integrity.py):

- **Bounded Streaming:** `calculate_sha256()` reads in bounded `chunk_size` slices (default `65536` bytes) without loading large files into memory, returning a 64-character lowercase SHA-256 hex digest. Handles empty (`0`-byte) and multi-megabyte files identically.
- **No Fabricated Reference Hashes:** When `expected_digest` is `None`, `build_integrity_record()` reports `EvidenceIntegrityStatus.UNVERIFIED` rather than inventing an expected hash.
- **Stability Detection:** `capture_file_metadata()` snapshots `(size_bytes, mtime_ns, ctime_ns, inode, device)` before and after hashing via `os.lstat`. If metadata changes during hashing, status is reported as `UNVERIFIED` with `source_stable=False`.
- **Error Handling:** Missing files return `ABSENT_UNOBSERVED`; permission errors, symlinks, non-regular files, and digest mismatches return `FAILED` without returning an invalid digest.
- **Evidentiary Limits:** Hash equality proves byte equality at the time of comparison only—not authenticity, completeness, or historical origin. Metadata stability checks alone cannot prove absence of sub-granularity concurrent writes.

---

## 6. Acquisition Procedure

Implemented in [`acquisition.py`](../../src/chronoforensics/core/acquisition.py) (`acquire_file()`):

1. Capture pre-acquisition source `FileMetadataSnapshot` via `os.lstat` (rejecting symlinks and non-regular files).
2. Validate destination directory (non-symlink directory) and single-segment safe target filename; reject existing destination files without overwriting.
3. Stream source in `'rb'` chunks while computing `source_sha256` and writing to a `NamedTemporaryFile(..., dir=dest_dir, delete=False)`.
4. Flush, `os.fsync()`, and close the temporary file.
5. Re-hash the temporary file (`destination_sha256`) and capture post-acquisition source metadata.
6. Verify `source_stable` and `source_sha256 == destination_sha256`. On mismatch, instability, or I/O error, clean up the temporary file and return `FAILED` or `UNVERIFIED` with no published destination file.
7. Publish without overwriting (`os.link` + `os.unlink` on filesystems supporting hardlinks, which is kernel-atomic and race-safe; if `os.link` raises `FileExistsError`, `_publish_exclusive()` re-raises immediately). Only when hardlinks are unsupported (`OSError`/`NotImplementedError`/`PermissionError` other than `FileExistsError`) does it fall back to an existence-checked `os.replace`, which is explicitly documented as **not** race-safe against concurrent external writers. Create `Artifact`, and emit `OperationAuditRecord`.

---

## 7. Metadata Preservation

- Captures `source_path`, `working_copy_path`, `file_name`, `byte_size`, `sha256_digest`, UTC `started_utc` / `completed_utc`, `source_modified_utc` (from `mtime_ns`), `source_created_utc` (from `st_birthtime_ns` / `st_birthtime` where exposed, or Windows `st_ctime_ns` on `nt`; `None` when unavailable on POSIX), `inode`, and `device`.
- Unavailable creation timestamps are never fabricated.
- Filesystem timestamps are explicitly distinguished from timestamps stored inside forensic artefacts.

---

## 8. Path Safety

Enforced by `validate_regular_evidence_file()`, `validate_safe_filename()`, `validate_destination_dir()`, and `resolve_safe_destination_path()`:

- Rejects empty/whitespace paths and NUL bytes.
- Rejects symlinks on both source files, candidate sidecars, and destination directories.
- Rejects non-regular source files (directories, special files).
- Rejects `.`, `..`, path separators (`/`, `\`), and drive/stream separators (`:`) in target filenames.
- Verifies resolved destination parent matches resolved `destination_dir`.
- Refuses to overwrite existing destination files or symlinks.

---

## 9. SQLite Sidecar Handling

Implemented in [`evidence_registry.py`](../../src/chronoforensics/core/evidence_registry.py) and [`sqlite_evidence.py`](../../src/chronoforensics/core/sqlite_evidence.py):

- Identifies candidate sidecars using exact `<db_name>-wal` and `<db_name>-shm` filename matching and source-directory co-location (`discover_candidate_sidecars()`).
- Registers independent `Artifact` records and independent SHA-256 hashes for each present member (`EvidenceRegistry.register_sqlite_group()`), while preventing any single sidecar artifact from being claimed by multiple SQLite groups.
- Tracks WAL semantic state separately via `WalClassificationStatus` (`ABSENT_UNOBSERVED`, `PRESENT_UNINTERPRETED`, `UNREADABLE_OR_FAILED`). Raw unparsed `-wal` files are stored with neutral `StorageOrigin.FILESYSTEM_ARTIFACT` and `WalClassificationStatus.PRESENT_UNINTERPRETED` instead of assuming all frames are committed or uncommitted (`SQLITE_WAL_UNCOMMITTED`), avoiding premature frame classification without modifying WP4.1 contracts.
- Rejects duplicate registrations (`DuplicateRegistrationError`), mismatched sidecar filenames, incompatible member `StorageOrigin` tags, and cross-directory sidecars (`RegistryConsistencyError`).
- Explicitly represents absent sidecars as `ABSENT_UNOBSERVED` without fabricating synthetic WAL or SHM artifacts.
- `create_wal_aware_view()` validates exact sidecar filenames and `StorageOrigin` compatibility, and `_copy_and_verify_into_view()` validates regular source files and unlinks partial destination copies if SHA-256 verification fails.
- **Forensic Caveats:**
  - Filename and co-location alone do not prove historical or cryptographic database binding.
  - Missing WAL or SHM sidecars do **not** establish tampering and do **not** prove the database was never used in WAL mode.
  - Sequential triad acquisition is **not** claimed to be an atomic filesystem snapshot; pre/post group metadata checks detect drift across members during acquisition.

---

## 10. Main-Database Baseline View

`create_main_baseline_view()` copies the verified acquired main database into an isolated directory containing **no** `-wal` or `-shm` sidecar files and verifies the copied SHA-256 against the acquired `Artifact`. It records `excludes_sidecars=True` and explicitly documents that this isolated view is a baseline only and does not represent complete database state when WAL frames exist.

---

## 11. WAL-Aware View

`create_wal_aware_view()` copies the verified acquired main database and any acquired `-wal` and `-shm` sidecars into a separate view directory, verifying every file's SHA-256 against its registered `Artifact`. It records `excludes_sidecars=False` and avoids `immutable=1` because `immutable=1` instructs SQLite to ignore WAL/SHM sidecars and is not a universal WAL solution.

---

## 12. SQLite Inspection Configuration

`inspect_sqlite_view()` performs read-only structural inspection on a **disposable copy** of the prepared view:

- **Binary Header Parsing:** Reads the first 100 bytes of the database (`read_sqlite_header()`) and first 32 bytes of any WAL file (`read_wal_header()`) in `'rb'` mode.
- **Connection URI & Parameters:** `file:<disposable_db>?mode=ro` with `uri=True` (without `immutable=1`).
- **Recorded Diagnostics:** `sqlite_version` (`sqlite3.sqlite_version`), `vfs` (`None`, noting Python stdlib `sqlite3` does not expose active VFS name), `uri_used`, `open_parameters`, `wal_detected`, `wal_interpreted` (set `True` only when `not excludes_sidecars`, `wal_path` is present, no inspection errors occurred, `PRAGMA journal_mode == "wal"`, and either valid WAL header magic/format or a 0-byte WAL file is present), `shm_present`, `PRAGMA database_list`, `PRAGMA journal_mode`, schema table/view inventory (`sqlite_master` + `PRAGMA table_info`), `PRAGMA integrity_check`, `errors`, and `limitations`.
- **Caveats:** Inspection results depend on the local SQLite version and opening parameters; `PRAGMA integrity_check` verifies structural B-tree/index consistency only and does not establish historical authenticity.

---

## 13. Audit Trail

`OperationAuditRecord` and `build_operation_audit_record()` in [`integrity.py`](../../src/chronoforensics/core/integrity.py) emit deterministic records (`op_<sha256>`) capturing `operation_type`, `outcome`, `input_artifact_ids`, `output_artifact_ids`, UTC start/completion timestamps, `tool_version`, `python_version`, `sqlite_version` (when applicable), `hash_algorithm`, `verification_outcome`, `errors`, `limitations`, and sorted `parameters`. No examiner identity or human attribution fields are included.

---

## 14. Failure Semantics

`OperationOutcome` distinguishes:
- **`SUCCESS`:** All verification and stability checks passed cleanly.
- **`FAILED`:** Missing source, permission error, path-safety/collision failure, hash mismatch, interrupted copy, or failed SQLite inspection.
- **`PARTIAL`:** Group acquisition where main (or some members) succeeded while another member failed, or SQLite inspection partially succeeded with errors.
- **`UNVERIFIED`:** Source metadata changed during hashing/acquisition, or hashing ran without a reference digest (`IntegrityRecord`).

Partial or unstable acquisitions are never reported as `SUCCESS` or `VERIFIED`.

---

## 15. Test Coverage and Actual Results

Executed inside `.venv` (`Python 3.10.10`, `pytest 9.2.0`):

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

- **Result:** `69 passed` (`0` failed, `0` skipped — `1` bootstrap test, `47` WP4.1 contract tests, and `21` WP4.2 core tests across `test_integrity.py`, `test_acquisition.py`, `test_evidence_registry.py`, and `test_sqlite_evidence.py`).
- All fixtures are synthetic temporary files/SQLite databases; no real personal evidence was used.

---

## 16. Independent Source Audit and Corrections

1. **WP4.1 Test-Count Discrepancy Resolution:** Git diff verification (`78ab73d` vs `89f4a71`) and `pytest --collect-only -q` confirmed zero WP4.1 tests were removed, renamed, or weakened. Commit `78ab73d` originally contained `48` collected tests total (`1` bootstrap + `47` WP4.1 contracts), not `49` + `1`.
2. **Neutral Unparsed WAL Classification:** Replaced premature `StorageOrigin.SQLITE_WAL_UNCOMMITTED` tagging of raw `-wal` files in `acquire_sqlite_group()` and `register_sqlite_group()` with neutral `StorageOrigin.FILESYSTEM_ARTIFACT` paired with `WalClassificationStatus.PRESENT_UNINTERPRETED` (or `ABSENT_UNOBSERVED` / `UNREADABLE_OR_FAILED`). Full commit-boundary/checksum/salt frame reconstruction remains explicitly deferred.
3. **Publication & View Hardening:** Fixed `_publish_exclusive()` so `FileExistsError` re-raises immediately instead of entering the `os.replace` fallback; blocked shared-sidecar registration across distinct SQLite groups; added source file validation and failed-hash unlink cleanup in `_copy_and_verify_into_view()`; added sidecar filename and origin checks in `create_wal_aware_view()`; and tightened `wal_interpreted` reporting in `inspect_sqlite_view()`.

---

## 17. Known Limitations

- **Synthetic validation only:** Tests validate behaviour against synthetic fixtures on Windows Python 3.10.10 / SQLite 3.39.4 and do not prove physical Android device behaviour or universal SQLite VFS behaviour across versions/platforms.
- **No atomic filesystem snapshot:** Sequential file-by-file triad acquisition detects drift via pre/post metadata checks rather than claiming an atomic snapshot.
- **Publication fallback race caveat:** Where hardlinks (`os.link`) are unsupported by the host filesystem, the existence-checked `os.replace` fallback is not race-safe against external concurrent writers.
- **WAL presence & classification:** WAL presence does not establish that all frames are committed or uncommitted; WP4.2 records basic WAL header/slot metadata only and classifies raw present WAL files as `WalClassificationStatus.PRESENT_UNINTERPRETED` (`StorageOrigin.FILESYSTEM_ARTIFACT`) until commit-boundary parsing is built.
- **VFS observability:** Python stdlib `sqlite3` does not expose the underlying `sqlite3_vfs` name.
- **Original WP2/WP3 docs unavailable:** Specific Android artefact schemas and WAL persistence/reboot behaviours remain deferred validation items.

---

## 18. Deferred Work (WP4.3+)

- **WP4.3:** Android artefact parsers (`mmssms.db`, Contacts Provider call logs, Chrome `History`, `NotificationHistory`, `UsageStats`, `batterystats.bin`).
- **Later WPs:** Full commit-boundary-aware WAL frame/page reconstruction engine, timestamp normalization pipeline, clock/boot-session analysis, timeline/event graph, correlation rules, contradiction detection, competing hypotheses, and JSON Schema validation.
