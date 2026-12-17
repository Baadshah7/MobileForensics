"""SQLite triad preservation, dual-view isolation, and read-only structural inspection (WP4.2).

Design and safety principles:
    1. Original SQLite ``.db``, ``-wal``, and ``-shm`` files are never opened by
       SQLite or modified in any way.
    2. Acquired working copies are never opened directly by SQLite; structural
       inspection always copies a prepared view into a disposable temporary
       directory so even read-only SQLite sidecar creation/indexing cannot alter
       preserved working copies.
    3. Main-database baseline view physically isolates the main database from
       sidecars and explicitly records that sidecars are excluded.
    4. WAL-aware view preserves the verified triad, avoids blanket ``immutable=1``
       usage (which ignores WAL/SHM), records URI/open parameters and SQLite
       version, and reports WAL detection and interpretation status honestly.
    5. Does not parse forensic event rows (SMS, Call Log, Chrome, Notifications,
       UsageStats) and does not implement a WAL transaction reconstruction engine.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import tempfile

from chronoforensics.contracts.enums import EvidenceIntegrityStatus, StorageOrigin
from chronoforensics.contracts.models import Artifact
from chronoforensics.core.acquisition import (
    AcquisitionResult,
    acquire_file,
    resolve_safe_destination_path,
    validate_destination_dir,
)
from chronoforensics.core.evidence_registry import (
    EvidenceRegistry,
    SqliteGroupRecord,
    WalClassificationStatus,
    discover_candidate_sidecars,
    expected_sidecar_names,
    is_exact_shm_sidecar_name,
    is_exact_wal_sidecar_name,
)
from chronoforensics.core.integrity import (
    DEFAULT_CHUNK_SIZE,
    FileMetadataSnapshot,
    OperationAuditRecord,
    OperationOutcome,
    PathSafetyError,
    build_operation_audit_record,
    calculate_sha256,
    capture_file_metadata,
    validate_regular_evidence_file,
)

_SQLITE_HEADER_MAGIC = b"SQLite format 3\x00"
_WAL_MAGICS = {0x377F0682, 0x377F0683}


@dataclass(frozen=True)
class SqliteHeaderSummary:
    """Safe read-only summary of the first 100 bytes of a SQLite database file."""

    header_magic_valid: bool
    page_size: int | None
    file_format_write_version: int | None
    file_format_read_version: int | None
    wal_header_flag_present: bool
    text_encoding_code: int | None
    schema_cookie: int | None
    user_version: int | None


@dataclass(frozen=True)
class WalHeaderSummary:
    """Safe read-only summary of the 32-byte SQLite WAL header (no frame reconstruction)."""

    wal_magic_hex: str | None
    wal_format_version: int | None
    wal_page_size: int | None
    checkpoint_sequence: int | None
    estimated_frame_slot_count: int | None
    classification_note: str


@dataclass(frozen=True)
class SqliteTableMetadata:
    """Structural table/view and column inventory from SQLite metadata."""

    object_type: str
    table_name: str
    columns: tuple[tuple[str, str, int], ...]


@dataclass(frozen=True)
class SqliteGroupAcquisitionResult:
    """Outcome of acquiring a SQLite main database and its observed sidecars."""

    outcome: OperationOutcome
    main_result: AcquisitionResult
    wal_result: AcquisitionResult | None
    shm_result: AcquisitionResult | None
    wal_status: EvidenceIntegrityStatus
    shm_status: EvidenceIntegrityStatus
    group_stable: bool
    group_record: SqliteGroupRecord | None
    audit_record: OperationAuditRecord
    wal_classification_status: WalClassificationStatus = WalClassificationStatus.ABSENT_UNOBSERVED
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class SqliteViewPreparation:
    """Prepared, hash-verified working view for either baseline or WAL-aware inspection."""

    view_kind: str
    view_dir: str
    main_db_path: str
    wal_path: str | None
    shm_path: str | None
    source_main_artifact_id: str
    source_main_sha256: str
    source_wal_artifact_id: str | None
    source_shm_artifact_id: str | None
    excludes_sidecars: bool
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class SqliteInspectionResult:
    """Structured result of read-only structural SQLite inspection."""

    view_kind: str
    outcome: OperationOutcome
    sqlite_version: str
    vfs: str | None
    uri_used: str
    open_parameters: tuple[tuple[str, str], ...]
    excludes_sidecars: bool
    wal_detected: bool
    wal_interpreted: bool
    shm_present: bool
    header_summary: SqliteHeaderSummary | None
    wal_header_summary: WalHeaderSummary | None
    database_list: tuple[tuple[int, str, str], ...]
    journal_mode: str | None
    tables: tuple[SqliteTableMetadata, ...]
    integrity_check: tuple[str, ...] | None
    errors: tuple[str, ...]
    limitations: tuple[str, ...]
    audit_record: OperationAuditRecord


def read_sqlite_header(db_path: str | Path) -> SqliteHeaderSummary:
    """Read and parse the 100-byte SQLite header strictly in binary ``'rb'`` mode."""
    with open(db_path, "rb") as handle:
        header = handle.read(100)
    if len(header) < 100 or header[:16] != _SQLITE_HEADER_MAGIC:
        return SqliteHeaderSummary(
            header_magic_valid=False,
            page_size=None,
            file_format_write_version=None,
            file_format_read_version=None,
            wal_header_flag_present=False,
            text_encoding_code=None,
            schema_cookie=None,
            user_version=None,
        )
    raw_page_size = struct.unpack(">H", header[16:18])[0]
    page_size = 65536 if raw_page_size == 1 else raw_page_size
    write_ver = header[18]
    read_ver = header[19]
    schema_cookie = struct.unpack(">I", header[40:44])[0]
    text_encoding = struct.unpack(">I", header[56:60])[0]
    user_version = struct.unpack(">I", header[60:64])[0]
    return SqliteHeaderSummary(
        header_magic_valid=True,
        page_size=page_size,
        file_format_write_version=write_ver,
        file_format_read_version=read_ver,
        wal_header_flag_present=(write_ver == 2 or read_ver == 2),
        text_encoding_code=text_encoding,
        schema_cookie=schema_cookie,
        user_version=user_version,
    )


def read_wal_header(wal_path: str | Path) -> WalHeaderSummary:
    """Read basic 32-byte WAL header metadata without reconstructing transactions."""
    note = (
        "WP4.2 records WAL header presence and slot count only; main pages, "
        "committed WAL frames, uncommitted tail, superseded versions, and "
        "unallocated remnants are not reconstructed here."
    )
    size = os.lstat(wal_path).st_size
    if size < 32:
        return WalHeaderSummary(
            wal_magic_hex=None,
            wal_format_version=None,
            wal_page_size=None,
            checkpoint_sequence=None,
            estimated_frame_slot_count=None,
            classification_note=note,
        )
    with open(wal_path, "rb") as handle:
        header = handle.read(32)
    magic, fmt_ver, page_size, ckpt_seq = struct.unpack(">IIII", header[:16])
    if magic not in _WAL_MAGICS:
        return WalHeaderSummary(
            wal_magic_hex=hex(magic),
            wal_format_version=None,
            wal_page_size=None,
            checkpoint_sequence=None,
            estimated_frame_slot_count=None,
            classification_note=note,
        )
    slot_count: int | None = None
    if page_size > 0:
        frame_bytes = 24 + page_size
        payload_bytes = size - 32
        if payload_bytes >= 0 and payload_bytes % frame_bytes == 0:
            slot_count = payload_bytes // frame_bytes
    return WalHeaderSummary(
        wal_magic_hex=hex(magic),
        wal_format_version=fmt_ver,
        wal_page_size=page_size,
        checkpoint_sequence=ckpt_seq,
        estimated_frame_slot_count=slot_count,
        classification_note=note,
    )


def acquire_sqlite_group(
    main_db_path: str | Path,
    destination_dir: str | Path,
    *,
    registry: EvidenceRegistry | None = None,
    user_id: int | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    create_dest_dir: bool = False,
) -> SqliteGroupAcquisitionResult:
    """Acquire a SQLite main database and any co-located WAL/SHM sidecars.

    Performs pre- and post-acquisition metadata checks across all present group
    members, never opens originals with SQLite, and never claims an atomic
    filesystem snapshot.
    """
    started_utc = datetime.now(timezone.utc)
    main_path = Path(main_db_path)
    limitations = [
        "Sequential file-by-file acquisition is not an atomic filesystem snapshot.",
        "Absent WAL/SHM sidecars do not establish tampering or historical journal mode.",
        "Raw -wal files are recorded as FILESYSTEM_ARTIFACT with WalClassificationStatus.PRESENT_UNINTERPRETED; frame commit boundaries are deferred and not reconstructed in WP4.2.",
    ]

    try:
        candidates = discover_candidate_sidecars(main_path)
    except (OSError, PathSafetyError) as exc:
        # Proceed with None candidates if sidecar discovery failed, or record failure if main fails
        candidates = {"wal": None, "shm": None}
        limitations.append(f"Sidecar discovery error: {exc}")

    # Capture pre-group snapshots for all present members before copying.
    pre_group_stats: dict[str, FileMetadataSnapshot] = {}
    for role, path in (("main", main_path), ("wal", candidates["wal"]), ("shm", candidates["shm"])):
        if path is not None and (path.exists() or path.is_symlink()):
            try:
                pre_group_stats[role] = capture_file_metadata(path)
            except (OSError, PathSafetyError):
                pass

    main_res = acquire_file(
        main_path,
        destination_dir,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        user_id=user_id,
        chunk_size=chunk_size,
        create_dest_dir=create_dest_dir,
    )

    wal_res: AcquisitionResult | None = None
    if candidates["wal"] is not None:
        wal_res = acquire_file(
            candidates["wal"],
            destination_dir,
            # Preserve raw WAL as unparsed filesystem evidence; frame commit
            # classification (committed vs uncommitted tail) is deferred beyond WP4.2.
            storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
            user_id=user_id,
            chunk_size=chunk_size,
            create_dest_dir=create_dest_dir,
        )

    shm_res: AcquisitionResult | None = None
    if candidates["shm"] is not None:
        shm_res = acquire_file(
            candidates["shm"],
            destination_dir,
            storage_origin=StorageOrigin.SQLITE_SHM,
            user_id=user_id,
            chunk_size=chunk_size,
            create_dest_dir=create_dest_dir,
        )

    # Capture post-group metadata across present original members to detect drift during triad copy.
    group_stable = True
    for role, path in (("main", main_path), ("wal", candidates["wal"]), ("shm", candidates["shm"])):
        if path is not None and role in pre_group_stats:
            try:
                post_stat = capture_file_metadata(path)
                if post_stat.stability_key() != pre_group_stats[role].stability_key():
                    group_stable = False
            except (OSError, PathSafetyError):
                group_stable = False

    wal_status = (
        wal_res.integrity_status
        if wal_res is not None
        else EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    )
    if wal_res is None:
        wal_classification_status = WalClassificationStatus.ABSENT_UNOBSERVED
    elif (
        wal_res.acquired_artifact is not None
        and wal_status == EvidenceIntegrityStatus.VERIFIED
    ):
        wal_classification_status = WalClassificationStatus.PRESENT_UNINTERPRETED
    else:
        wal_classification_status = WalClassificationStatus.UNREADABLE_OR_FAILED
    shm_status = (
        shm_res.integrity_status
        if shm_res is not None
        else EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    )

    member_results = [r for r in (main_res, wal_res, shm_res) if r is not None]
    errors = [r.error for r in member_results if r.error is not None]

    if main_res.outcome != OperationOutcome.SUCCESS:
        if any(r.outcome == OperationOutcome.SUCCESS for r in member_results):
            outcome = OperationOutcome.PARTIAL
        else:
            outcome = OperationOutcome.FAILED
    elif any(r.outcome != OperationOutcome.SUCCESS for r in member_results):
        outcome = OperationOutcome.PARTIAL
    elif not group_stable:
        outcome = OperationOutcome.UNVERIFIED
        limitations.append("One or more SQLite group members changed metadata during group acquisition.")
    else:
        outcome = OperationOutcome.SUCCESS

    group_record: SqliteGroupRecord | None = None
    target_registry = registry if registry is not None else EvidenceRegistry()
    if main_res.acquired_artifact is not None:
        wal_art = wal_res.acquired_artifact if wal_res is not None else None
        shm_art = shm_res.acquired_artifact if shm_res is not None else None
        group_record = target_registry.register_sqlite_group(
            main_res.acquired_artifact,
            wal_artifact=wal_art,
            shm_artifact=shm_art,
            wal_status=wal_status,
            shm_status=shm_status,
            wal_classification_status=wal_classification_status,
        )

    out_ids = tuple(
        r.acquired_artifact.artifact_id
        for r in member_results
        if r.acquired_artifact is not None
    )
    completed_utc = datetime.now(timezone.utc)
    audit = build_operation_audit_record(
        operation_type="sqlite_group_acquisition",
        outcome=outcome,
        input_artifact_ids=(),
        output_artifact_ids=out_ids,
        started_utc=started_utc,
        completed_utc=completed_utc,
        verification_outcome=outcome.value,
        include_sqlite_version=True,
        errors=errors,
        limitations=limitations,
        parameters={
            "main_db_path": str(main_path),
            "destination_dir": str(destination_dir),
            "wal_present": candidates["wal"] is not None,
            "shm_present": candidates["shm"] is not None,
            "group_stable": group_stable,
        },
    )

    return SqliteGroupAcquisitionResult(
        outcome=outcome,
        main_result=main_res,
        wal_result=wal_res,
        shm_result=shm_res,
        wal_status=wal_status,
        shm_status=shm_status,
        group_stable=group_stable,
        group_record=group_record,
        audit_record=audit,
        wal_classification_status=wal_classification_status,
        limitations=tuple(limitations),
    )


def _copy_and_verify_into_view(
    acquired_path: str | Path,
    view_dir: Path,
    expected_artifact: Artifact,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Path:
    """Copy an acquired working file into a view directory and verify its SHA-256."""
    src_path = validate_regular_evidence_file(acquired_path)
    dest_path = resolve_safe_destination_path(
        view_dir, expected_artifact.logical_name, create_dir=False
    )
    with open(src_path, "rb") as src, open(dest_path, "wb") as dst:
        while True:
            chunk = src.read(chunk_size)
            if not chunk:
                break
            dst.write(chunk)
        dst.flush()
        os.fsync(dst.fileno())
    copied_digest = calculate_sha256(dest_path, chunk_size=chunk_size)
    if copied_digest != expected_artifact.sha256_digest:
        dest_path.unlink(missing_ok=True)
        raise ValueError(
            f"View copy SHA-256 mismatch for {expected_artifact.logical_name}: "
            f"{copied_digest} != {expected_artifact.sha256_digest}"
        )
    return dest_path


def create_main_baseline_view(
    acquired_main_path: str | Path,
    acquired_main_artifact: Artifact,
    baseline_dir: str | Path,
    *,
    create_dir: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> SqliteViewPreparation:
    """Prepare a physically isolated main-database-only baseline view.

    Ensures no WAL or SHM sidecar exists beside the isolated main database.
    """
    if acquired_main_artifact.storage_origin != StorageOrigin.SQLITE_MAIN:
        raise ValueError("acquired_main_artifact must have storage_origin=SQLITE_MAIN.")

    resolved_dir = validate_destination_dir(baseline_dir, create=create_dir)
    wal_name, shm_name = expected_sidecar_names(acquired_main_artifact.logical_name)
    for forbidden_sidecar in (wal_name, shm_name):
        if (resolved_dir / forbidden_sidecar).exists() or (resolved_dir / forbidden_sidecar).is_symlink():
            raise PathSafetyError(
                f"Baseline directory must not contain sidecar {forbidden_sidecar!r}: {resolved_dir}"
            )

    main_view_path = _copy_and_verify_into_view(
        acquired_main_path, resolved_dir, acquired_main_artifact, chunk_size=chunk_size
    )
    return SqliteViewPreparation(
        view_kind="main_baseline",
        view_dir=str(resolved_dir),
        main_db_path=str(main_view_path),
        wal_path=None,
        shm_path=None,
        source_main_artifact_id=acquired_main_artifact.artifact_id,
        source_main_sha256=acquired_main_artifact.sha256_digest,
        source_wal_artifact_id=None,
        source_shm_artifact_id=None,
        excludes_sidecars=True,
        limitations=(
            "Main-database baseline view intentionally excludes WAL and SHM sidecars.",
            "This baseline view does not represent complete database state when WAL frames exist.",
        ),
    )


def create_wal_aware_view(
    *,
    acquired_main_path: str | Path,
    acquired_main_artifact: Artifact,
    wal_view_dir: str | Path,
    acquired_wal_path: str | Path | None = None,
    acquired_wal_artifact: Artifact | None = None,
    acquired_shm_path: str | Path | None = None,
    acquired_shm_artifact: Artifact | None = None,
    create_dir: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> SqliteViewPreparation:
    """Prepare a verified WAL-aware working view containing the main DB and available sidecars."""
    if acquired_main_artifact.storage_origin != StorageOrigin.SQLITE_MAIN:
        raise ValueError("acquired_main_artifact must have storage_origin=SQLITE_MAIN.")
    if (acquired_wal_path is None) != (acquired_wal_artifact is None):
        raise ValueError("acquired_wal_path and acquired_wal_artifact must be provided together.")
    if (acquired_shm_path is None) != (acquired_shm_artifact is None):
        raise ValueError("acquired_shm_path and acquired_shm_artifact must be provided together.")
    if acquired_wal_artifact is not None:
        if acquired_wal_artifact.storage_origin not in (
            StorageOrigin.FILESYSTEM_ARTIFACT,
            StorageOrigin.SQLITE_WAL_COMMITTED,
            StorageOrigin.SQLITE_WAL_UNCOMMITTED,
            StorageOrigin.UNKNOWN,
        ):
            raise ValueError(
                "acquired_wal_artifact has incompatible storage_origin "
                f"{acquired_wal_artifact.storage_origin.value}."
            )
        if not is_exact_wal_sidecar_name(
            acquired_main_artifact.logical_name, acquired_wal_artifact.logical_name
        ):
            raise ValueError(
                "acquired_wal_artifact.logical_name must match exact main DB '-wal' sidecar."
            )
    if acquired_shm_artifact is not None:
        if acquired_shm_artifact.storage_origin != StorageOrigin.SQLITE_SHM:
            raise ValueError("acquired_shm_artifact must have storage_origin=SQLITE_SHM.")
        if not is_exact_shm_sidecar_name(
            acquired_main_artifact.logical_name, acquired_shm_artifact.logical_name
        ):
            raise ValueError(
                "acquired_shm_artifact.logical_name must match exact main DB '-shm' sidecar."
            )

    resolved_dir = validate_destination_dir(wal_view_dir, create=create_dir)
    main_view_path = _copy_and_verify_into_view(
        acquired_main_path, resolved_dir, acquired_main_artifact, chunk_size=chunk_size
    )
    wal_view_path: Path | None = None
    shm_view_path: Path | None = None
    if acquired_wal_path is not None and acquired_wal_artifact is not None:
        wal_view_path = _copy_and_verify_into_view(
            acquired_wal_path, resolved_dir, acquired_wal_artifact, chunk_size=chunk_size
        )
    if acquired_shm_path is not None and acquired_shm_artifact is not None:
        shm_view_path = _copy_and_verify_into_view(
            acquired_shm_path, resolved_dir, acquired_shm_artifact, chunk_size=chunk_size
        )

    return SqliteViewPreparation(
        view_kind="wal_aware",
        view_dir=str(resolved_dir),
        main_db_path=str(main_view_path),
        wal_path=str(wal_view_path) if wal_view_path is not None else None,
        shm_path=str(shm_view_path) if shm_view_path is not None else None,
        source_main_artifact_id=acquired_main_artifact.artifact_id,
        source_main_sha256=acquired_main_artifact.sha256_digest,
        source_wal_artifact_id=(
            acquired_wal_artifact.artifact_id if acquired_wal_artifact is not None else None
        ),
        source_shm_artifact_id=(
            acquired_shm_artifact.artifact_id if acquired_shm_artifact is not None else None
        ),
        excludes_sidecars=False,
        limitations=(
            "WAL-aware view reflects SQLite read-only triad visibility under local SQLite version; "
            "it does not reconstruct uncommitted or superseded WAL frames independently.",
        ),
    )


def _quote_sqlite_identifier(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def inspect_sqlite_view(
    view: SqliteViewPreparation,
    *,
    run_integrity_check: bool = True,
) -> SqliteInspectionResult:
    """Inspect a prepared view read-only using an isolated disposable copy.

    Never opens the preserved view files directly with SQLite, so even if
    SQLite creates/updates ``-shm`` or ``-wal`` during read-only connection, the
    prepared view and acquired working copies remain bit-for-bit untouched.
    """
    started_utc = datetime.now(timezone.utc)
    errors: list[str] = []
    limitations: list[str] = list(view.limitations)
    limitations.append(
        "Python standard-library sqlite3 does not expose the active VFS name directly."
    )
    limitations.append(
        "SQLite integrity_check validates structural B-tree/index consistency only, not historical authenticity."
    )

    header_summary: SqliteHeaderSummary | None = None
    wal_header_summary: WalHeaderSummary | None = None
    try:
        header_summary = read_sqlite_header(view.main_db_path)
    except OSError as exc:
        errors.append(f"Failed to read SQLite header: {exc}")

    if view.wal_path is not None:
        try:
            wal_header_summary = read_wal_header(view.wal_path)
        except OSError as exc:
            errors.append(f"Failed to read WAL header: {exc}")

    wal_detected = (view.wal_path is not None) or (
        header_summary is not None and header_summary.wal_header_flag_present
    )
    shm_present = view.shm_path is not None

    open_params = (("mode", "ro"),)
    database_list: list[tuple[int, str, str]] = []
    journal_mode: str | None = None
    tables: list[SqliteTableMetadata] = []
    integrity_results: tuple[str, ...] | None = None
    uri_used = ""
    wal_interpreted = False

    with tempfile.TemporaryDirectory(prefix="chrono_sqlite_inspect_") as disp_dir:
        disp_root = Path(disp_dir)
        disp_db = disp_root / Path(view.main_db_path).name
        try:
            shutil.copyfile(view.main_db_path, disp_db)
            if not view.excludes_sidecars:
                if view.wal_path is not None:
                    shutil.copyfile(view.wal_path, disp_root / Path(view.wal_path).name)
                if view.shm_path is not None:
                    shutil.copyfile(view.shm_path, disp_root / Path(view.shm_path).name)
        except OSError as exc:
            errors.append(f"Failed to create disposable inspection copy: {exc}")
            disp_db = None  # type: ignore[assignment]

        if disp_db is not None and disp_db.exists():
            uri_used = f"{disp_db.as_uri()}?mode=ro"
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(uri_used, uri=True)
                database_list = [
                    (int(row[0]), str(row[1]), str(row[2]))
                    for row in conn.execute("PRAGMA database_list").fetchall()
                ]
                jm_row = conn.execute("PRAGMA journal_mode").fetchone()
                journal_mode = str(jm_row[0]) if jm_row is not None else None

                schema_rows = conn.execute(
                    "SELECT type, name FROM sqlite_master "
                    "WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' "
                    "ORDER BY type, name"
                ).fetchall()
                for obj_type, name in schema_rows:
                    quoted = _quote_sqlite_identifier(str(name))
                    col_rows = conn.execute(f"PRAGMA table_info({quoted})").fetchall()
                    cols = tuple((str(c[1]), str(c[2]), int(c[5])) for c in col_rows)
                    tables.append(
                        SqliteTableMetadata(
                            object_type=str(obj_type),
                            table_name=str(name),
                            columns=cols,
                        )
                    )

                if run_integrity_check:
                    ic_rows = conn.execute("PRAGMA integrity_check").fetchall()
                    integrity_results = tuple(str(r[0]) for r in ic_rows)

                if (
                    not view.excludes_sidecars
                    and view.wal_path is not None
                    and not errors
                    and journal_mode == "wal"
                    and (
                        (
                            wal_header_summary is not None
                            and wal_header_summary.wal_format_version is not None
                        )
                        or os.lstat(view.wal_path).st_size == 0
                    )
                ):
                    wal_interpreted = True
            except sqlite3.Error as exc:
                errors.append(f"SQLite read-only inspection failed: {exc}")
            finally:
                if conn is not None:
                    conn.close()

    if errors:
        outcome = OperationOutcome.FAILED if not tables and journal_mode is None else OperationOutcome.PARTIAL
    else:
        outcome = OperationOutcome.SUCCESS

    input_ids = [
        art_id
        for art_id in (
            view.source_main_artifact_id,
            view.source_wal_artifact_id,
            view.source_shm_artifact_id,
        )
        if art_id is not None
    ]
    completed_utc = datetime.now(timezone.utc)
    audit = build_operation_audit_record(
        operation_type=f"sqlite_{view.view_kind}_inspection",
        outcome=outcome,
        input_artifact_ids=input_ids,
        output_artifact_ids=(),
        started_utc=started_utc,
        completed_utc=completed_utc,
        verification_outcome=outcome.value,
        include_sqlite_version=True,
        errors=errors,
        limitations=limitations,
        parameters={
            "view_kind": view.view_kind,
            "excludes_sidecars": view.excludes_sidecars,
            "mode": "ro",
            "immutable": False,
            "run_integrity_check": run_integrity_check,
        },
    )

    return SqliteInspectionResult(
        view_kind=view.view_kind,
        outcome=outcome,
        sqlite_version=sqlite3.sqlite_version,
        vfs=None,
        uri_used=uri_used,
        open_parameters=open_params,
        excludes_sidecars=view.excludes_sidecars,
        wal_detected=wal_detected,
        wal_interpreted=wal_interpreted,
        shm_present=shm_present,
        header_summary=header_summary,
        wal_header_summary=wal_header_summary,
        database_list=tuple(database_list),
        journal_mode=journal_mode,
        tables=tuple(tables),
        integrity_check=integrity_results,
        errors=tuple(errors),
        limitations=tuple(limitations),
        audit_record=audit,
    )


__all__ = [
    "SqliteGroupAcquisitionResult",
    "SqliteHeaderSummary",
    "SqliteInspectionResult",
    "SqliteTableMetadata",
    "SqliteViewPreparation",
    "WalHeaderSummary",
    "acquire_sqlite_group",
    "create_main_baseline_view",
    "create_wal_aware_view",
    "inspect_sqlite_view",
    "read_sqlite_header",
    "read_wal_header",
]
