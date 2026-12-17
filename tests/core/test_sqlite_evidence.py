"""Unit tests for core/sqlite_evidence.py using synthetic SQLite fixtures only."""

from __future__ import annotations

from pathlib import Path
import sqlite3

from chronoforensics.contracts.enums import EvidenceIntegrityStatus
from chronoforensics.core.evidence_registry import EvidenceRegistry
from chronoforensics.core.integrity import OperationOutcome, calculate_sha256
from chronoforensics.core.sqlite_evidence import (
    acquire_sqlite_group,
    create_main_baseline_view,
    create_wal_aware_view,
    inspect_sqlite_view,
)


def _create_synthetic_wal_triad(target_dir: Path) -> tuple[Path, Path, Path]:
    """Create a synthetic WAL-mode SQLite DB with committed main pages + WAL frame.

    Keeps the writer connection open only long enough to copy an uncheckpointed
    triad into ``target_dir``, then closes cleanly without leaving locks.
    """
    staging = target_dir.parent / "_wal_fixture_builder"
    staging.mkdir(parents=True, exist_ok=True)
    stage_db = staging / "synthetic.db"

    conn = sqlite3.connect(stage_db)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA wal_autocheckpoint=0;")
        conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT);")
        conn.execute("INSERT INTO messages (body) VALUES ('in_main_db');")
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        conn.execute("INSERT INTO messages (body) VALUES ('in_wal_only');")
        conn.commit()

        target_dir.mkdir(parents=True, exist_ok=True)
        for suffix in ("", "-wal", "-shm"):
            src_file = staging / f"synthetic.db{suffix}"
            assert src_file.exists(), f"Expected fixture file missing: {src_file}"
            (target_dir / f"synthetic.db{suffix}").write_bytes(src_file.read_bytes())
    finally:
        conn.close()

    return (
        target_dir / "synthetic.db",
        target_dir / "synthetic.db-wal",
        target_dir / "synthetic.db-shm",
    )


def test_sqlite_group_acquisition_and_dual_view_isolation(tmp_path: Path) -> None:
    orig_dir = tmp_path / "originals"
    acq_dir = tmp_path / "acquired"
    base_dir = tmp_path / "views" / "baseline"
    wal_dir = tmp_path / "views" / "wal_aware"

    orig_db, orig_wal, orig_shm = _create_synthetic_wal_triad(orig_dir)
    orig_hashes = {
        "main": calculate_sha256(orig_db),
        "wal": calculate_sha256(orig_wal),
        "shm": calculate_sha256(orig_shm),
    }

    reg = EvidenceRegistry()
    grp = acquire_sqlite_group(
        orig_db,
        acq_dir,
        registry=reg,
        create_dest_dir=True,
    )
    assert grp.outcome is OperationOutcome.SUCCESS
    assert grp.group_stable is True
    assert grp.wal_status is EvidenceIntegrityStatus.VERIFIED
    assert grp.shm_status is EvidenceIntegrityStatus.VERIFIED
    assert grp.main_result.acquired_artifact is not None
    assert grp.wal_result is not None and grp.wal_result.acquired_artifact is not None
    assert grp.shm_result is not None and grp.shm_result.acquired_artifact is not None

    acq_main_path = Path(grp.main_result.destination_path)
    acq_wal_path = Path(grp.wal_result.destination_path)
    acq_shm_path = Path(grp.shm_result.destination_path)

    # 1. Baseline view: physically isolated main DB only
    baseline_view = create_main_baseline_view(
        acq_main_path,
        grp.main_result.acquired_artifact,
        base_dir,
        create_dir=True,
    )
    assert baseline_view.excludes_sidecars is True
    assert baseline_view.wal_path is None
    assert baseline_view.shm_path is None
    assert [f.name for f in base_dir.iterdir()] == ["synthetic.db"]

    base_inspect = inspect_sqlite_view(baseline_view)
    assert base_inspect.outcome is OperationOutcome.SUCCESS
    assert base_inspect.excludes_sidecars is True
    assert base_inspect.sqlite_version == sqlite3.sqlite_version
    assert base_inspect.open_parameters == (("mode", "ro"),)
    assert "immutable=1" not in base_inspect.uri_used
    assert base_inspect.header_summary is not None
    assert base_inspect.header_summary.header_magic_valid is True
    assert base_inspect.header_summary.wal_header_flag_present is True
    assert [t.table_name for t in base_inspect.tables] == ["messages"]
    assert base_inspect.tables[0].columns == (("id", "INTEGER", 1), ("body", "TEXT", 0))
    assert base_inspect.integrity_check == ("ok",)
    assert [f.name for f in base_dir.iterdir()] == ["synthetic.db"]  # No sidecar leak

    # 2. WAL-aware view: verified triad
    wal_view = create_wal_aware_view(
        acquired_main_path=acq_main_path,
        acquired_main_artifact=grp.main_result.acquired_artifact,
        wal_view_dir=wal_dir,
        acquired_wal_path=acq_wal_path,
        acquired_wal_artifact=grp.wal_result.acquired_artifact,
        acquired_shm_path=acq_shm_path,
        acquired_shm_artifact=grp.shm_result.acquired_artifact,
        create_dir=True,
    )
    assert wal_view.excludes_sidecars is False
    wal_inspect = inspect_sqlite_view(wal_view)
    assert wal_inspect.outcome is OperationOutcome.SUCCESS
    assert wal_inspect.wal_detected is True
    assert wal_inspect.wal_interpreted is True
    assert wal_inspect.shm_present is True
    assert wal_inspect.journal_mode == "wal"
    assert wal_inspect.wal_header_summary is not None
    assert wal_inspect.wal_header_summary.wal_magic_hex in ("0x377f0682", "0x377f0683")
    assert wal_inspect.integrity_check == ("ok",)
    assert wal_inspect.audit_record.sqlite_version == sqlite3.sqlite_version

    # Verify acquired copies and original evidence hashes are 100% untouched
    assert calculate_sha256(orig_db) == orig_hashes["main"]
    assert calculate_sha256(orig_wal) == orig_hashes["wal"]
    assert calculate_sha256(orig_shm) == orig_hashes["shm"]
    assert calculate_sha256(acq_main_path) == orig_hashes["main"]
    assert calculate_sha256(acq_wal_path) == orig_hashes["wal"]
    assert calculate_sha256(acq_shm_path) == orig_hashes["shm"]


def test_sqlite_inspection_failure_handling(tmp_path: Path) -> None:
    orig_dir = tmp_path / "originals"
    acq_dir = tmp_path / "acquired"
    base_dir = tmp_path / "views" / "baseline"
    orig_dir.mkdir()

    corrupt = orig_dir / "corrupt.db"
    corrupt.write_bytes(b"not-a-valid-sqlite-database-file")

    grp = acquire_sqlite_group(corrupt, acq_dir, create_dest_dir=True)
    assert grp.outcome is OperationOutcome.SUCCESS
    assert grp.wal_status is EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    assert grp.shm_status is EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    assert grp.main_result.acquired_artifact is not None

    view = create_main_baseline_view(
        Path(grp.main_result.destination_path),
        grp.main_result.acquired_artifact,
        base_dir,
        create_dir=True,
    )
    insp = inspect_sqlite_view(view)
    assert insp.outcome is OperationOutcome.FAILED
    assert insp.header_summary is not None
    assert insp.header_summary.header_magic_valid is False
    assert insp.errors
    assert insp.audit_record.outcome is OperationOutcome.FAILED


def test_partial_sqlite_group_acquisition_when_wal_fails(tmp_path: Path) -> None:
    orig_dir = tmp_path / "originals"
    acq_dir = tmp_path / "acquired"
    orig_db, orig_wal, orig_shm = _create_synthetic_wal_triad(orig_dir)

    # Pre-populate WAL filename in destination to force WAL acquisition failure (collision)
    acq_dir.mkdir(parents=True, exist_ok=True)
    (acq_dir / orig_wal.name).write_bytes(b"preexisting-collision")

    grp = acquire_sqlite_group(orig_db, acq_dir)
    assert grp.outcome is OperationOutcome.PARTIAL
    assert grp.main_result.outcome is OperationOutcome.SUCCESS
    assert grp.wal_result is not None
    assert grp.wal_result.outcome is OperationOutcome.FAILED
    assert grp.wal_status is EvidenceIntegrityStatus.FAILED
    assert grp.shm_status is EvidenceIntegrityStatus.VERIFIED
    assert grp.group_record is not None
    assert grp.group_record.wal_artifact_id is None
    assert grp.group_record.shm_artifact_id is not None
