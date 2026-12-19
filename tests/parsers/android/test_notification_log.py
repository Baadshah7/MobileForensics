"""Synthetic unit tests for WP4.3.4 Android Notification SQLiteLog Parser."""

from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from chronoforensics.contracts.enums import (
    EvidenceIntegrityStatus,
    StorageOrigin,
    TimestampEpoch,
    TimestampInterpretationStatus,
    TimestampUnit,
)
from chronoforensics.contracts.identifiers import artifact_id
from chronoforensics.contracts.models import Artifact, PROHIBITED_FORENSIC_FIELDS, to_json
from chronoforensics.core.evidence_registry import EvidenceRegistry
from chronoforensics.core.integrity import OperationOutcome, calculate_sha256
from chronoforensics.core.sqlite_evidence import (
    SqliteViewPreparation,
    acquire_sqlite_group,
    create_main_baseline_view,
    create_wal_aware_view,
)
from chronoforensics.parsers.android import (
    INSPECTED_AOSP_NOTIFICATION_EVENT_LABELS,
    NOTIFICATION_LOG_PARSER_NAME,
    NOTIFICATION_LOG_PARSER_VERSION,
    NotificationLogRowStatus,
    NotificationLogSchemaStatus,
    decode_inspected_notification_log_event,
    parse_android_notification_log_view,
)


def _stage_baseline_view(
    db_path: Path,
    work_root: Path,
    *,
    registry: EvidenceRegistry | None = None,
) -> SqliteViewPreparation:
    acq_dir = work_root / "acquired"
    view_dir = work_root / "baseline_view"
    grp = acquire_sqlite_group(db_path, acq_dir, registry=registry, create_dest_dir=True)
    assert grp.main_result.outcome is OperationOutcome.SUCCESS
    assert grp.main_result.acquired_artifact is not None
    assert grp.main_result.destination_path is not None
    return create_main_baseline_view(
        grp.main_result.destination_path,
        grp.main_result.acquired_artifact,
        view_dir,
        create_dir=True,
    )


def test_sqlite_log_valid_layout_raw_preservation_and_unverified_semantics(
    tmp_path: Path,
) -> None:
    orig_db = tmp_path / "originals" / "notification_log.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute(
            """
            CREATE TABLE log (
                _id INTEGER PRIMARY KEY,
                event_type INTEGER,
                event_time_ms,
                pkg TEXT,
                notif_title TEXT,
                oem_extra_col TEXT
            )
            """
        )
        conn.executemany(
            "INSERT INTO log VALUES (?, ?, ?, ?, ?, ?)",
            [
                (2, 2, 0, "com.example.chat", "Secret Message Title 2", "oem-2"),
                (1, 1, 1735689600123, "com.example.mail", "Secret Message Title 1", "oem-1"),
                (3, 99, None, "com.example.app", None, "oem-3"),
                (4, 3, -5000, "com.example.app", "Pre-epoch raw", "oem-4"),
                (5, 4, "not-a-ts", "com.example.app", "Malformed raw", "oem-5"),
                (6, 1, 9_000_000_000_000_000_000, "com.example.app", "Large raw", "oem-6"),
            ],
        )
        conn.commit()
    finally:
        conn.close()

    pre_sha = calculate_sha256(orig_db)
    reg = EvidenceRegistry()
    view = _stage_baseline_view(orig_db, tmp_path / "case_a", registry=reg)
    result = parse_android_notification_log_view(view, registry=reg, user_id=0)

    assert result.outcome is OperationOutcome.UNVERIFIED
    assert result.schema_status is NotificationLogSchemaStatus.VALID_LAYOUT_UNVERIFIED_SEMANTICS
    assert result.integrity_status is EvidenceIntegrityStatus.VERIFIED
    assert result.parser_name == NOTIFICATION_LOG_PARSER_NAME
    assert result.parser_version == NOTIFICATION_LOG_PARSER_VERSION
    assert result.open_parameters == (("mode", "ro"),)
    assert result.schema_summary is not None
    assert result.schema_summary.validated_column_mapping_available is False
    assert result.schema_summary.validated_timestamp_semantics_available is False
    assert result.rows_discovered == 6
    assert result.rows_preserved == 6
    assert result.rows_rejected == 0

    for rec in result.records:
        assert rec.row_status is NotificationLogRowStatus.RAW_PRESERVED_UNVERIFIED_SEMANTICS
        assert rec.semantic_interpretation_status == "UNVERIFIED_SCHEMA_MAPPING"
        assert rec.timestamp_interpretation_status is TimestampInterpretationStatus.UNINTERPRETED
        assert rec.timestamp_unit is TimestampUnit.UNKNOWN
        assert rec.timestamp_epoch is TimestampEpoch.UNKNOWN
        assert rec.provenance.user_id == 0
        assert rec.provenance.storage_origin is StorageOrigin.SQLITE_MAIN

    raw_by_id = {dict(r.raw_columns)["_id"]: dict(r.raw_columns) for r in result.records}
    assert raw_by_id[1]["event_time_ms"] == 1735689600123
    assert raw_by_id[2]["event_time_ms"] == 0
    assert raw_by_id[3]["event_time_ms"] is None
    assert raw_by_id[4]["event_time_ms"] == -5000
    assert raw_by_id[5]["event_time_ms"] == "not-a-ts"
    assert raw_by_id[6]["event_time_ms"] == 9_000_000_000_000_000_000
    assert raw_by_id[1]["oem_extra_col"] == "oem-1"

    # Sensitive values must never leak into operational warnings, errors, or audit record
    audit_blob = " ".join([*result.warnings, *result.errors, to_json(result.audit_record)])
    assert "Secret Message Title" not in audit_blob
    for prohibited in PROHIBITED_FORENSIC_FIELDS:
        assert prohibited not in to_json(result)

    assert calculate_sha256(orig_db) == pre_sha


def test_inspected_aosp_event_decoder_preserves_unknown_integers() -> None:
    for code, expected in INSPECTED_AOSP_NOTIFICATION_EVENT_LABELS.items():
        dec = decode_inspected_notification_log_event(code)
        assert dec.raw_value == code
        assert dec.decoded_label == expected
        assert dec.is_known_inspected_aosp_value is True

    unk = decode_inspected_notification_log_event(99)
    assert unk.raw_value == 99
    assert unk.decoded_label is None
    assert unk.is_known_inspected_aosp_value is False

    with pytest.raises(TypeError):
        decode_inspected_notification_log_event(None)
    with pytest.raises(TypeError):
        decode_inspected_notification_log_event("POST")


def test_sqlite_log_missing_table_empty_and_incompatible_schemas(tmp_path: Path) -> None:
    # Missing 'log' table
    db_missing = tmp_path / "missing_table.db"
    c = sqlite3.connect(db_missing)
    c.execute("CREATE TABLE other (id INTEGER PRIMARY KEY)")
    c.commit()
    c.close()
    res_missing = parse_android_notification_log_view(
        _stage_baseline_view(db_missing, tmp_path / "s1")
    )
    assert res_missing.outcome is OperationOutcome.FAILED
    assert res_missing.schema_status is NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING

    # 'log' defined as VIEW instead of TABLE
    db_view = tmp_path / "view_log.db"
    c = sqlite3.connect(db_view)
    c.execute("CREATE TABLE raw_log (id INTEGER PRIMARY KEY)")
    c.execute("CREATE VIEW log AS SELECT * FROM raw_log")
    c.commit()
    c.close()
    res_view = parse_android_notification_log_view(_stage_baseline_view(db_view, tmp_path / "s2"))
    assert res_view.outcome is OperationOutcome.FAILED

    # Empty valid 'log' table with arbitrary OEM columns
    db_empty = tmp_path / "empty_log.db"
    c = sqlite3.connect(db_empty)
    c.execute("CREATE TABLE log (custom_col TEXT)")
    c.commit()
    c.close()
    res_empty = parse_android_notification_log_view(
        _stage_baseline_view(db_empty, tmp_path / "s3")
    )
    assert res_empty.outcome is OperationOutcome.UNVERIFIED
    assert res_empty.schema_status is NotificationLogSchemaStatus.EMPTY_TABLE_UNVERIFIED_SEMANTICS
    assert res_empty.rows_discovered == 0
    assert res_empty.records == ()


def test_sqlite_log_malformed_pks_fk_orphans_and_user_boundaries(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "notification_log.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute("CREATE TABLE apps (id INTEGER PRIMARY KEY, pkg TEXT)")
        conn.execute("INSERT INTO apps VALUES (1, 'com.example.ok')")
        conn.execute(
            """
            CREATE TABLE log (
                _id INTEGER PRIMARY KEY,
                app_id INTEGER REFERENCES apps(id),
                raw_payload TEXT
            )
            """
        )
        # SQLite WITHOUT ROWID isn't used here, test NULL PK via non-INTEGER PK table
        conn.execute("INSERT INTO log VALUES (1, 1, 'valid-1')")
        conn.execute("INSERT INTO log VALUES (2, 99, 'orphan-fk')")
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "fk_case")
    res_u0 = parse_android_notification_log_view(view, user_id=0)
    res_u10 = parse_android_notification_log_view(view, user_id=10)

    assert res_u0.rows_preserved == 2
    assert len(res_u0.relationship_warnings) == 1
    assert "apps.id" in res_u0.relationship_warnings[0]
    assert res_u0.records[0].provenance.user_id == 0
    assert res_u10.records[0].provenance.user_id == 10

    with pytest.raises(ValueError):
        parse_android_notification_log_view(view, user_id=-1)


def test_sqlite_log_wal_dual_view_determinism_and_integrity_failures(tmp_path: Path) -> None:
    orig_dir = tmp_path / "originals"
    orig_dir.mkdir()
    orig_db = orig_dir / "notification_log.db"

    conn = sqlite3.connect(orig_db)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE log (seq INTEGER, ev INTEGER, ts INTEGER)")
        conn.execute("INSERT INTO log VALUES (1, 1, 1735689600000)")
        conn.commit()
    finally:
        conn.close()

    conn_wal = sqlite3.connect(orig_db)
    try:
        conn_wal.execute("PRAGMA wal_autocheckpoint=0")
        conn_wal.execute("INSERT INTO log VALUES (2, 2, 1735689610000)")
        conn_wal.commit()
        orig_wal = orig_dir / "notification_log.db-wal"
        assert orig_wal.exists() and orig_wal.stat().st_size > 0

        pre_db_sha = calculate_sha256(orig_db)
        pre_wal_sha = calculate_sha256(orig_wal)

        reg = EvidenceRegistry()
        grp = acquire_sqlite_group(orig_db, tmp_path / "acq", registry=reg, create_dest_dir=True)
        assert grp.main_result.acquired_artifact is not None
        assert grp.main_result.destination_path is not None

        baseline_view = create_main_baseline_view(
            grp.main_result.destination_path,
            grp.main_result.acquired_artifact,
            tmp_path / "baseline_view",
            create_dir=True,
        )
        wal_view = create_wal_aware_view(
            acquired_main_path=grp.main_result.destination_path,
            acquired_main_artifact=grp.main_result.acquired_artifact,
            wal_view_dir=tmp_path / "wal_view",
            acquired_wal_path=(
                grp.wal_result.destination_path if grp.wal_result is not None else None
            ),
            acquired_wal_artifact=(
                grp.wal_result.acquired_artifact if grp.wal_result is not None else None
            ),
            acquired_shm_path=(
                grp.shm_result.destination_path if grp.shm_result is not None else None
            ),
            acquired_shm_artifact=(
                grp.shm_result.acquired_artifact if grp.shm_result is not None else None
            ),
            create_dir=True,
        )

        res_base_1 = parse_android_notification_log_view(baseline_view, registry=reg)
        res_base_2 = parse_android_notification_log_view(baseline_view, registry=reg)
        res_wal = parse_android_notification_log_view(wal_view, registry=reg)

        assert res_base_1.rows_preserved == 1
        assert [r.record_id for r in res_base_1.records] == [r.record_id for r in res_base_2.records]
        assert res_base_1.records[0].provenance.storage_origin is StorageOrigin.SQLITE_MAIN

        assert res_wal.rows_preserved == 2
        assert all(
            r.provenance.storage_origin is StorageOrigin.UNKNOWN for r in res_wal.records
        )
        assert calculate_sha256(orig_db) == pre_db_sha
        assert calculate_sha256(orig_wal) == pre_wal_sha
    finally:
        conn_wal.close()

    # Raw Path input rejected
    with pytest.raises(TypeError):
        parse_android_notification_log_view(orig_db)  # type: ignore[arg-type]

    # Tampered view rejected as FAILED
    Path(baseline_view.main_db_path).write_bytes(b"tampered")
    res_tampered = parse_android_notification_log_view(baseline_view, registry=reg)
    assert res_tampered.outcome is OperationOutcome.FAILED

    # Missing view DB rejected as FAILED
    missing_view = SqliteViewPreparation(
        view_kind="main_baseline",
        view_dir=str(tmp_path),
        main_db_path=str(tmp_path / "does_not_exist.db"),
        wal_path=None,
        shm_path=None,
        excludes_sidecars=True,
        source_main_artifact_id=grp.main_result.acquired_artifact.artifact_id,
        source_main_sha256=grp.main_result.acquired_artifact.sha256_digest,
        source_wal_artifact_id=None,
        source_shm_artifact_id=None,
        limitations=(),
    )
    res_missing = parse_android_notification_log_view(missing_view)
    assert res_missing.outcome is OperationOutcome.FAILED

    # UNVERIFIED artifact in registry rejected as UNVERIFIED
    unv_db = tmp_path / "unv.db"
    c = sqlite3.connect(unv_db)
    c.execute("CREATE TABLE log (id INTEGER PRIMARY KEY)")
    c.commit()
    c.close()
    unv_sha = calculate_sha256(unv_db)
    unv_art = Artifact(
        artifact_id=artifact_id({"file": "unv.db", "sha256": unv_sha}),
        logical_name="unv.db",
        sha256_digest=unv_sha,
        byte_size=unv_db.stat().st_size,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
    )
    unv_reg = EvidenceRegistry()
    unv_reg.register_artifact(unv_art)
    unv_view = SqliteViewPreparation(
        view_kind="main_baseline",
        view_dir=str(tmp_path),
        main_db_path=str(unv_db),
        wal_path=None,
        shm_path=None,
        excludes_sidecars=True,
        source_main_artifact_id=unv_art.artifact_id,
        source_main_sha256=unv_sha,
        source_wal_artifact_id=None,
        source_shm_artifact_id=None,
        limitations=(),
    )
    res_unv = parse_android_notification_log_view(unv_view, registry=unv_reg)
    assert res_unv.outcome is OperationOutcome.UNVERIFIED
