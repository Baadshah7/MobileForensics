"""Synthetic unit tests for WP4.3.1 Android SMS Database Parser (mmssms.db)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

import pytest

from chronoforensics.contracts.enums import (
    EvidenceIntegrityStatus,
    StorageOrigin,
    TimestampInterpretationStatus,
    TimestampUnit,
    ZeroTimestampPolicy,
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
    SMS_PARSER_NAME,
    SMS_PARSER_VERSION,
    SmsRowStatus,
    parse_android_sms_view,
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


def _create_standard_sms_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            """
            CREATE TABLE sms (
                _id INTEGER PRIMARY KEY,
                thread_id INTEGER,
                address TEXT,
                person INTEGER,
                date INTEGER,
                date_sent INTEGER,
                protocol INTEGER,
                read INTEGER,
                status INTEGER,
                type INTEGER,
                reply_path_present INTEGER,
                subject TEXT,
                body TEXT,
                service_center TEXT,
                locked INTEGER,
                error_code INTEGER,
                creator TEXT,
                seen INTEGER,
                subscription_id INTEGER,
                phone_id INTEGER,
                oem_sync_tag TEXT
            )
            """
        )
        # Insert out of _id order to verify deterministic output ordering by _id.
        conn.execute(
            """
            INSERT INTO sms (
                _id, thread_id, address, person, date, date_sent, protocol, read,
                status, type, reply_path_present, subject, body, service_center,
                locked, error_code, creator, seen, subscription_id, phone_id, oem_sync_tag
            ) VALUES (
                20, 4, '+15550100002', NULL, 1735689700456, 0, 0, 1,
                -1, 2, 0, NULL, 'Synthetic outgoing\nline two', '+15550000000',
                0, 0, 'com.example.sms', 1, 1, 0, 'oem-val-2'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO sms (
                _id, thread_id, address, person, date, date_sent, protocol, read,
                status, type, reply_path_present, subject, body, service_center,
                locked, error_code, creator, seen, subscription_id, phone_id, oem_sync_tag
            ) VALUES (
                10, 4, '+15550100001', 12, 1735689600123, 1735689595000, 0, 1,
                0, 1, 0, 'Re: test', '  Synthetic incoming 😀\r\nkeep whitespace  ', '+15550000001',
                0, 0, 'com.android.messaging', 1, 1, 0, 'oem-val-1'
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def test_fixture_a_standard_schema_and_contract_materialization(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "mmssms.db"
    orig_db.parent.mkdir()
    _create_standard_sms_db(orig_db)

    reg = EvidenceRegistry()
    view = _stage_baseline_view(orig_db, tmp_path / "case_a", registry=reg)
    result = parse_android_sms_view(view, registry=reg, user_id=0)

    assert result.outcome is OperationOutcome.SUCCESS
    assert result.integrity_status is EvidenceIntegrityStatus.VERIFIED
    assert result.parser_name == SMS_PARSER_NAME
    assert result.parser_version == SMS_PARSER_VERSION
    assert result.evidence_view_kind == "main_baseline"
    assert result.open_parameters == (("mode", "ro"),)
    assert result.rows_discovered == 2
    assert result.rows_parsed == 2
    assert result.rows_partially_parsed == 0
    assert result.rows_rejected == 0
    assert result.schema_summary is not None
    assert result.schema_summary.unknown_columns == ("oem_sync_tag",)
    assert any("unknown SMS column" in w for w in result.warnings)

    # Sorted deterministically by _id (10 before 20)
    assert [r.sms_id for r in result.records] == [10, 20]

    r10, r20 = result.records
    assert r10.raw_type == 1
    assert r10.type_label == "INBOX"
    assert r10.body == "  Synthetic incoming 😀\r\nkeep whitespace  "
    assert r10.subject == "Re: test"
    assert r10.address == "+15550100001"
    assert r10.address_column_present is True
    assert r10.date_sent_column_present is True
    assert r10.extra_raw_columns == (("oem_sync_tag", "oem-val-1"),)

    # date and date_sent preserved separately
    assert r10.occurrence_timestamp.raw_value == 1735689600123
    assert r10.occurrence_timestamp.unit is TimestampUnit.MILLISECONDS
    assert r10.occurrence_timestamp.normalized_utc == datetime(
        2025, 1, 1, 0, 0, 0, 123000, tzinfo=timezone.utc
    )
    assert r10.sent_timestamp is not None
    assert r10.sent_timestamp.raw_value == 1735689595000
    assert r10.sent_timestamp.normalized_utc == datetime(
        2024, 12, 31, 23, 59, 55, 0, tzinfo=timezone.utc
    )

    # Default zero_policy preserves date_sent=0 as UNINTERPRETED, never Unix epoch
    assert r20.sent_timestamp is not None
    assert r20.sent_timestamp.raw_value == 0
    assert r20.sent_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED
    assert r20.sent_timestamp.normalized_utc is None

    # Contract conversion & JSON serialization
    timeline_entries = result.to_timeline_entries()
    events = result.to_events()
    assert len(timeline_entries) == 4
    assert len(events) == 2
    assert events[0].event_kind == "android.sms.inbox"
    assert events[1].event_kind == "android.sms.sent"
    assert "Synthetic incoming" not in to_json(timeline_entries)
    assert "Synthetic incoming" not in to_json(events)
    assert "Synthetic incoming" not in to_json(result.audit_record)
    assert result.audit_record.outcome is OperationOutcome.SUCCESS
    assert result.audit_record.operation_type == "parse_android_sms"


def test_fixture_b_missing_optional_and_important_columns(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "mmssms.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute("CREATE TABLE sms (_id INTEGER PRIMARY KEY, date INTEGER, type INTEGER)")
        conn.execute("INSERT INTO sms (_id, date, type) VALUES (1, 1735689600000, 1)")
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_b")
    result = parse_android_sms_view(view)

    assert result.outcome is OperationOutcome.SUCCESS
    assert result.rows_parsed == 1
    assert result.schema_summary is not None
    assert result.schema_summary.missing_required_columns == ()
    assert result.schema_summary.missing_important_columns == ("address", "date_sent")
    assert any("Important SMS column(s) absent" in w for w in result.warnings)
    assert any("Optional SMS column(s) absent" in w for w in result.warnings)

    rec = result.records[0]
    assert rec.address_column_present is False
    assert rec.date_sent_column_present is False
    assert rec.address is None
    assert rec.sent_timestamp is None
    assert rec.sent_timeline_entry_id is None
    assert len(rec.to_timeline_entries()) == 1


def test_fixture_c_timestamp_variations_and_zero_null_distinctions(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "mmssms.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute(
            "CREATE TABLE sms (_id INTEGER PRIMARY KEY, date INTEGER, date_sent INTEGER, type INTEGER)"
        )
        rows = [
            (1, 1735689600000, 1735689599000, 1),  # positive date & date_sent
            (2, 1735689601000, 0, 2),              # positive date, zero date_sent
            (3, 1735689602000, None, 2),           # positive date, NULL date_sent
            (4, 0, None, 3),                       # zero date
            (5, -5000, -10000, 1),                 # negative pre-epoch timestamps
            (6, None, None, 3),                    # NULL date & date_sent
        ]
        conn.executemany("INSERT INTO sms (_id, date, date_sent, type) VALUES (?, ?, ?, ?)", rows)
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_c")

    # Default policy: zero -> UNINTERPRETED
    res_default = parse_android_sms_view(view)
    assert res_default.outcome is OperationOutcome.SUCCESS
    by_id = {r.sms_id: r for r in res_default.records}

    assert by_id[1].occurrence_timestamp.status is TimestampInterpretationStatus.VALID_NUMERIC
    assert by_id[1].sent_timestamp is not None
    assert by_id[1].sent_timestamp.status is TimestampInterpretationStatus.VALID_NUMERIC

    assert by_id[2].sent_timestamp is not None
    assert by_id[2].sent_timestamp.raw_value == 0
    assert by_id[2].sent_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED
    assert by_id[2].sent_timestamp.normalized_utc is None

    assert by_id[3].sent_timestamp is not None
    assert by_id[3].sent_timestamp.raw_value is None
    assert by_id[3].sent_timestamp.status is TimestampInterpretationStatus.NULL
    assert by_id[3].sent_timestamp.normalized_utc is None

    assert by_id[4].occurrence_timestamp.raw_value == 0
    assert by_id[4].occurrence_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED
    assert by_id[4].occurrence_timestamp.normalized_utc is None

    assert by_id[5].occurrence_timestamp.raw_value == -5000
    assert by_id[5].occurrence_timestamp.status is TimestampInterpretationStatus.VALID_NUMERIC
    assert by_id[5].occurrence_timestamp.normalized_utc == datetime(
        1969, 12, 31, 23, 59, 55, 0, tzinfo=timezone.utc
    )
    assert any("negative raw value" in w for w in by_id[5].warnings)

    assert by_id[6].occurrence_timestamp.raw_value is None
    assert by_id[6].occurrence_timestamp.status is TimestampInterpretationStatus.NULL
    assert by_id[6].occurrence_timestamp.normalized_utc is None

    # Explicit SENTINEL policy on date_sent classifies 0 as ZERO_SENTINEL while NULL stays NULL
    res_sentinel = parse_android_sms_view(
        view, date_sent_zero_policy=ZeroTimestampPolicy.SENTINEL
    )
    by_id_sent = {r.sms_id: r for r in res_sentinel.records}
    assert by_id_sent[2].sent_timestamp is not None
    assert by_id_sent[2].sent_timestamp.status is TimestampInterpretationStatus.ZERO_SENTINEL
    assert by_id_sent[2].sent_timestamp.normalized_utc is None
    assert by_id_sent[3].sent_timestamp is not None
    assert by_id_sent[3].sent_timestamp.status is TimestampInterpretationStatus.NULL


def test_fixture_d_unknown_sms_type_preserved_with_warning(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "mmssms.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute("CREATE TABLE sms (_id INTEGER PRIMARY KEY, date INTEGER, type INTEGER)")
        conn.execute("INSERT INTO sms (_id, date, type) VALUES (1, 1735689600000, 99)")
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_d")
    res = parse_android_sms_view(view)
    assert res.outcome is OperationOutcome.SUCCESS
    assert res.rows_parsed == 1
    rec = res.records[0]
    assert rec.raw_type == 99
    assert rec.type_label == "UNKNOWN_SMS_TYPE"
    assert any("type=99" in w for w in rec.warnings)


@pytest.mark.parametrize(
    "ddl",
    [
        "CREATE TABLE messages (_id INTEGER PRIMARY KEY, date INTEGER, type INTEGER)",
        "CREATE VIEW sms AS SELECT 1 AS _id, 1735689600000 AS date, 1 AS type",
        "CREATE TABLE sms (date INTEGER, type INTEGER)",
        "CREATE TABLE sms (_id INTEGER PRIMARY KEY, type INTEGER)",
        "CREATE TABLE sms (_id INTEGER PRIMARY KEY, date INTEGER)",
    ],
)
def test_fixture_e_invalid_or_unsupported_schema_rejected(tmp_path: Path, ddl: str) -> None:
    orig_db = tmp_path / "originals" / "mmssms.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute(ddl)
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_e")
    res = parse_android_sms_view(view)
    assert res.outcome is OperationOutcome.FAILED
    assert res.records == ()
    assert res.errors


def test_fixture_f_malformed_rows_partial_outcome_and_no_body_leak(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "mmssms.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute(
            """
            CREATE TABLE sms (
                _id ANY,
                date ANY,
                date_sent ANY,
                type ANY,
                read ANY,
                body TEXT
            )
            """
        )
        # Valid row
        conn.execute(
            "INSERT INTO sms VALUES (1, 1735689600000, 1735689590000, 1, 1, 'SECRET_VALID_BODY')"
        )
        # Malformed unparseable string date -> PARTIALLY_PARSED preserving raw value
        conn.execute(
            "INSERT INTO sms VALUES (2, 'not-a-timestamp', 0, 2, 1, 'SECRET_PARTIAL_BODY')"
        )
        # Corrupt optional read string -> PARTIALLY_PARSED without exposing body
        conn.execute(
            "INSERT INTO sms VALUES (3, 1735689605000, 0, 1, 'bad_int', 'SECRET_READ_ERR_BODY')"
        )
        # Missing/NULL type -> REJECTED
        conn.execute(
            "INSERT INTO sms VALUES (4, 1735689606000, 0, NULL, 1, 'SECRET_REJECT_TYPE_BODY')"
        )
        # Non-int primary key _id -> REJECTED
        conn.execute(
            "INSERT INTO sms VALUES ('pk_str', 1735689607000, 0, 1, 1, 'SECRET_REJECT_PK_BODY')"
        )
        # Duplicate _id=1 -> REJECTED
        conn.execute(
            "INSERT INTO sms VALUES (1, 1735689608000, 0, 1, 1, 'SECRET_DUP_PK_BODY')"
        )
        # BLOB in required date -> REJECTED
        conn.execute(
            "INSERT INTO sms VALUES (5, X'DEADBEEF', 0, 1, 1, 'SECRET_BLOB_DATE_BODY')"
        )
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_f")
    res = parse_android_sms_view(view)

    assert res.outcome is OperationOutcome.PARTIAL
    assert res.rows_discovered == 7
    assert res.rows_parsed == 1
    assert res.rows_partially_parsed == 2
    assert res.rows_rejected == 4

    rec_by_id = {r.sms_id: r for r in res.records}
    assert rec_by_id[1].row_status is SmsRowStatus.PARSED
    assert rec_by_id[2].row_status is SmsRowStatus.PARTIALLY_PARSED
    assert rec_by_id[2].occurrence_timestamp.raw_value == "not-a-timestamp"
    assert rec_by_id[2].occurrence_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED
    assert rec_by_id[3].row_status is SmsRowStatus.PARTIALLY_PARSED
    assert rec_by_id[3].read is None

    assert len(res.rejections) == 4
    error_blob = " | ".join(res.errors + tuple(rej.error for rej in res.rejections))
    for secret in (
        "SECRET_VALID_BODY",
        "SECRET_PARTIAL_BODY",
        "SECRET_READ_ERR_BODY",
        "SECRET_REJECT_TYPE_BODY",
        "SECRET_REJECT_PK_BODY",
        "SECRET_DUP_PK_BODY",
        "SECRET_BLOB_DATE_BODY",
    ):
        assert secret not in error_blob


def test_fixture_g_evidence_preservation_wal_views_and_unverified_rejection(
    tmp_path: Path,
) -> None:
    # Build synthetic WAL triad with main row (_id=1) and uncheckpointed WAL row (_id=2)
    builder_dir = tmp_path / "builder"
    orig_dir = tmp_path / "originals"
    builder_dir.mkdir()
    orig_dir.mkdir()

    stage_db = builder_dir / "mmssms.db"
    conn = sqlite3.connect(stage_db)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA wal_autocheckpoint=0;")
        conn.execute(
            "CREATE TABLE sms (_id INTEGER PRIMARY KEY, date INTEGER, date_sent INTEGER, type INTEGER, address TEXT, body TEXT)"
        )
        conn.execute(
            "INSERT INTO sms VALUES (1, 1735689600000, 0, 1, '+15550100001', 'in_main_db')"
        )
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        conn.execute(
            "INSERT INTO sms VALUES (2, 1735689660000, 1735689655000, 2, '+15550100002', 'in_wal_only')"
        )
        conn.commit()
        for suffix in ("", "-wal", "-shm"):
            (orig_dir / f"mmssms.db{suffix}").write_bytes(
                (builder_dir / f"mmssms.db{suffix}").read_bytes()
            )
    finally:
        conn.close()

    orig_db = orig_dir / "mmssms.db"
    orig_wal = orig_dir / "mmssms.db-wal"
    orig_shm = orig_dir / "mmssms.db-shm"
    pre_orig = {
        "main": calculate_sha256(orig_db),
        "wal": calculate_sha256(orig_wal),
        "shm": calculate_sha256(orig_shm),
    }

    reg = EvidenceRegistry()
    grp = acquire_sqlite_group(orig_db, tmp_path / "acq", registry=reg, create_dest_dir=True)
    assert grp.outcome is OperationOutcome.SUCCESS
    assert grp.main_result.acquired_artifact is not None
    assert grp.wal_result is not None and grp.wal_result.acquired_artifact is not None
    assert grp.shm_result is not None and grp.shm_result.acquired_artifact is not None

    base_view = create_main_baseline_view(
        Path(grp.main_result.destination_path),
        grp.main_result.acquired_artifact,
        tmp_path / "baseline_view",
        create_dir=True,
    )
    wal_view = create_wal_aware_view(
        acquired_main_path=Path(grp.main_result.destination_path),
        acquired_main_artifact=grp.main_result.acquired_artifact,
        wal_view_dir=tmp_path / "wal_view",
        acquired_wal_path=Path(grp.wal_result.destination_path),
        acquired_wal_artifact=grp.wal_result.acquired_artifact,
        acquired_shm_path=Path(grp.shm_result.destination_path),
        acquired_shm_artifact=grp.shm_result.acquired_artifact,
        create_dir=True,
    )

    base_res = parse_android_sms_view(base_view, registry=reg)
    wal_res = parse_android_sms_view(wal_view, registry=reg)

    assert base_res.outcome is OperationOutcome.SUCCESS
    assert [r.sms_id for r in base_res.records] == [1]
    assert base_res.records[0].provenance.storage_origin is StorageOrigin.SQLITE_MAIN
    assert sorted(p.name for p in Path(base_view.view_dir).iterdir()) == ["mmssms.db"]

    assert wal_res.outcome is OperationOutcome.SUCCESS
    assert [r.sms_id for r in wal_res.records] == [1, 2]
    assert all(r.provenance.storage_origin is StorageOrigin.UNKNOWN for r in wal_res.records)
    assert "immutable=1" not in wal_res.uri_used

    # Original and acquired files remain bit-for-bit identical
    assert calculate_sha256(orig_db) == pre_orig["main"]
    assert calculate_sha256(orig_wal) == pre_orig["wal"]
    assert calculate_sha256(orig_shm) == pre_orig["shm"]
    assert calculate_sha256(grp.main_result.destination_path) == pre_orig["main"]
    assert calculate_sha256(grp.wal_result.destination_path) == pre_orig["wal"]
    assert calculate_sha256(grp.shm_result.destination_path) == pre_orig["shm"]

    # Reject raw filesystem path directly
    with pytest.raises(TypeError, match="SqliteViewPreparation"):
        parse_android_sms_view(orig_db)  # type: ignore[arg-type]

    # Tamper view copy -> FAILED, zero parsed records
    Path(base_view.main_db_path).write_bytes(b"tampered")
    tampered_res = parse_android_sms_view(base_view)
    assert tampered_res.outcome is OperationOutcome.FAILED
    assert tampered_res.records == ()

    # Registry reports UNVERIFIED -> UNVERIFIED outcome, zero parsed records
    unv_dir = tmp_path / "unv_case"
    unv_dir.mkdir()
    _create_standard_sms_db(unv_dir / "mmssms.db")
    unv_digest = calculate_sha256(unv_dir / "mmssms.db")
    unv_art = Artifact(
        artifact_id=artifact_id({"name": "mmssms.db", "sha256": unv_digest, "tag": "unv"}),
        logical_name="mmssms.db",
        sha256_digest=unv_digest,
        byte_size=(unv_dir / "mmssms.db").stat().st_size,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
    )
    unv_reg = EvidenceRegistry()
    unv_reg.register_artifact(unv_art)
    unv_view = create_main_baseline_view(
        unv_dir / "mmssms.db", unv_art, unv_dir / "view", create_dir=True
    )
    unv_res = parse_android_sms_view(unv_view, registry=unv_reg)
    assert unv_res.outcome is OperationOutcome.UNVERIFIED
    assert unv_res.records == ()


def test_fixture_h_and_i_determinism_provenance_and_forensic_safety(tmp_path: Path) -> None:
    db1 = tmp_path / "orig1" / "mmssms.db"
    db2 = tmp_path / "orig2" / "mmssms.db"
    db1.parent.mkdir()
    db2.parent.mkdir()
    _create_standard_sms_db(db1)
    _create_standard_sms_db(db2)

    view1 = _stage_baseline_view(db1, tmp_path / "run1")
    res1a = parse_android_sms_view(view1, user_id=10)
    res1b = parse_android_sms_view(view1, user_id=10)

    assert [r.event_id for r in res1a.records] == [r.event_id for r in res1b.records]
    assert [r.occurrence_timeline_entry_id for r in res1a.records] == [
        r.occurrence_timeline_entry_id for r in res1b.records
    ]
    assert [r.sent_timeline_entry_id for r in res1a.records] == [
        r.sent_timeline_entry_id for r in res1b.records
    ]
    assert res1a.schema_summary is not None and res1b.schema_summary is not None
    assert res1a.schema_summary.schema_digest == res1b.schema_summary.schema_digest
    assert to_json(res1a.records) == to_json(res1b.records)

    # Distinct artifact / source path changes provenance and deterministic IDs when DB hash changes
    conn = sqlite3.connect(db2)
    try:
        conn.execute("UPDATE sms SET body = 'modified_synthetic' WHERE _id = 10")
        conn.commit()
    finally:
        conn.close()
    view2 = _stage_baseline_view(db2, tmp_path / "run2")
    res2 = parse_android_sms_view(view2, user_id=10)
    assert res2.records[0].provenance.source_db_sha256 != res1a.records[0].provenance.source_db_sha256
    assert res2.records[0].event_id != res1a.records[0].event_id

    # Prohibited fields absent across serialized parser output
    serialized = to_json(res1a)
    for forbidden in PROHIBITED_FORENSIC_FIELDS:
        assert forbidden not in serialized


def test_fixture_j_empty_sms_table(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "mmssms.db"
    orig_db.parent.mkdir()
    _create_standard_sms_db(orig_db)
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute("DELETE FROM sms")
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_j")
    res = parse_android_sms_view(view)

    assert res.outcome is OperationOutcome.SUCCESS
    assert res.rows_discovered == 0
    assert res.rows_parsed == 0
    assert res.rows_partially_parsed == 0
    assert res.rows_rejected == 0
    assert res.records == ()
    assert res.rejections == ()
    assert res.to_timeline_entries() == ()
    assert res.to_events() == ()
