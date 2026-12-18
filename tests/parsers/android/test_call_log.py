"""Synthetic unit tests for WP4.3.3 Android Call Log Database Parser."""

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
import chronoforensics.parsers.android.call_log as call_log_mod
from chronoforensics.parsers.android import (
    ANDROID_CALL_PRESENTATION_LABELS,
    ANDROID_CALL_TYPE_LABELS,
    CALL_LOG_PARSER_NAME,
    CALL_LOG_PARSER_VERSION,
    CallLogDurationValue,
    CallLogRowStatus,
    parse_android_call_log_view,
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


def _create_full_call_log_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            """
            CREATE TABLE calls (
                _id INTEGER PRIMARY KEY,
                number TEXT,
                date INTEGER,
                duration INTEGER,
                type INTEGER,
                presentation INTEGER,
                subscription_id TEXT,
                phone_account_component_name TEXT,
                phone_account_id TEXT,
                features INTEGER,
                geocoded_location TEXT,
                countryiso TEXT,
                name TEXT,
                numbertype INTEGER,
                numberlabel TEXT,
                new INTEGER,
                is_read INTEGER,
                is_voicemail INTEGER,
                via_number TEXT,
                transcription TEXT,
                block_reason INTEGER,
                call_screening_app_name TEXT,
                call_screening_component_name TEXT,
                post_dial_digits TEXT,
                add_for_all_users INTEGER,
                missed_reason INTEGER,
                priority INTEGER,
                subject TEXT,
                last_modified INTEGER,
                composer_photo_uri TEXT,
                location INTEGER,
                oem_call_tag TEXT,
                oem_blob BLOB
            )
            """
        )
        # Insert out of _id order to verify deterministic ordering by _id ascending.
        conn.execute(
            """
            INSERT INTO calls VALUES (
                25, '+15550190002', 1735689700456, 0, 3, 2,
                'sub-2', 'com.android.phone/.TelephonyConnectionService', 'acct-2', 1,
                'Synthetic City, ST', 'US', 'Synthetic Contact B', 2, 'Mobile',
                1, 0, 0, '+15550199999', NULL,
                0, 'Synthetic Screen App', 'com.example.screen/.Service', '',
                1, 2, 0, NULL, 1735689705000, NULL, 10, 'oem-b', X'CAFE'
            )
            """
        )
        conn.execute(
            """
            INSERT INTO calls VALUES (
                10, '+15550190001', 1735689600123, 185, 1, 1,
                '1', 'com.android.phone/.TelephonyConnectionService', 'acct-1', 3,
                'Metropolis, NY', 'US', 'Synthetic Contact A', 1, 'Home',
                0, 1, 1, '', 'Voicemail transcription 😀\nLine 2',
                0, NULL, NULL, '#123',
                1, 0, 1, 'Quarterly sync', 1735689800000, 'content://call_composer/1', 10,
                'oem-a', X'BEEF'
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def test_fixture_a_conventional_schema_metadata_and_contract_materialization(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "calllog.db"
    orig_db.parent.mkdir()
    _create_full_call_log_db(orig_db)
    orig_sha = calculate_sha256(orig_db)

    reg = EvidenceRegistry()
    view = _stage_baseline_view(orig_db, tmp_path / "case_a", registry=reg)
    result = parse_android_call_log_view(view, registry=reg, user_id=0)

    assert result.outcome is OperationOutcome.SUCCESS
    assert result.integrity_status is EvidenceIntegrityStatus.VERIFIED
    assert result.parser_name == CALL_LOG_PARSER_NAME
    assert result.parser_version == CALL_LOG_PARSER_VERSION
    assert result.evidence_view_kind == "main_baseline"
    assert result.open_parameters == (("mode", "ro"),)
    assert result.rows_discovered == 2
    assert result.rows_parsed == 2
    assert result.rows_partially_parsed == 0
    assert result.rows_rejected == 0
    assert result.schema_summary is not None
    assert result.schema_summary.unknown_columns == ("oem_call_tag", "oem_blob")
    assert any("unknown Call Log column" in w for w in result.warnings)

    # Deterministic ordering by _id (10 before 25)
    assert [r.call_id for r in result.records] == [10, 25]
    r10, r25 = result.records

    assert r10.raw_type == 1
    assert r10.type_label == "INCOMING_TYPE"
    assert r10.raw_presentation == 1
    assert r10.presentation_label == "PRESENTATION_ALLOWED"
    assert r10.number == "+15550190001"
    assert r10.name == "Synthetic Contact A"
    assert r10.transcription == "Voicemail transcription 😀\nLine 2"
    assert r10.subject == "Quarterly sync"
    assert r10.post_dial_digits == "#123"
    assert r10.composer_photo_uri == "content://call_composer/1"
    assert r10.extra_raw_columns == (("oem_blob", b"\xbe\xef"), ("oem_call_tag", "oem-a"))
    assert r10.duration == CallLogDurationValue(
        raw_value=185,
        raw_field_name="calls.duration",
        unit=TimestampUnit.SECONDS,
        seconds=185,
        status="VALID_DURATION",
    )

    assert r10.occurrence_timestamp.raw_value == 1735689600123
    assert r10.occurrence_timestamp.unit is TimestampUnit.MILLISECONDS
    assert r10.occurrence_timestamp.normalized_utc == datetime(
        2025, 1, 1, 0, 0, 0, 123000, tzinfo=timezone.utc
    )
    assert r10.last_modified_timestamp is not None
    assert r10.last_modified_timestamp.raw_value == 1735689800000
    assert r10.last_modified_timestamp.normalized_utc == datetime(
        2025, 1, 1, 0, 3, 20, 0, tzinfo=timezone.utc
    )

    assert r25.raw_type == 3
    assert r25.type_label == "MISSED_TYPE"
    assert r25.raw_presentation == 2
    assert r25.presentation_label == "PRESENTATION_RESTRICTED"
    assert r25.duration.status == "ZERO_DURATION"
    assert r25.duration.seconds == 0
    assert r25.call_screening_app_name == "Synthetic Screen App"

    # Contract conversion & sensitive-field exclusion
    timeline_entries = result.to_timeline_entries()
    events = result.to_events()
    assert len(timeline_entries) == 4
    assert len(events) == 2
    assert events[0].event_kind == "android.call_log.incoming_type"
    assert events[0].primary_timestamp == r10.occurrence_timestamp
    assert events[1].event_kind == "android.call_log.missed_type"

    for serialized in (to_json(timeline_entries), to_json(events), to_json(result.audit_record)):
        for sensitive in (
            "+15550190001",
            "+15550190002",
            "Synthetic Contact A",
            "Voicemail transcription",
            "Quarterly sync",
            "Metropolis, NY",
            "content://call_composer/1",
        ):
            assert sensitive not in serialized

    result_json = to_json(result)
    for prohibited in PROHIBITED_FORENSIC_FIELDS:
        assert prohibited not in result_json

    assert result.audit_record.operation_type == "parse_android_call_log"
    assert result.audit_record.outcome is OperationOutcome.SUCCESS
    assert calculate_sha256(orig_db) == orig_sha


def test_fixture_b_minimal_schema_and_missing_optional_columns(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "calllog.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute("CREATE TABLE calls (_id INTEGER PRIMARY KEY, date INTEGER, type INTEGER)")
        conn.execute("INSERT INTO calls (_id, date, type) VALUES (1, 1735689600000, 2)")
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_b")
    result = parse_android_call_log_view(view)

    assert result.outcome is OperationOutcome.SUCCESS
    assert result.rows_parsed == 1
    assert result.schema_summary is not None
    assert result.schema_summary.missing_required_columns == ()
    assert result.schema_summary.missing_important_columns == ("number", "duration")
    assert any("Important Call Log column(s) absent" in w for w in result.warnings)
    assert any("Optional Call Log column(s) absent" in w for w in result.warnings)

    rec = result.records[0]
    assert rec.number_column_present is False
    assert rec.duration_column_present is False
    assert rec.last_modified_column_present is False
    assert rec.number is None
    assert rec.duration.status == "COLUMN_ABSENT"
    assert rec.duration.unit is TimestampUnit.SECONDS
    assert rec.duration.seconds is None
    assert rec.last_modified_timestamp is None
    assert rec.last_modified_timeline_entry_id is None
    assert len(rec.to_timeline_entries()) == 1


def test_fixture_c_timestamps_zero_null_negative_malformed_and_overflow(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "calllog.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute(
            "CREATE TABLE calls (_id INTEGER PRIMARY KEY, date, last_modified, type INTEGER)"
        )
        rows = [
            (1, 1735689600500, 1735689605000, 1),  # valid positive Unix ms
            (2, 0, 0, 2),                          # zero timestamps
            (3, None, None, 3),                    # NULL timestamps
            (4, -5000, -1000, 1),                  # negative pre-1970 ms
            (5, "not-a-timestamp", None, 2),       # malformed string
            (6, 9_000_000_000_000_000_000, None, 2),  # integer datetime overflow (fits int64)
            (7, 1735689600123.0005, None, 1),      # sub-microsecond fractional value
        ]
        conn.executemany(
            "INSERT INTO calls (_id, date, last_modified, type) VALUES (?, ?, ?, ?)", rows
        )
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_c")

    # Default policy: zero -> UNINTERPRETED
    res_default = parse_android_call_log_view(view)
    assert res_default.outcome is OperationOutcome.PARTIAL
    by_id = {r.call_id: r for r in res_default.records}

    assert by_id[1].row_status is CallLogRowStatus.PARSED
    assert by_id[1].occurrence_timestamp.status is TimestampInterpretationStatus.VALID_NUMERIC
    assert by_id[1].occurrence_timestamp.normalized_utc == datetime(
        2025, 1, 1, 0, 0, 0, 500000, tzinfo=timezone.utc
    )

    assert by_id[2].row_status is CallLogRowStatus.PARSED
    assert by_id[2].occurrence_timestamp.raw_value == 0
    assert by_id[2].occurrence_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED
    assert by_id[2].occurrence_timestamp.normalized_utc is None
    assert by_id[2].last_modified_timestamp is not None
    assert by_id[2].last_modified_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED

    assert by_id[3].row_status is CallLogRowStatus.PARSED
    assert by_id[3].occurrence_timestamp.status is TimestampInterpretationStatus.NULL
    assert by_id[3].occurrence_timestamp.normalized_utc is None
    assert any("SQL NULL" in w for w in by_id[3].warnings)

    assert by_id[4].row_status is CallLogRowStatus.PARSED
    assert by_id[4].occurrence_timestamp.raw_value == -5000
    assert by_id[4].occurrence_timestamp.normalized_utc == datetime(
        1969, 12, 31, 23, 59, 55, 0, tzinfo=timezone.utc
    )
    assert any("negative raw value" in w for w in by_id[4].warnings)

    assert by_id[5].row_status is CallLogRowStatus.PARTIALLY_PARSED
    assert by_id[5].occurrence_timestamp.raw_value == "not-a-timestamp"
    assert by_id[5].occurrence_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED

    assert by_id[6].row_status is CallLogRowStatus.PARTIALLY_PARSED
    assert by_id[6].occurrence_timestamp.raw_value == 9_000_000_000_000_000_000
    assert by_id[6].occurrence_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED

    assert by_id[7].row_status is CallLogRowStatus.PARTIALLY_PARSED
    assert by_id[7].occurrence_timestamp.raw_value == 1735689600123.0005
    assert by_id[7].occurrence_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED

    # Explicit SENTINEL policy for zero
    res_sentinel = parse_android_call_log_view(
        view,
        date_zero_policy=ZeroTimestampPolicy.SENTINEL,
        last_modified_zero_policy=ZeroTimestampPolicy.SENTINEL,
    )
    by_id_sent = {r.call_id: r for r in res_sentinel.records}
    assert by_id_sent[2].occurrence_timestamp.status is TimestampInterpretationStatus.ZERO_SENTINEL
    assert by_id_sent[2].last_modified_timestamp is not None
    assert (
        by_id_sent[2].last_modified_timestamp.status is TimestampInterpretationStatus.ZERO_SENTINEL
    )


def test_fixture_d_duration_semantics_and_no_timestamp_conversion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orig_db = tmp_path / "originals" / "calllog.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute(
            "CREATE TABLE calls (_id INTEGER PRIMARY KEY, date INTEGER, duration, type INTEGER)"
        )
        rows = [
            (1, 1735689600000, 3600, 1),       # valid seconds
            (2, 1735689601000, 0, 3),          # zero seconds
            (3, 1735689602000, None, 3),       # NULL duration
            (4, 1735689603000, -15, 2),        # negative duration
            (5, 1735689604000, "45s", 2),      # malformed string
            (6, 1735689605000, (1 << 63) - 1, 1),  # very large int64 max seconds
            (7, 1735689606000, 12.5, 1),       # non-integer float duration
        ]
        conn.executemany(
            "INSERT INTO calls (_id, date, duration, type) VALUES (?, ?, ?, ?)", rows
        )
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_d")

    observed_fields: list[str] = []
    real_interpret = call_log_mod.interpret_timestamp

    def _spy_interpret_timestamp(**kwargs):
        observed_fields.append(kwargs["raw_field_name"])
        return real_interpret(**kwargs)

    monkeypatch.setattr(call_log_mod, "interpret_timestamp", _spy_interpret_timestamp)

    result = parse_android_call_log_view(view)
    assert result.outcome is OperationOutcome.PARTIAL
    assert all("duration" not in field for field in observed_fields)
    assert observed_fields == ["calls.date"] * 7

    by_id = {r.call_id: r for r in result.records}
    assert by_id[1].duration.status == "VALID_DURATION"
    assert by_id[1].duration.seconds == 3600
    assert by_id[1].duration.unit is TimestampUnit.SECONDS

    assert by_id[2].duration.status == "ZERO_DURATION"
    assert by_id[2].duration.seconds == 0

    assert by_id[3].duration.status == "NULL"
    assert by_id[3].duration.seconds is None

    assert by_id[4].duration.status == "NEGATIVE_DURATION"
    assert by_id[4].duration.raw_value == -15
    assert by_id[4].duration.seconds is None
    assert any("negative raw value" in w for w in by_id[4].warnings)

    assert by_id[5].row_status is CallLogRowStatus.PARTIALLY_PARSED
    assert by_id[5].duration.status == "UNINTERPRETED"
    assert by_id[5].duration.raw_value == "45s"
    assert by_id[5].duration.seconds is None

    assert by_id[6].duration.status == "VALID_DURATION"
    assert by_id[6].duration.seconds == (1 << 63) - 1
    assert by_id[6].duration.unit is TimestampUnit.SECONDS

    assert by_id[7].row_status is CallLogRowStatus.PARTIALLY_PARSED
    assert by_id[7].duration.status == "UNINTERPRETED"
    assert by_id[7].duration.raw_value == 12.5
    assert by_id[7].duration.seconds is None


def test_fixture_e_call_types_and_presentations(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "calllog.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute(
            "CREATE TABLE calls (_id INTEGER PRIMARY KEY, date INTEGER, type, presentation)"
        )
        rows = [
            (idx, 1735689600000 + idx, call_type, 1)
            for idx, call_type in enumerate(sorted(ANDROID_CALL_TYPE_LABELS), start=1)
        ]
        rows.extend(
            [
                (20, 1735689600100, 99, 77),        # unknown type and presentation ints
                (21, 1735689600101, None, 1),       # NULL type -> rejected
                (22, 1735689600102, "INCOMING", 1), # malformed type -> rejected
                (23, 1735689600103, 1, "ALLOWED"),  # malformed presentation -> partially parsed
                (24, 1735689600104, 1, None),       # NULL presentation -> parsed
            ]
        )
        conn.executemany(
            "INSERT INTO calls (_id, date, type, presentation) VALUES (?, ?, ?, ?)", rows
        )
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_e")
    result = parse_android_call_log_view(view)

    assert result.outcome is OperationOutcome.PARTIAL
    assert result.rows_discovered == 12
    assert result.rows_rejected == 2
    by_id = {r.call_id: r for r in result.records}

    for idx, call_type in enumerate(sorted(ANDROID_CALL_TYPE_LABELS), start=1):
        assert by_id[idx].raw_type == call_type
        assert by_id[idx].type_label == ANDROID_CALL_TYPE_LABELS[call_type]
        assert by_id[idx].presentation_label == ANDROID_CALL_PRESENTATION_LABELS[1]

    # Unknown integers preserved without mapping to known categories
    assert by_id[20].row_status is CallLogRowStatus.PARSED
    assert by_id[20].raw_type == 99
    assert by_id[20].type_label is None
    assert by_id[20].raw_presentation == 77
    assert by_id[20].presentation_label is None
    assert any("Unknown Android call type" in w for w in by_id[20].warnings)
    assert any("Unknown Android call presentation" in w for w in by_id[20].warnings)

    # Malformed presentation -> partially parsed without leaking string
    assert by_id[23].row_status is CallLogRowStatus.PARTIALLY_PARSED
    assert by_id[23].raw_presentation is None
    assert "ALLOWED" not in " ".join(by_id[23].errors)

    # NULL presentation -> valid
    assert by_id[24].row_status is CallLogRowStatus.PARSED
    assert by_id[24].raw_presentation is None
    assert by_id[24].presentation_label is None

    # Rejected type rows preserved in rejections
    rej_locators = {r.row_locator for r in result.rejections}
    assert rej_locators == {"sqlite:calls:_id=21", "sqlite:calls:_id=22"}


def test_fixture_f_invalid_and_empty_schemas(tmp_path: Path) -> None:
    # 1. Missing 'calls' table
    db_missing = tmp_path / "missing.db"
    c = sqlite3.connect(db_missing)
    c.execute("CREATE TABLE other (_id INTEGER PRIMARY KEY)")
    c.commit()
    c.close()
    res_missing = parse_android_call_log_view(_stage_baseline_view(db_missing, tmp_path / "s1"))
    assert res_missing.outcome is OperationOutcome.FAILED
    assert res_missing.schema_summary is None

    # 2. Missing required columns
    db_no_date = tmp_path / "no_date.db"
    c = sqlite3.connect(db_no_date)
    c.execute("CREATE TABLE calls (_id INTEGER PRIMARY KEY, type INTEGER)")
    c.commit()
    c.close()
    res_no_date = parse_android_call_log_view(_stage_baseline_view(db_no_date, tmp_path / "s2"))
    assert res_no_date.outcome is OperationOutcome.FAILED
    assert res_no_date.schema_summary is not None
    assert res_no_date.schema_summary.missing_required_columns == ("date",)

    # 3. 'calls' defined as VIEW instead of TABLE
    db_view = tmp_path / "view_calls.db"
    c = sqlite3.connect(db_view)
    c.execute("CREATE TABLE raw_calls (_id INTEGER PRIMARY KEY, date INTEGER, type INTEGER)")
    c.execute("CREATE VIEW calls AS SELECT * FROM raw_calls")
    c.commit()
    c.close()
    res_view = parse_android_call_log_view(_stage_baseline_view(db_view, tmp_path / "s3"))
    assert res_view.outcome is OperationOutcome.FAILED

    # 4. Empty valid calls table
    db_empty = tmp_path / "empty.db"
    c = sqlite3.connect(db_empty)
    c.execute("CREATE TABLE calls (_id INTEGER PRIMARY KEY, date INTEGER, type INTEGER)")
    c.commit()
    c.close()
    res_empty = parse_android_call_log_view(_stage_baseline_view(db_empty, tmp_path / "s4"))
    assert res_empty.outcome is OperationOutcome.SUCCESS
    assert res_empty.rows_discovered == 0
    assert res_empty.records == ()


def test_fixture_g_calllog_shadow_and_declared_foreign_key_orphans(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "calllog.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute("CREATE TABLE locations (_id INTEGER PRIMARY KEY, latitude REAL)")
        conn.execute("INSERT INTO locations (_id, latitude) VALUES (1, 10.0)")
        conn.execute(
            """
            CREATE TABLE calllog_shadow (
                _id INTEGER PRIMARY KEY,
                date INTEGER,
                type INTEGER,
                shadow_only_col TEXT
            )
            """
        )
        conn.execute(
            "INSERT INTO calllog_shadow VALUES (999, 1735689600000, 1, 'should-not-merge')"
        )
        conn.execute(
            """
            CREATE TABLE calls (
                _id INTEGER PRIMARY KEY,
                date INTEGER,
                type INTEGER,
                location INTEGER REFERENCES locations(_id)
            )
            """
        )
        conn.execute("INSERT INTO calls (_id, date, type, location) VALUES (1, 1735689600000, 1, 1)")
        conn.execute("INSERT INTO calls (_id, date, type, location) VALUES (2, 1735689605000, 2, 99)")
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_g")
    result = parse_android_call_log_view(view)

    assert result.outcome is OperationOutcome.SUCCESS
    assert result.schema_summary is not None
    assert result.schema_summary.shadow_table_observed is True
    assert [r.call_id for r in result.records] == [1, 2]
    assert any("calllog_shadow" in w for w in result.warnings)
    assert len(result.relationship_warnings) == 1
    assert "sqlite:calls:_id=2" in result.relationship_warnings[0]
    assert "locations._id" in result.relationship_warnings[0]


def test_fixture_h_malformed_rows_and_sensitive_value_redaction(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "calllog.db"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.execute(
            "CREATE TABLE calls (_id, number, name, transcription, date, duration, type)"
        )
        # Non-int PK, duplicate PK, unsupported BLOB date, bad optional types with sensitive text
        conn.executemany(
            "INSERT INTO calls VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (None, "+15559990001", "Alice Secret", "Private secret text", 1735689600000, 10, 1),
                (1, "+15559990002", "Bob Secret", "Should stay parsed", 1735689601000, 20, 2),
                (1, "+15559990003", "Dup Secret", "Dup row", 1735689602000, 30, 1),
                (2, "+15559990004", "Blob Date", "Blob text", b"\x00\x01", 40, 1),
                (3, b"bad-num-bytes", 12345, "Valid transcription", 1735689603000, "bad-dur", 1),
            ],
        )
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "case_h")
    result = parse_android_call_log_view(view)

    assert result.outcome is OperationOutcome.PARTIAL
    assert result.rows_discovered == 5
    assert result.rows_parsed == 1
    assert result.rows_partially_parsed == 1
    assert result.rows_rejected == 3

    by_id = {r.call_id: r for r in result.records}
    assert by_id[1].row_status is CallLogRowStatus.PARSED
    assert by_id[3].row_status is CallLogRowStatus.PARTIALLY_PARSED

    # Sensitive values must never leak into errors, warnings, rejections, or audit logs
    operational_blob = " ".join(
        [
            *result.warnings,
            *result.errors,
            *(r.error for r in result.rejections),
            to_json(result.audit_record),
        ]
    )
    for secret in (
        "+15559990001",
        "+15559990002",
        "+15559990003",
        "+15559990004",
        "Alice Secret",
        "Bob Secret",
        "Dup Secret",
        "Private secret text",
        "Valid transcription",
    ):
        assert secret not in operational_blob


def test_fixture_i_wal_dual_view_immutability_and_tamper_rejection(tmp_path: Path) -> None:
    orig_dir = tmp_path / "originals"
    orig_dir.mkdir()
    orig_db = orig_dir / "calllog.db"

    conn = sqlite3.connect(orig_db)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE calls (_id INTEGER PRIMARY KEY, number TEXT, date INTEGER, duration INTEGER, type INTEGER)")
        conn.execute("INSERT INTO calls VALUES (1, '+15550100001', 1735689600000, 12, 1)")
        conn.commit()
    finally:
        conn.close()

    # Create WAL-committed record without checkpointing
    conn_wal = sqlite3.connect(orig_db)
    try:
        conn_wal.execute("PRAGMA wal_autocheckpoint=0")
        conn_wal.execute("INSERT INTO calls VALUES (2, '+15550100002', 1735689610000, 45, 2)")
        conn_wal.commit()
        orig_wal = orig_dir / "calllog.db-wal"
        orig_shm = orig_dir / "calllog.db-shm"
        assert orig_wal.exists()
        assert orig_wal.stat().st_size > 0

        pre_orig_db_sha = calculate_sha256(orig_db)
        pre_orig_wal_sha = calculate_sha256(orig_wal)
        pre_orig_shm_sha = calculate_sha256(orig_shm) if orig_shm.exists() else None

        reg = EvidenceRegistry()
        acq_dir = tmp_path / "acq"
        grp = acquire_sqlite_group(orig_db, acq_dir, registry=reg, create_dest_dir=True)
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

        # Verify prepared view hashes remain unchanged after parsing
        pre_base_view_sha = calculate_sha256(Path(baseline_view.main_db_path))
        pre_wal_view_db_sha = calculate_sha256(Path(wal_view.main_db_path))
        assert wal_view.wal_path is not None
        pre_wal_view_wal_sha = calculate_sha256(Path(wal_view.wal_path))

        # Parse both views while WAL connection is open; original & views stay untouched
        res_base = parse_android_call_log_view(baseline_view, registry=reg)
        res_wal = parse_android_call_log_view(wal_view, registry=reg)

        assert res_base.outcome is OperationOutcome.SUCCESS
        assert res_wal.outcome is OperationOutcome.SUCCESS
        assert [r.call_id for r in res_base.records] == [1]
        assert res_base.records[0].provenance.storage_origin is StorageOrigin.SQLITE_MAIN

        assert [r.call_id for r in res_wal.records] == [1, 2]
        assert all(
            r.provenance.storage_origin is StorageOrigin.UNKNOWN for r in res_wal.records
        )
        assert calculate_sha256(orig_db) == pre_orig_db_sha
        assert calculate_sha256(orig_wal) == pre_orig_wal_sha
        if pre_orig_shm_sha is not None:
            assert calculate_sha256(orig_shm) == pre_orig_shm_sha
        assert calculate_sha256(Path(baseline_view.main_db_path)) == pre_base_view_sha
        assert calculate_sha256(Path(wal_view.main_db_path)) == pre_wal_view_db_sha
        assert calculate_sha256(Path(wal_view.wal_path)) == pre_wal_view_wal_sha
    finally:
        conn_wal.close()

    # Raw Path input is rejected
    with pytest.raises(TypeError):
        parse_android_call_log_view(orig_db)  # type: ignore[arg-type]

    # Tampered view file is rejected as FAILED
    tampered_path = Path(baseline_view.main_db_path)
    tampered_path.write_bytes(b"corrupted-not-sqlite")
    res_tampered = parse_android_call_log_view(baseline_view, registry=reg)
    assert res_tampered.outcome is OperationOutcome.FAILED

    # UNVERIFIED artifact in registry is rejected as UNVERIFIED
    unv_db = tmp_path / "unverified.db"
    c = sqlite3.connect(unv_db)
    c.execute("CREATE TABLE calls (_id INTEGER PRIMARY KEY, date INTEGER, type INTEGER)")
    c.commit()
    c.close()
    unv_sha = calculate_sha256(unv_db)
    unv_art = Artifact(
        artifact_id=artifact_id({"file": "unverified.db", "sha256": unv_sha}),
        logical_name="unverified.db",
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
    res_unv = parse_android_call_log_view(unv_view, registry=unv_reg)
    assert res_unv.outcome is OperationOutcome.UNVERIFIED


def test_fixture_j_determinism_and_provenance_hash_sensitivity(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "calllog.db"
    orig_db.parent.mkdir()
    _create_full_call_log_db(orig_db)

    view_a = _stage_baseline_view(orig_db, tmp_path / "det_a")
    res_1 = parse_android_call_log_view(view_a)
    res_2 = parse_android_call_log_view(view_a)

    assert [r.event_id for r in res_1.records] == [r.event_id for r in res_2.records]
    assert [r.occurrence_timeline_entry_id for r in res_1.records] == [
        r.occurrence_timeline_entry_id for r in res_2.records
    ]
    assert [r.last_modified_timeline_entry_id for r in res_1.records] == [
        r.last_modified_timeline_entry_id for r in res_2.records
    ]
    assert res_1.schema_summary is not None and res_2.schema_summary is not None
    assert res_1.schema_summary.schema_digest == res_2.schema_summary.schema_digest

    # Distinct source artifact ID produces distinct deterministic IDs
    other_db = tmp_path / "originals" / "calllog_copy.db"
    other_db.write_bytes(orig_db.read_bytes())
    view_b = _stage_baseline_view(other_db, tmp_path / "det_b")
    res_b = parse_android_call_log_view(view_b)
    assert res_b.records[0].event_id != res_1.records[0].event_id
