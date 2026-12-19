"""Synthetic unit tests for WP4.3.4 Android Notification History Format Inspection."""

from __future__ import annotations

from pathlib import Path

import pytest

from chronoforensics.contracts.enums import EvidenceIntegrityStatus, StorageOrigin
from chronoforensics.contracts.identifiers import artifact_id
from chronoforensics.contracts.models import Artifact, PROHIBITED_FORENSIC_FIELDS, to_json
from chronoforensics.core.evidence_registry import EvidenceRegistry
from chronoforensics.core.integrity import OperationOutcome, calculate_sha256
from chronoforensics.parsers.android import (
    NOTIFICATION_HISTORY_PARSER_NAME,
    NOTIFICATION_HISTORY_PARSER_VERSION,
    NotificationHistoryFormatStatus,
    inspect_android_notification_history_directory,
    inspect_android_notification_history_file,
)


def _encode_varint(value: int) -> bytes:
    parts = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            parts.append(byte | 0x80)
        else:
            parts.append(byte)
            return bytes(parts)


def _pb_varint_field(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


def _pb_len_field(field_num: int, payload: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(payload)) + payload


def _pb_i64_field(field_num: int, raw8: bytes) -> bytes:
    assert len(raw8) == 8
    return _encode_varint((field_num << 3) | 1) + raw8


def test_notification_history_valid_wire_identification_and_no_speculative_records(
    tmp_path: Path,
) -> None:
    pb_file = tmp_path / "1735689600000"
    payload = (
        _pb_varint_field(1, 1735689600123)
        + _pb_len_field(2, b"com.example.pkg")
        + _pb_i64_field(99, b"\x01\x02\x03\x04\x05\x06\x07\x08")
        + _pb_varint_field(150, 42)  # unknown high field number
    )
    pb_file.write_bytes(payload)
    orig_sha = calculate_sha256(pb_file)

    art = Artifact(
        artifact_id=artifact_id({"file": pb_file.name, "sha256": orig_sha}),
        logical_name=pb_file.name,
        sha256_digest=orig_sha,
        byte_size=len(payload),
        storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
        user_id=0,
    )
    reg = EvidenceRegistry()
    reg.register_artifact(art)

    res = inspect_android_notification_history_file(
        pb_file, artifact=art, registry=reg, user_id=0
    )

    assert res.outcome is OperationOutcome.UNVERIFIED
    assert (
        res.format_status
        is NotificationHistoryFormatStatus.PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE
    )
    assert res.schema_status == "UNAVAILABLE_PROTOBUF_SCHEMA"
    assert res.parser_name == NOTIFICATION_HISTORY_PARSER_NAME
    assert res.parser_version == NOTIFICATION_HISTORY_PARSER_VERSION
    assert res.integrity_status is EvidenceIntegrityStatus.VERIFIED
    assert res.sha256_digest == orig_sha
    assert res.byte_size == len(payload)
    assert res.user_id == 0
    assert res.wire_tag_count == 4
    assert [(f.field_number, f.wire_type_name, f.occurrence_count) for f in res.observed_wire_fields] == [
        (1, "VARINT", 1),
        (2, "LEN", 1),
        (99, "I64", 1),
        (150, "VARINT", 1),
    ]
    assert res.decoded_records == ()
    assert calculate_sha256(pb_file) == orig_sha

    # Ensure raw host path is not leaked into public audit parameters or warnings
    res_json = to_json(res)
    assert str(tmp_path) not in res_json
    for prohibited in PROHIBITED_FORENSIC_FIELDS:
        assert prohibited not in res_json


def test_notification_history_empty_missing_unsupported_and_truncated(tmp_path: Path) -> None:
    # 1. Empty file
    empty_file = tmp_path / "empty_hist"
    empty_file.write_bytes(b"")
    res_empty = inspect_android_notification_history_file(empty_file, user_id=0)
    assert res_empty.outcome is OperationOutcome.UNVERIFIED
    assert res_empty.format_status is NotificationHistoryFormatStatus.EMPTY_FILE
    assert res_empty.decoded_records == ()

    # 2. Missing file
    missing_file = tmp_path / "does_not_exist"
    res_missing = inspect_android_notification_history_file(missing_file, user_id=0)
    assert res_missing.outcome is OperationOutcome.FAILED
    assert res_missing.format_status is NotificationHistoryFormatStatus.MISSING_FILE
    assert res_missing.integrity_status is EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    assert res_missing.decoded_records == ()

    # 3. Unsupported formats (SQLite, XML, JSON)
    sqlite_file = tmp_path / "fake_sqlite"
    sqlite_file.write_bytes(b"SQLite format 3\x00" + b"\x00" * 32)
    res_sqlite = inspect_android_notification_history_file(sqlite_file)
    assert res_sqlite.outcome is OperationOutcome.FAILED
    assert res_sqlite.format_status is NotificationHistoryFormatStatus.UNSUPPORTED_FORMAT

    xml_file = tmp_path / "fake_xml"
    xml_file.write_text("<?xml version='1.0'?><history/>", encoding="utf-8")
    res_xml = inspect_android_notification_history_file(xml_file)
    assert res_xml.outcome is OperationOutcome.FAILED
    assert res_xml.format_status is NotificationHistoryFormatStatus.UNSUPPORTED_FORMAT

    # 4. Truncated length-delimited protobuf wire stream
    trunc_file = tmp_path / "truncated_pb"
    trunc_file.write_bytes(_encode_varint((1 << 3) | 2) + _encode_varint(50) + b"short")
    res_trunc = inspect_android_notification_history_file(trunc_file)
    assert res_trunc.outcome is OperationOutcome.FAILED
    assert res_trunc.format_status is NotificationHistoryFormatStatus.TRUNCATED_OR_MALFORMED_WIRE
    assert res_trunc.decoded_records == ()

    # 5. Unsupported wire type (6)
    bad_wire = tmp_path / "bad_wire_pb"
    bad_wire.write_bytes(_encode_varint((1 << 3) | 6))
    res_bad_wire = inspect_android_notification_history_file(bad_wire)
    assert res_bad_wire.outcome is OperationOutcome.FAILED
    assert res_bad_wire.format_status is NotificationHistoryFormatStatus.TRUNCATED_OR_MALFORMED_WIRE


def test_notification_history_hash_mismatch_and_user_boundary(tmp_path: Path) -> None:
    pb_file = tmp_path / "hist_user10"
    data = _pb_varint_field(1, 12345)
    pb_file.write_bytes(data)
    actual_sha = calculate_sha256(pb_file)
    wrong_sha = "0" * 64

    res_mismatch = inspect_android_notification_history_file(
        pb_file, expected_sha256=wrong_sha, user_id=10
    )
    assert res_mismatch.outcome is OperationOutcome.FAILED
    assert res_mismatch.integrity_status is EvidenceIntegrityStatus.FAILED
    assert res_mismatch.decoded_records == ()

    # User boundary conflict between Artifact.user_id and explicit user_id
    art_u0 = Artifact(
        artifact_id=artifact_id({"file": pb_file.name, "sha256": actual_sha}),
        logical_name=pb_file.name,
        sha256_digest=actual_sha,
        byte_size=len(data),
        storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
        user_id=0,
    )
    with pytest.raises(ValueError):
        inspect_android_notification_history_file(pb_file, artifact=art_u0, user_id=10)


def test_notification_history_multiple_files_and_user_directory_isolation(
    tmp_path: Path,
) -> None:
    user0_dir = tmp_path / "system_ce" / "0" / "notification_history" / "history"
    user0_dir.mkdir(parents=True)
    nested_dir = user0_dir / "nested_should_not_recurse"
    nested_dir.mkdir()
    (nested_dir / "ignored").write_bytes(_pb_varint_field(1, 999))

    f1 = user0_dir / "1735689600000"
    f2 = user0_dir / "1735693200000"
    b1 = _pb_varint_field(1, 100) + _pb_len_field(2, b"alpha")
    b2 = _pb_varint_field(1, 200) + _pb_len_field(3, b"beta")
    f1.write_bytes(b1)
    f2.write_bytes(b2)
    s1 = calculate_sha256(f1)
    s2 = calculate_sha256(f2)

    batch = inspect_android_notification_history_directory(
        user0_dir,
        user_id=0,
        expected_digests={f1.name: s1, f2.name: s2},
    )

    assert batch.outcome is OperationOutcome.UNVERIFIED
    assert batch.user_id == 0
    assert batch.files_inspected == 2
    assert batch.decoded_records == ()
    assert [r.file_name for r in batch.file_results] == ["1735689600000", "1735693200000"]
    assert all(
        r.format_status
        is NotificationHistoryFormatStatus.PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE
        for r in batch.file_results
    )
    assert any("profile boundaries" in w for w in batch.warnings)
    assert calculate_sha256(f1) == s1
    assert calculate_sha256(f2) == s2

    # Empty directory returns UNVERIFIED without claiming feature was disabled
    empty_dir = tmp_path / "empty_history_dir"
    empty_dir.mkdir()
    empty_batch = inspect_android_notification_history_directory(empty_dir, user_id=10)
    assert empty_batch.outcome is OperationOutcome.UNVERIFIED
    assert empty_batch.files_inspected == 0
    assert empty_batch.decoded_records == ()
