"""Synthetic unit tests for WP4.3.5 Android UsageStats & UsageEvents Inspection."""

from __future__ import annotations

from pathlib import Path

import pytest

from chronoforensics.contracts.enums import (
    EvidenceIntegrityStatus,
    MarkerObservationStatus,
    StorageOrigin,
    TimestampEpoch,
    TimestampInterpretationStatus,
    TimestampUnit,
)
from chronoforensics.contracts.identifiers import artifact_id
from chronoforensics.contracts.models import Artifact, PROHIBITED_FORENSIC_FIELDS, to_json
from chronoforensics.core.evidence_registry import EvidenceRegistry
from chronoforensics.core.integrity import OperationOutcome, calculate_sha256
from chronoforensics.parsers.android import (
    INSPECTED_INTERNAL_USER_UNLOCKED_EVENT_TYPE,
    USAGE_STATS_PARSER_NAME,
    USAGE_STATS_PARSER_VERSION,
    UsageStatsFormatStatus,
    evaluate_user_unlocked_observation,
    inspect_android_usage_events_file,
    inspect_android_usage_stats_aggregate_file,
    inspect_android_usage_stats_directory,
    preserve_raw_usage_event_code,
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


def test_component_a_and_b_generic_protobuf_wire_and_xml_gate_to_unverified(
    tmp_path: Path,
) -> None:
    # Generic binary protobuf wire stream (NOT claimed as an Android IntervalStatsProto fixture)
    pb_file = tmp_path / "generic_wire.bin"
    pb_bytes = _pb_varint_field(1, 1735689600000) + _pb_len_field(2, b"synthetic-opaque")
    pb_file.write_bytes(pb_bytes)
    pb_sha = calculate_sha256(pb_file)

    reg = EvidenceRegistry()
    art_pb = Artifact(
        artifact_id=artifact_id({"file": pb_file.name, "sha256": pb_sha}),
        logical_name=pb_file.name,
        sha256_digest=pb_sha,
        byte_size=len(pb_bytes),
        storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
        user_id=0,
    )
    reg.register_artifact(art_pb)

    agg_res = inspect_android_usage_stats_aggregate_file(
        pb_file, artifact=art_pb, registry=reg, user_id=0
    )
    ev_res = inspect_android_usage_events_file(
        pb_file, artifact=art_pb, registry=reg, user_id=0
    )

    assert agg_res.component_kind == "usage_stats_aggregate"
    assert ev_res.component_kind == "usage_events"
    assert agg_res.outcome is OperationOutcome.UNVERIFIED
    assert ev_res.outcome is OperationOutcome.UNVERIFIED
    assert agg_res.format_status is UsageStatsFormatStatus.PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE
    assert ev_res.format_status is UsageStatsFormatStatus.PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE
    assert agg_res.aggregate_records == ()
    assert ev_res.usage_events == ()
    assert agg_res.timestamp_interpretation_status is TimestampInterpretationStatus.UNINTERPRETED
    assert agg_res.timestamp_unit is TimestampUnit.UNKNOWN
    assert agg_res.timestamp_epoch is TimestampEpoch.UNKNOWN
    assert ev_res.timestamp_interpretation_status is TimestampInterpretationStatus.UNINTERPRETED
    assert agg_res.wire_tag_count == 2
    assert calculate_sha256(pb_file) == pb_sha

    # Generic structural XML fixture (NOT claimed as an Android-compatible UsageStats XML schema)
    xml_file = tmp_path / "generic_structure.xml"
    xml_file.write_text("<root><entry attr='val'/></root>", encoding="utf-8")
    xml_sha = calculate_sha256(xml_file)
    xml_res = inspect_android_usage_stats_aggregate_file(
        xml_file, expected_sha256=xml_sha, user_id=0
    )
    assert xml_res.outcome is OperationOutcome.UNVERIFIED
    assert xml_res.format_status is UsageStatsFormatStatus.XML_WELL_FORMED_SCHEMA_UNAVAILABLE
    assert xml_res.xml_summary is not None
    assert xml_res.xml_summary.root_tag == "root"
    assert xml_res.xml_summary.element_count == 2
    assert xml_res.aggregate_records == ()
    assert calculate_sha256(xml_file) == xml_sha

    # Deterministic repeated inspection & no host path leakage
    agg_res_2 = inspect_android_usage_stats_aggregate_file(
        pb_file, artifact=art_pb, registry=reg, user_id=0
    )
    assert agg_res.artifact_id == agg_res_2.artifact_id
    assert agg_res.format_status == agg_res_2.format_status
    assert agg_res.sha256_digest == agg_res_2.sha256_digest
    assert agg_res.observed_wire_fields == agg_res_2.observed_wire_fields
    assert agg_res.audit_record.parameters == agg_res_2.audit_record.parameters
    assert agg_res.limitations == agg_res_2.limitations
    assert str(tmp_path) not in to_json(agg_res)
    assert str(tmp_path) not in to_json(ev_res)


def test_empty_missing_unsupported_malformed_and_integrity_failures(tmp_path: Path) -> None:
    # 1. Empty file
    empty_file = tmp_path / "empty_file"
    empty_file.write_bytes(b"")
    res_empty = inspect_android_usage_events_file(empty_file, user_id=0)
    assert res_empty.outcome is OperationOutcome.UNVERIFIED
    assert res_empty.format_status is UsageStatsFormatStatus.EMPTY_FILE
    assert res_empty.usage_events == ()

    # 2. Missing file
    res_missing = inspect_android_usage_stats_aggregate_file(tmp_path / "absent_file", user_id=0)
    assert res_missing.outcome is OperationOutcome.FAILED
    assert res_missing.format_status is UsageStatsFormatStatus.MISSING_FILE
    assert res_missing.integrity_status is EvidenceIntegrityStatus.ABSENT_UNOBSERVED

    # 3. Unsupported SQLite / JSON formats
    sq_file = tmp_path / "not_usagestats.db"
    sq_file.write_bytes(b"SQLite format 3\x00" + b"\x00" * 32)
    res_sq = inspect_android_usage_stats_aggregate_file(sq_file)
    assert res_sq.outcome is OperationOutcome.FAILED
    assert res_sq.format_status is UsageStatsFormatStatus.UNSUPPORTED_FORMAT

    # 4. Unsafe XML DOCTYPE rejected and malformed XML rejected
    dtd_xml = tmp_path / "dtd.xml"
    dtd_xml.write_text("<!DOCTYPE foo><foo/>", encoding="utf-8")
    res_dtd = inspect_android_usage_stats_aggregate_file(dtd_xml)
    assert res_dtd.outcome is OperationOutcome.FAILED
    assert res_dtd.format_status is UsageStatsFormatStatus.TRUNCATED_OR_MALFORMED_CONTENT

    # 5. Truncated protobuf wire stream
    trunc_pb = tmp_path / "trunc.bin"
    trunc_pb.write_bytes(_encode_varint((1 << 3) | 2) + _encode_varint(99) + b"abc")
    res_trunc = inspect_android_usage_events_file(trunc_pb)
    assert res_trunc.outcome is OperationOutcome.FAILED
    assert res_trunc.format_status is UsageStatsFormatStatus.TRUNCATED_OR_MALFORMED_CONTENT

    # 6. Evidence hash mismatch
    valid_pb = tmp_path / "valid.bin"
    valid_pb.write_bytes(_pb_varint_field(1, 5))
    res_mismatch = inspect_android_usage_events_file(valid_pb, expected_sha256="f" * 64)
    assert res_mismatch.outcome is OperationOutcome.FAILED
    assert res_mismatch.integrity_status is EvidenceIntegrityStatus.FAILED


def test_user_profile_separation_and_directory_isolation(tmp_path: Path) -> None:
    u0_dir = tmp_path / "usagestats" / "0" / "daily"
    u0_dir.mkdir(parents=True)
    sub_dir = u0_dir / "nested_bucket"
    sub_dir.mkdir()
    (sub_dir / "ignored_nested").write_bytes(_pb_varint_field(1, 777))

    f1 = u0_dir / "1735689600000"
    f2 = u0_dir / "1735776000000"
    f1.write_bytes(_pb_varint_field(1, 10))
    f2.write_bytes(_pb_varint_field(1, 20))
    s1 = calculate_sha256(f1)
    s2 = calculate_sha256(f2)

    dir_res = inspect_android_usage_stats_directory(
        u0_dir, user_id=0, expected_digests={f1.name: s1, f2.name: s2}
    )
    assert dir_res.outcome is OperationOutcome.UNVERIFIED
    assert dir_res.parser_name == USAGE_STATS_PARSER_NAME
    assert dir_res.parser_version == USAGE_STATS_PARSER_VERSION
    assert dir_res.user_id == 0
    assert dir_res.files_inspected == 2
    assert len(dir_res.aggregate_inspections) == 2
    assert len(dir_res.event_inspections) == 2
    assert [r.file_name for r in dir_res.aggregate_inspections] == [f1.name, f2.name]
    assert any("profile boundaries" in w for w in dir_res.warnings)
    assert calculate_sha256(f1) == s1
    assert calculate_sha256(f2) == s2

    # User ID mismatch rejected
    art_u10 = Artifact(
        artifact_id=artifact_id({"file": f1.name, "sha256": s1}),
        logical_name=f1.name,
        sha256_digest=s1,
        byte_size=f1.stat().st_size,
        storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
        user_id=10,
    )
    with pytest.raises(ValueError):
        inspect_android_usage_events_file(f1, artifact=art_u10, user_id=0)


def test_mandatory_semantic_regression_guardrails(tmp_path: Path) -> None:
    # 1. Missing USER_UNLOCKED never establishes BFU, locked state, deletion, or AFU
    missing_marker = evaluate_user_unlocked_observation(
        observed=False, unrelated_app_events_present=True
    )
    assert missing_marker.marker_status is MarkerObservationStatus.ABSENT_UNOBSERVED
    assert missing_marker.bfu_established is False
    assert missing_marker.afu_established is False
    assert missing_marker.locked_state_established is False
    assert missing_marker.deletion_or_tampering_established is False
    assert missing_marker.human_identity_established is False

    # 2. Observed USER_UNLOCKED=28 never implies human identity or universal BFU/AFU
    obs_marker = evaluate_user_unlocked_observation(
        observed=True, raw_event_type=INSPECTED_INTERNAL_USER_UNLOCKED_EVENT_TYPE
    )
    assert obs_marker.marker_status is MarkerObservationStatus.OBSERVED
    assert obs_marker.raw_event_type == 28
    assert obs_marker.bfu_established is False
    assert obs_marker.human_identity_established is False
    assert obs_marker.semantic_status == "UNVERIFIED_VERSION_SEMANTICS"

    # 3. Unknown event integers remain preserved verbatim without invented labels
    unk = preserve_raw_usage_event_code(999)
    assert unk.raw_event_type == 999
    assert unk.decoded_label is None
    assert unk.is_verified_mapping is False

    # 4. Empty directory / missing UsageEvents do not prove inactivity or no reboot
    empty_dir = tmp_path / "empty_usagestats"
    empty_dir.mkdir()
    empty_res = inspect_android_usage_stats_directory(empty_dir, user_id=0)
    assert empty_res.outcome is OperationOutcome.UNVERIFIED
    assert empty_res.files_inspected == 0
    assert any("never prove inactivity" in lim for lim in empty_res.limitations)
    assert any("BFU/AFU" in lim for lim in empty_res.limitations)
    assert any("continuous foreground activity" in lim for lim in empty_res.limitations)
    assert any("human interaction" in lim for lim in empty_res.limitations)

    # 5. No prohibited forensic score fields exist anywhere in serialized outputs
    pb_file = tmp_path / "sample.bin"
    pb_file.write_bytes(_pb_varint_field(1, 1))
    agg_json = to_json(inspect_android_usage_stats_aggregate_file(pb_file, user_id=0))
    ev_json = to_json(inspect_android_usage_events_file(pb_file, user_id=0))
    for blob in (agg_json, ev_json, to_json(empty_res)):
        for prohibited in PROHIBITED_FORENSIC_FIELDS:
            assert prohibited not in blob
