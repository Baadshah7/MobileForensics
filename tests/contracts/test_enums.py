"""Tests for Python 3.10-compatible shared contract enumerations."""

import json
import pytest

from chronoforensics.contracts.enums import (
    ClockBaselineStatus,
    EvidenceIntegrityStatus,
    MarkerObservationStatus,
    StorageOrigin,
    SubMicrosecondPolicy,
    TemporalRelationshipType,
    TimestampEpoch,
    TimestampInterpretationStatus,
    TimestampUnit,
    ZeroTimestampPolicy,
)


def test_timestamp_interpretation_status_values() -> None:
    assert [m.value for m in TimestampInterpretationStatus] == [
        "VALID_NUMERIC",
        "NULL",
        "ZERO_SENTINEL",
        "UNINTERPRETED",
    ]
    assert TimestampInterpretationStatus("VALID_NUMERIC") is TimestampInterpretationStatus.VALID_NUMERIC
    assert isinstance(TimestampInterpretationStatus.NULL, str)


def test_timestamp_unit_and_epoch_values() -> None:
    assert [m.value for m in TimestampUnit] == [
        "SECONDS",
        "MILLISECONDS",
        "MICROSECONDS",
        "UNKNOWN",
    ]
    assert [m.value for m in TimestampEpoch] == [
        "UNIX_1970",
        "WEBKIT_1601",
        "UNKNOWN",
    ]


def test_evidence_and_storage_origin_values() -> None:
    assert {m.value for m in EvidenceIntegrityStatus} == {
        "VERIFIED",
        "UNVERIFIED",
        "FAILED",
        "ABSENT_UNOBSERVED",
    }
    assert {m.value for m in StorageOrigin} == {
        "SQLITE_MAIN",
        "SQLITE_WAL_COMMITTED",
        "SQLITE_WAL_UNCOMMITTED",
        "SQLITE_SHM",
        "FILESYSTEM_ARTIFACT",
        "UNKNOWN",
    }


def test_temporal_relationship_types() -> None:
    expected = [
        "BEFORE",
        "AFTER",
        "MEETS",
        "OVERLAPS",
        "DURING",
        "CONTAINS",
        "STARTS",
        "FINISHES",
        "UNCERTAIN_ORDERING",
    ]
    assert [m.value for m in TemporalRelationshipType] == expected


def test_marker_and_clock_baseline_enums() -> None:
    assert {m.value for m in MarkerObservationStatus} == {
        "OBSERVED",
        "ABSENT_UNOBSERVED",
        "UNKNOWN",
    }
    assert {m.value for m in ClockBaselineStatus} == {
        "VERIFIED_UTC",
        "UNVERIFIED_RELATIVE_ONLY",
        "UNKNOWN",
    }


def test_zero_and_sub_microsecond_policy_enums() -> None:
    assert [m.value for m in ZeroTimestampPolicy] == [
        "UNINTERPRETED",
        "SENTINEL",
        "VALID_EPOCH",
    ]
    assert [m.value for m in SubMicrosecondPolicy] == [
        "REJECT",
        "ROUND_HALF_EVEN",
        "TRUNCATE",
    ]


@pytest.mark.parametrize(
    ("enum_cls", "bad_value"),
    [
        (TimestampInterpretationStatus, "INVALID"),
        (TimestampUnit, "NANOSECONDS"),
        (TimestampEpoch, "MAC_ABSOLUTE"),
        (EvidenceIntegrityStatus, "TAMPERED"),
        (StorageOrigin, "CARVED_FREELIST"),
        (TemporalRelationshipType, "CAUSES"),
        (MarkerObservationStatus, "BFU"),
        (ClockBaselineStatus, "ESTIMATED"),
        (ZeroTimestampPolicy, "ALWAYS_SENTINEL"),
        (SubMicrosecondPolicy, "SILENT_DROP"),
    ],
)
def test_invalid_enum_values_rejected(enum_cls: type, bad_value: str) -> None:
    with pytest.raises(ValueError):
        enum_cls(bad_value)


def test_enums_json_serializable_as_strings() -> None:
    payload = {
        "status": TimestampInterpretationStatus.ZERO_SENTINEL.value,
        "unit": TimestampUnit.MILLISECONDS.value,
        "origin": StorageOrigin.SQLITE_WAL_UNCOMMITTED.value,
    }
    encoded = json.dumps(payload)
    assert '"ZERO_SENTINEL"' in encoded
    assert '"SQLITE_WAL_UNCOMMITTED"' in encoded
