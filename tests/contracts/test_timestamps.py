"""Tests for foundational timestamp preservation and explicit UTC interpretation."""

from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
from decimal import Decimal, localcontext
import pytest

from chronoforensics.contracts.enums import (
    SubMicrosecondPolicy,
    TimestampEpoch,
    TimestampInterpretationStatus,
    TimestampUnit,
    ZeroTimestampPolicy,
)
from chronoforensics.contracts.identifiers import artifact_id
from chronoforensics.contracts.timestamps import (
    TimestampRecord,
    TimestampUncertainty,
    TimezoneDisplayMetadata,
    interpret_timestamp,
)

ART_ID = artifact_id({"name": "mmssms.db", "sha256": "0" * 64})


def test_valid_unix_seconds() -> None:
    rec = interpret_timestamp(
        raw_value=1700000000,
        raw_field_name="date_sent",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.SECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert rec.status is TimestampInterpretationStatus.VALID_NUMERIC
    assert rec.raw_value == 1700000000
    assert rec.raw_field_name == "date_sent"
    assert rec.normalized_utc == datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc)
    assert rec.clock_correction_applied is False


def test_valid_unix_milliseconds() -> None:
    rec = interpret_timestamp(
        raw_value=1700000000123,
        raw_field_name="date",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.MILLISECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert rec.status is TimestampInterpretationStatus.VALID_NUMERIC
    assert rec.raw_value == 1700000000123
    assert rec.normalized_utc == datetime(
        2023, 11, 14, 22, 13, 20, 123000, tzinfo=timezone.utc
    )


def test_valid_unix_and_webkit_microseconds_without_float_precision_loss() -> None:
    # Exact 16-digit WebKit timestamp: 13344473600123456 us since 1601-01-01
    # 13344473600 seconds since 1601-01-01 == 1700000000 seconds since 1970-01-01
    webkit_raw = 13_344_473_600_123_456
    rec_wk = interpret_timestamp(
        raw_value=webkit_raw,
        raw_field_name="visit_time",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.MICROSECONDS,
        epoch=TimestampEpoch.WEBKIT_1601,
    )
    assert rec_wk.status is TimestampInterpretationStatus.VALID_NUMERIC
    assert rec_wk.raw_value == webkit_raw
    assert rec_wk.normalized_utc == datetime(
        2023, 11, 14, 22, 13, 20, 123456, tzinfo=timezone.utc
    )

    unix_us = 1_700_000_000_654_321
    rec_ux = interpret_timestamp(
        raw_value=unix_us,
        raw_field_name="event_us",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.MICROSECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert rec_ux.normalized_utc == datetime(
        2023, 11, 14, 22, 13, 20, 654321, tzinfo=timezone.utc
    )


def test_null_and_zero_timestamp_policies() -> None:
    null_rec = interpret_timestamp(
        raw_value=None,
        raw_field_name="date_sent",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.MILLISECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert null_rec.status is TimestampInterpretationStatus.NULL
    assert null_rec.raw_value is None
    assert null_rec.normalized_utc is None

    # Default policy (unknown sentinel semantics): zero remains UNINTERPRETED
    for zero_val in (0, 0.0, "0", "0.00"):
        default_zero = interpret_timestamp(
            raw_value=zero_val,
            raw_field_name="date_sent",
            source_artifact_id=ART_ID,
            unit=TimestampUnit.MILLISECONDS,
            epoch=TimestampEpoch.UNIX_1970,
        )
        assert default_zero.status is TimestampInterpretationStatus.UNINTERPRETED
        assert default_zero.zero_policy is ZeroTimestampPolicy.UNINTERPRETED
        assert default_zero.raw_value == zero_val
        assert default_zero.normalized_utc is None

    # Explicitly recognized zero sentinel
    for zero_val in (0, 0.0, "0"):
        sentinel_rec = interpret_timestamp(
            raw_value=zero_val,
            raw_field_name="date_sent",
            source_artifact_id=ART_ID,
            unit=TimestampUnit.MILLISECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            zero_policy=ZeroTimestampPolicy.SENTINEL,
        )
        assert sentinel_rec.status is TimestampInterpretationStatus.ZERO_SENTINEL
        assert sentinel_rec.zero_policy is ZeroTimestampPolicy.SENTINEL
        assert sentinel_rec.raw_value == zero_val
        assert sentinel_rec.normalized_utc is None

    # Explicitly authorised valid Unix epoch zero
    valid_epoch_zero = interpret_timestamp(
        raw_value=0,
        raw_field_name="epoch_field",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.SECONDS,
        epoch=TimestampEpoch.UNIX_1970,
        zero_policy=ZeroTimestampPolicy.VALID_EPOCH,
    )
    assert valid_epoch_zero.status is TimestampInterpretationStatus.VALID_NUMERIC
    assert valid_epoch_zero.zero_policy is ZeroTimestampPolicy.VALID_EPOCH
    assert valid_epoch_zero.raw_value == 0
    assert valid_epoch_zero.normalized_utc == datetime(1970, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    # VALID_EPOCH zero with unknown unit or epoch must remain UNINTERPRETED
    uninterp_epoch_zero = interpret_timestamp(
        raw_value="0",
        raw_field_name="epoch_field",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.UNKNOWN,
        epoch=TimestampEpoch.UNIX_1970,
        zero_policy=ZeroTimestampPolicy.VALID_EPOCH,
    )
    assert uninterp_epoch_zero.status is TimestampInterpretationStatus.UNINTERPRETED
    assert uninterp_epoch_zero.raw_value == "0"
    assert uninterp_epoch_zero.normalized_utc is None


def test_unknown_unit_or_epoch_remains_uninterpreted() -> None:
    rec_unknown_unit = interpret_timestamp(
        raw_value=1700000000,
        raw_field_name="ts_col",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.UNKNOWN,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert rec_unknown_unit.status is TimestampInterpretationStatus.UNINTERPRETED
    assert rec_unknown_unit.normalized_utc is None
    assert rec_unknown_unit.raw_value == 1700000000

    rec_unknown_epoch = interpret_timestamp(
        raw_value=1700000000,
        raw_field_name="ts_col",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.SECONDS,
        epoch=TimestampEpoch.UNKNOWN,
    )
    assert rec_unknown_epoch.status is TimestampInterpretationStatus.UNINTERPRETED
    assert rec_unknown_epoch.normalized_utc is None


def test_invalid_numeric_values() -> None:
    for bad_str in ("not-a-timestamp", "", "NaN", "Infinity"):
        rec = interpret_timestamp(
            raw_value=bad_str,
            raw_field_name="raw_ts",
            source_artifact_id=ART_ID,
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
        )
        assert rec.status is TimestampInterpretationStatus.UNINTERPRETED
        assert rec.raw_value == bad_str
        assert rec.normalized_utc is None

    overflow_rec = interpret_timestamp(
        raw_value=99999999999999999999,
        raw_field_name="raw_ts",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.SECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert overflow_rec.status is TimestampInterpretationStatus.UNINTERPRETED
    assert overflow_rec.normalized_utc is None

    with pytest.raises(TypeError):
        interpret_timestamp(
            raw_value=True,  # type: ignore[arg-type]
            raw_field_name="raw_ts",
            source_artifact_id=ART_ID,
        )

    with pytest.raises(ValueError):
        interpret_timestamp(
            raw_value=float("nan"),
            raw_field_name="raw_ts",
            source_artifact_id=ART_ID,
        )


def test_timezone_display_metadata_separated_from_clock_correction() -> None:
    tz_meta = TimezoneDisplayMetadata(
        iana_timezone="Asia/Kolkata",
        utc_offset_seconds=19800,
        source_description="persist.sys.timezone",
    )
    rec = interpret_timestamp(
        raw_value=1700000000,
        raw_field_name="date",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.SECONDS,
        epoch=TimestampEpoch.UNIX_1970,
        display_timezone=tz_meta,
        uncertainty=TimestampUncertainty(before_ms=500, after_ms=500),
    )
    # Timezone metadata does not alter UTC instant or set clock_correction_applied
    assert rec.normalized_utc == datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc)
    assert rec.display_timezone == tz_meta
    assert rec.clock_correction_applied is False
    assert rec.clock_correction_reference is None

    with pytest.raises(FrozenInstanceError):
        rec.raw_value = 0  # type: ignore[misc]


def test_timestamp_record_structural_validation() -> None:
    with pytest.raises(ValueError):
        TimestampRecord(
            raw_value=1700000000,
            raw_field_name="date",
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            source_artifact_id=ART_ID,
            status=TimestampInterpretationStatus.VALID_NUMERIC,
            normalized_utc=datetime(2023, 11, 14, 22, 13, 20),  # naive rejected
        )

    with pytest.raises(ValueError):
        TimestampRecord(
            raw_value=1700000000,
            raw_field_name="date",
            unit=TimestampUnit.UNKNOWN,
            epoch=TimestampEpoch.UNIX_1970,
            source_artifact_id=ART_ID,
            status=TimestampInterpretationStatus.VALID_NUMERIC,
            normalized_utc=datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc),
        )

    with pytest.raises(ValueError):
        TimestampRecord(
            raw_value=None,
            raw_field_name="date",
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            source_artifact_id=ART_ID,
            status=TimestampInterpretationStatus.NULL,
            normalized_utc=datetime(1970, 1, 1, tzinfo=timezone.utc),
        )

    # Zero cannot be forced to VALID_NUMERIC without ZeroTimestampPolicy.VALID_EPOCH
    with pytest.raises(ValueError):
        TimestampRecord(
            raw_value=0,
            raw_field_name="date",
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            source_artifact_id=ART_ID,
            status=TimestampInterpretationStatus.VALID_NUMERIC,
            zero_policy=ZeroTimestampPolicy.UNINTERPRETED,
            normalized_utc=datetime(1970, 1, 1, tzinfo=timezone.utc),
        )

    # ZERO_SENTINEL requires ZeroTimestampPolicy.SENTINEL
    with pytest.raises(ValueError):
        TimestampRecord(
            raw_value=0,
            raw_field_name="date",
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            source_artifact_id=ART_ID,
            status=TimestampInterpretationStatus.ZERO_SENTINEL,
            zero_policy=ZeroTimestampPolicy.UNINTERPRETED,
        )

    # Direct VALID_NUMERIC rejects non-numeric raw_value and mismatched normalized_utc
    with pytest.raises(ValueError):
        TimestampRecord(
            raw_value="not-a-number",
            raw_field_name="date",
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            source_artifact_id=ART_ID,
            status=TimestampInterpretationStatus.VALID_NUMERIC,
            normalized_utc=datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc),
        )

    with pytest.raises(ValueError):
        TimestampRecord(
            raw_value=1700000000,
            raw_field_name="date",
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            source_artifact_id=ART_ID,
            status=TimestampInterpretationStatus.VALID_NUMERIC,
            normalized_utc=datetime(1999, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
        )

    with pytest.raises(ValueError):
        TimestampRecord(
            raw_value="1700000000.1234567",
            raw_field_name="date",
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            source_artifact_id=ART_ID,
            status=TimestampInterpretationStatus.VALID_NUMERIC,
            normalized_utc=datetime(2023, 11, 14, 22, 13, 20, 123457, tzinfo=timezone.utc),
            sub_microsecond_policy=SubMicrosecondPolicy.REJECT,
        )

    with pytest.raises(TypeError):
        TimestampRecord(
            raw_value=None,
            raw_field_name="date",
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            source_artifact_id=ART_ID,
            status=TimestampInterpretationStatus.NULL,
            display_timezone="Asia/Kolkata",  # type: ignore[arg-type]
        )

    with pytest.raises(ValueError):
        TimestampRecord(
            raw_value=None,
            raw_field_name="date",
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            source_artifact_id=ART_ID,
            status=TimestampInterpretationStatus.UNINTERPRETED,
        )


def test_interpret_timestamp_runtime_type_validation() -> None:
    with pytest.raises(TypeError):
        interpret_timestamp(
            raw_value=1700000000,
            raw_field_name="ts",
            source_artifact_id=ART_ID,
            unit="SECONDS",  # type: ignore[arg-type]
            epoch=TimestampEpoch.UNIX_1970,
        )

    with pytest.raises(TypeError):
        interpret_timestamp(
            raw_value=1700000000,
            raw_field_name="ts",
            source_artifact_id=ART_ID,
            unit=TimestampUnit.SECONDS,
            epoch="INVALID_EPOCH",  # type: ignore[arg-type]
        )

    with pytest.raises(TypeError):
        interpret_timestamp(
            raw_value=0,
            raw_field_name="ts",
            source_artifact_id=ART_ID,
            zero_policy="SENTINEL",  # type: ignore[arg-type]
        )

    with pytest.raises(TypeError):
        interpret_timestamp(
            raw_value=1700000000,
            raw_field_name="ts",
            source_artifact_id=ART_ID,
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            sub_microsecond_policy="TRUNCATE",  # type: ignore[arg-type]
        )

    with pytest.raises(TypeError):
        interpret_timestamp(
            raw_value=1700000000,
            raw_field_name="ts",
            source_artifact_id=ART_ID,
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            display_timezone="UTC",  # type: ignore[arg-type]
        )


def test_decimal_precision_negative_boundary_and_overflow() -> None:
    # Negative values (before epoch)
    neg_sec = interpret_timestamp(
        raw_value=-1,
        raw_field_name="ts",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.SECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert neg_sec.normalized_utc == datetime(1969, 12, 31, 23, 59, 59, tzinfo=timezone.utc)

    neg_us = interpret_timestamp(
        raw_value=-1,
        raw_field_name="ts",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.MICROSECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert neg_us.normalized_utc == datetime(
        1969, 12, 31, 23, 59, 59, 999999, tzinfo=timezone.utc
    )

    # Sub-microsecond default policy REJECT preserves raw value and avoids silent loss
    sub_us_rejected = interpret_timestamp(
        raw_value="1700000000.1234567",
        raw_field_name="ts",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.SECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert sub_us_rejected.status is TimestampInterpretationStatus.UNINTERPRETED
    assert sub_us_rejected.raw_value == "1700000000.1234567"
    assert sub_us_rejected.normalized_utc is None

    # Explicit ROUND_HALF_EVEN and TRUNCATE policies on positive and negative fractions
    sub_us_rounded = interpret_timestamp(
        raw_value="1700000000.1234567",
        raw_field_name="ts",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.SECONDS,
        epoch=TimestampEpoch.UNIX_1970,
        sub_microsecond_policy=SubMicrosecondPolicy.ROUND_HALF_EVEN,
    )
    assert sub_us_rounded.status is TimestampInterpretationStatus.VALID_NUMERIC
    assert sub_us_rounded.normalized_utc == datetime(
        2023, 11, 14, 22, 13, 20, 123457, tzinfo=timezone.utc
    )

    sub_us_trunc_neg = interpret_timestamp(
        raw_value="-1.9",
        raw_field_name="ts",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.MICROSECONDS,
        epoch=TimestampEpoch.UNIX_1970,
        sub_microsecond_policy=SubMicrosecondPolicy.TRUNCATE,
    )
    assert sub_us_trunc_neg.status is TimestampInterpretationStatus.VALID_NUMERIC
    assert sub_us_trunc_neg.normalized_utc == datetime(
        1969, 12, 31, 23, 59, 59, 999999, tzinfo=timezone.utc
    )

    # Immune to external global Decimal context precision reduction
    with localcontext() as ctx:
        ctx.prec = 4
        rec_prec = interpret_timestamp(
            raw_value=13_344_473_600_123_456,
            raw_field_name="visit_time",
            source_artifact_id=ART_ID,
            unit=TimestampUnit.MICROSECONDS,
            epoch=TimestampEpoch.WEBKIT_1601,
        )
        assert rec_prec.normalized_utc == datetime(
            2023, 11, 14, 22, 13, 20, 123456, tzinfo=timezone.utc
        )

    # Datetime boundaries (min & max representable UTC instants) and overflow/underflow
    max_dt = datetime(9999, 12, 31, 23, 59, 59, 999999, tzinfo=timezone.utc)
    max_us = int((Decimal("253402300799") * 1_000_000) + 999999)
    max_rec = interpret_timestamp(
        raw_value=max_us,
        raw_field_name="ts",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.MICROSECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert max_rec.normalized_utc == max_dt

    underflow = interpret_timestamp(
        raw_value=-62135596801,
        raw_field_name="ts",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.SECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert underflow.status is TimestampInterpretationStatus.UNINTERPRETED
    assert underflow.raw_value == -62135596801
    assert underflow.normalized_utc is None

    huge_overflow = interpret_timestamp(
        raw_value=10**30,
        raw_field_name="ts",
        source_artifact_id=ART_ID,
        unit=TimestampUnit.SECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )
    assert huge_overflow.status is TimestampInterpretationStatus.UNINTERPRETED
    assert huge_overflow.raw_value == 10**30
    assert huge_overflow.normalized_utc is None

    for sci_val in ("1e100", "1e1000000", "1e-100"):
        sci_rec = interpret_timestamp(
            raw_value=sci_val,
            raw_field_name="ts",
            source_artifact_id=ART_ID,
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
        )
        assert sci_rec.status is TimestampInterpretationStatus.UNINTERPRETED
        assert sci_rec.raw_value == sci_val
        assert sci_rec.normalized_utc is None


def test_sub_microsecond_rounding_ties_and_truncate_toward_zero() -> None:
    tie_cases = [
        ("0.0000005", datetime(1970, 1, 1, 0, 0, 0, 0, tzinfo=timezone.utc)),
        ("0.0000015", datetime(1970, 1, 1, 0, 0, 0, 2, tzinfo=timezone.utc)),
        ("0.0000025", datetime(1970, 1, 1, 0, 0, 0, 2, tzinfo=timezone.utc)),
        ("-0.0000015", datetime(1969, 12, 31, 23, 59, 59, 999998, tzinfo=timezone.utc)),
        ("-0.0000025", datetime(1969, 12, 31, 23, 59, 59, 999998, tzinfo=timezone.utc)),
    ]
    for raw_val, expected in tie_cases:
        rec = interpret_timestamp(
            raw_value=raw_val,
            raw_field_name="ts",
            source_artifact_id=ART_ID,
            unit=TimestampUnit.SECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            sub_microsecond_policy=SubMicrosecondPolicy.ROUND_HALF_EVEN,
        )
        assert rec.status is TimestampInterpretationStatus.VALID_NUMERIC
        assert rec.normalized_utc == expected
        assert rec.raw_value == raw_val

    trunc_cases = [
        ("1.9", datetime(1970, 1, 1, 0, 0, 0, 1, tzinfo=timezone.utc)),
        ("-0.9", datetime(1970, 1, 1, 0, 0, 0, 0, tzinfo=timezone.utc)),
        ("-1.9", datetime(1969, 12, 31, 23, 59, 59, 999999, tzinfo=timezone.utc)),
    ]
    for raw_val, expected in trunc_cases:
        rec = interpret_timestamp(
            raw_value=raw_val,
            raw_field_name="ts",
            source_artifact_id=ART_ID,
            unit=TimestampUnit.MICROSECONDS,
            epoch=TimestampEpoch.UNIX_1970,
            sub_microsecond_policy=SubMicrosecondPolicy.TRUNCATE,
        )
        assert rec.status is TimestampInterpretationStatus.VALID_NUMERIC
        assert rec.normalized_utc == expected
