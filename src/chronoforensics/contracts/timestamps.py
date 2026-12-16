"""Foundational timestamp representation and explicit UTC normalization.

Key forensic invariants enforced by this module:
    1. Raw timestamp values, field names, units, and source artifact IDs are
       always preserved without silent mutation.
    2. Unknown units or unknown epochs are never guessed; such timestamps
       remain ``UNINTERPRETED``.
    3. ``None`` is classified as ``NULL``, never Unix epoch.
    4. Numeric zero (``0``, ``0.0``, ``"0"``) is NOT universally classified as
       a sentinel: unless explicitly authorised via ``ZeroTimestampPolicy``,
       zero remains ``UNINTERPRETED`` and is never silently converted to epoch.
    5. Timezone/display metadata is strictly separated from device clock
       correction; no global clock offset is applied implicitly.
    6. Conversion uses exact integer / ``Decimal`` arithmetic inside an
       isolated 64-digit Decimal context, and sub-microsecond inputs default to
       ``SubMicrosecondPolicy.REJECT`` to avoid silent precision loss.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import (
    Decimal,
    DecimalException,
    InvalidOperation,
    ROUND_DOWN,
    ROUND_HALF_EVEN,
    localcontext,
)
import math
from typing import Union

from chronoforensics.contracts.enums import (
    SubMicrosecondPolicy,
    TimestampEpoch,
    TimestampInterpretationStatus,
    TimestampUnit,
    ZeroTimestampPolicy,
)
from chronoforensics.contracts.identifiers import validate_identifier

RawTimestampValue = Union[int, float, str, None]

_UNIX_EPOCH_UTC = datetime(1970, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
_WEBKIT_EPOCH_UTC = datetime(1601, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

_EPOCH_ORIGINS: dict[TimestampEpoch, datetime] = {
    TimestampEpoch.UNIX_1970: _UNIX_EPOCH_UTC,
    TimestampEpoch.WEBKIT_1601: _WEBKIT_EPOCH_UTC,
}

_UNIT_TO_MICROSECONDS_SCALE: dict[TimestampUnit, int] = {
    TimestampUnit.SECONDS: 1_000_000,
    TimestampUnit.MILLISECONDS: 1_000,
    TimestampUnit.MICROSECONDS: 1,
}


class _SubMicrosecondRejectedError(ValueError):
    """Internal error signaling sub-microsecond input under SubMicrosecondPolicy.REJECT."""


@dataclass(frozen=True)
class TimezoneDisplayMetadata:
    """Display/local-civil timezone context, independent of clock correction.

    Changing or recording a timezone affects local display interpretation only;
    it does not imply that the device clock was manipulated or corrected.
    """

    iana_timezone: str | None = None
    utc_offset_seconds: int | None = None
    source_description: str | None = None

    def __post_init__(self) -> None:
        if self.iana_timezone is not None:
            if not isinstance(self.iana_timezone, str) or not self.iana_timezone.strip():
                raise ValueError("iana_timezone cannot be empty/whitespace when provided.")
        if self.utc_offset_seconds is not None:
            if isinstance(self.utc_offset_seconds, bool) or not isinstance(
                self.utc_offset_seconds, int
            ):
                raise TypeError("utc_offset_seconds must be an int or None.")
            # Standard civil UTC offsets fall within [-12h, +14h] (+/-50400s);
            # allow up to +/-86400s exclusive as a structural sanity bound.
            if not (-86400 < self.utc_offset_seconds < 86400):
                raise ValueError(
                    f"utc_offset_seconds out of valid structural range: {self.utc_offset_seconds}"
                )
        if self.source_description is not None:
            if not isinstance(self.source_description, str) or not self.source_description.strip():
                raise ValueError("source_description cannot be empty/whitespace when provided.")


@dataclass(frozen=True)
class TimestampUncertainty:
    """Symmetric or asymmetric uncertainty bounds (in milliseconds) around a timestamp."""

    before_ms: int = 0
    after_ms: int = 0

    def __post_init__(self) -> None:
        for field_name, val in (("before_ms", self.before_ms), ("after_ms", self.after_ms)):
            if isinstance(val, bool) or not isinstance(val, int):
                raise TypeError(f"{field_name} must be an integer.")
            if val < 0:
                raise ValueError(f"{field_name} must be non-negative, got {val}.")


def _to_finite_decimal(raw_value: int | float | str) -> Decimal:
    """Convert raw numeric int, finite float, or numeric string to finite Decimal."""
    if isinstance(raw_value, bool):
        raise TypeError("Boolean is not a numeric timestamp.")
    if isinstance(raw_value, int):
        return Decimal(raw_value)
    if isinstance(raw_value, float):
        if not math.isfinite(raw_value):
            raise ValueError(f"Non-finite float value: {raw_value!r}")
        return Decimal(str(raw_value))
    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            raise ValueError("Empty string is not numeric.")
        try:
            dec = Decimal(stripped)
        except InvalidOperation as exc:
            raise ValueError(f"String is not a valid decimal number: {raw_value!r}") from exc
        if not dec.is_finite():
            raise ValueError(f"Non-finite numeric string: {raw_value!r}")
        return dec
    raise TypeError(f"Unsupported type for numeric timestamp conversion: {type(raw_value).__name__}")


def _is_numeric_zero(raw_value: RawTimestampValue) -> bool:
    """Return True if raw_value is numeric zero (0, 0.0, or numeric '0' string)."""
    if raw_value is None or isinstance(raw_value, bool):
        return False
    if isinstance(raw_value, (int, float)):
        return math.isfinite(raw_value) and raw_value == 0
    if isinstance(raw_value, str):
        try:
            dec = _to_finite_decimal(raw_value)
        except (ValueError, TypeError):
            return False
        return dec == 0
    return False


def _convert_decimal_to_utc(
    numeric_decimal: Decimal,
    unit: TimestampUnit,
    epoch: TimestampEpoch,
    sub_microsecond_policy: SubMicrosecondPolicy,
) -> tuple[datetime, bool]:
    """Shared exact Decimal-to-UTC conversion used by both factory and validator."""
    if unit not in _UNIT_TO_MICROSECONDS_SCALE:
        raise ValueError(f"Unsupported or unknown TimestampUnit for conversion: {unit!r}")
    if epoch not in _EPOCH_ORIGINS:
        raise ValueError(f"Unsupported or unknown TimestampEpoch for conversion: {epoch!r}")
    if not isinstance(sub_microsecond_policy, SubMicrosecondPolicy):
        raise TypeError("sub_microsecond_policy must be a SubMicrosecondPolicy.")

    scale = _UNIT_TO_MICROSECONDS_SCALE[unit]
    with localcontext() as ctx:
        # Isolate precision from external global Decimal context mutations.
        ctx.prec = max(64, len(str(numeric_decimal)) + 16)
        scaled = numeric_decimal * scale
        has_sub_us = scaled != scaled.to_integral_value(rounding=ROUND_DOWN)

        if has_sub_us and sub_microsecond_policy == SubMicrosecondPolicy.REJECT:
            raise _SubMicrosecondRejectedError(
                "Timestamp contains sub-microsecond fraction and "
                "sub_microsecond_policy=REJECT."
            )

        if sub_microsecond_policy == SubMicrosecondPolicy.TRUNCATE:
            rounding_mode = ROUND_DOWN
        elif sub_microsecond_policy == SubMicrosecondPolicy.ROUND_HALF_EVEN:
            rounding_mode = ROUND_HALF_EVEN
        else:
            rounding_mode = ROUND_HALF_EVEN

        total_microseconds = int(scaled.to_integral_value(rounding=rounding_mode))

    epoch_origin = _EPOCH_ORIGINS[epoch]
    whole_seconds, rem_microseconds = divmod(total_microseconds, 1_000_000)
    delta = timedelta(seconds=whole_seconds, microseconds=rem_microseconds)
    normalized_utc = epoch_origin + delta
    return normalized_utc, has_sub_us


@dataclass(frozen=True)
class TimestampRecord:
    """Immutable forensic timestamp preserving raw evidence and explicit interpretation."""

    raw_value: RawTimestampValue
    raw_field_name: str
    unit: TimestampUnit
    epoch: TimestampEpoch
    source_artifact_id: str
    status: TimestampInterpretationStatus
    normalized_utc: datetime | None = None
    zero_policy: ZeroTimestampPolicy = ZeroTimestampPolicy.UNINTERPRETED
    display_timezone: TimezoneDisplayMetadata | None = None
    uncertainty: TimestampUncertainty = TimestampUncertainty()
    clock_correction_applied: bool = False
    clock_correction_reference: str | None = None
    interpretation_method: str = "uninterpreted"
    interpretation_note: str | None = None
    sub_microsecond_policy: SubMicrosecondPolicy = SubMicrosecondPolicy.REJECT

    def __post_init__(self) -> None:
        if isinstance(self.raw_value, bool):
            raise TypeError("raw_value cannot be a boolean.")
        if isinstance(self.raw_value, float) and not math.isfinite(self.raw_value):
            raise ValueError(
                f"raw_value cannot be non-finite float ({self.raw_value!r}); "
                "represent non-finite inputs as strings or reject before construction."
            )
        if self.raw_value is not None and not isinstance(self.raw_value, (int, float, str)):
            raise TypeError(
                f"raw_value must be int, float, str, or None; got {type(self.raw_value).__name__}"
            )
        if not isinstance(self.raw_field_name, str) or not self.raw_field_name.strip():
            raise ValueError("raw_field_name must be a non-empty string.")
        if not isinstance(self.unit, TimestampUnit):
            raise TypeError("unit must be a TimestampUnit.")
        if not isinstance(self.epoch, TimestampEpoch):
            raise TypeError("epoch must be a TimestampEpoch.")
        validate_identifier(self.source_artifact_id, expected_prefix="art_")
        if not isinstance(self.status, TimestampInterpretationStatus):
            raise TypeError("status must be a TimestampInterpretationStatus.")
        if not isinstance(self.zero_policy, ZeroTimestampPolicy):
            raise TypeError("zero_policy must be a ZeroTimestampPolicy.")
        if not isinstance(self.sub_microsecond_policy, SubMicrosecondPolicy):
            raise TypeError("sub_microsecond_policy must be a SubMicrosecondPolicy.")
        if self.display_timezone is not None and not isinstance(
            self.display_timezone, TimezoneDisplayMetadata
        ):
            raise TypeError("display_timezone must be a TimezoneDisplayMetadata or None.")
        if not isinstance(self.uncertainty, TimestampUncertainty):
            raise TypeError("uncertainty must be a TimestampUncertainty.")
        if not isinstance(self.clock_correction_applied, bool):
            raise TypeError("clock_correction_applied must be a boolean.")
        if self.clock_correction_reference is not None:
            if (
                not isinstance(self.clock_correction_reference, str)
                or not self.clock_correction_reference.strip()
            ):
                raise ValueError(
                    "clock_correction_reference must be a non-empty string when provided."
                )
        if not isinstance(self.interpretation_method, str) or not self.interpretation_method.strip():
            raise ValueError("interpretation_method must be a non-empty string.")
        if self.interpretation_note is not None and not isinstance(self.interpretation_note, str):
            raise TypeError("interpretation_note must be a str or None.")

        is_zero = _is_numeric_zero(self.raw_value)

        if self.status == TimestampInterpretationStatus.VALID_NUMERIC:
            if self.raw_value is None:
                raise ValueError("VALID_NUMERIC timestamp cannot have raw_value=None.")
            if self.unit == TimestampUnit.UNKNOWN:
                raise ValueError("VALID_NUMERIC timestamp cannot have TimestampUnit.UNKNOWN.")
            if self.epoch == TimestampEpoch.UNKNOWN:
                raise ValueError("VALID_NUMERIC timestamp cannot have TimestampEpoch.UNKNOWN.")
            if self.normalized_utc is None:
                raise ValueError("VALID_NUMERIC timestamp requires normalized_utc.")
            if not isinstance(self.normalized_utc, datetime):
                raise TypeError("normalized_utc must be a datetime instance.")
            if self.normalized_utc.tzinfo is None:
                raise ValueError("normalized_utc must be timezone-aware (UTC).")
            if self.normalized_utc.utcoffset() != timedelta(0):
                raise ValueError("normalized_utc must have UTC offset 0.")

            try:
                numeric_decimal = _to_finite_decimal(self.raw_value)
            except (ValueError, TypeError) as exc:
                raise ValueError(
                    f"VALID_NUMERIC timestamp requires a valid finite numeric raw_value: {exc}"
                ) from exc

            if numeric_decimal == 0:
                if self.zero_policy != ZeroTimestampPolicy.VALID_EPOCH:
                    raise ValueError(
                        "Numeric zero cannot be VALID_NUMERIC unless zero_policy is VALID_EPOCH."
                    )
                expected_utc = _EPOCH_ORIGINS[self.epoch]
            else:
                try:
                    expected_utc, _ = _convert_decimal_to_utc(
                        numeric_decimal,
                        self.unit,
                        self.epoch,
                        self.sub_microsecond_policy,
                    )
                except (DecimalException, OverflowError, ValueError) as exc:
                    raise ValueError(
                        f"VALID_NUMERIC timestamp failed conversion consistency check: {exc}"
                    ) from exc

            if self.normalized_utc != expected_utc:
                raise ValueError(
                    "normalized_utc does not match raw_value under the declared "
                    f"unit ({self.unit.value}), epoch ({self.epoch.value}), and "
                    f"sub_microsecond_policy ({self.sub_microsecond_policy.value})."
                )
        else:
            if self.normalized_utc is not None:
                raise ValueError(
                    f"Timestamp with status {self.status.value} must have normalized_utc=None."
                )

        if self.status == TimestampInterpretationStatus.NULL and self.raw_value is not None:
            raise ValueError("NULL status requires raw_value=None.")

        if self.status == TimestampInterpretationStatus.UNINTERPRETED and self.raw_value is None:
            raise ValueError("UNINTERPRETED status cannot be used for NULL (None) raw_value.")

        if self.status == TimestampInterpretationStatus.ZERO_SENTINEL:
            if self.zero_policy != ZeroTimestampPolicy.SENTINEL:
                raise ValueError("ZERO_SENTINEL status requires zero_policy=ZeroTimestampPolicy.SENTINEL.")
            if not is_zero:
                raise ValueError("ZERO_SENTINEL status requires a numeric zero raw_value.")

        if self.clock_correction_reference is not None and not self.clock_correction_applied:
            raise ValueError(
                "clock_correction_reference cannot be set when clock_correction_applied is False."
            )


def interpret_timestamp(
    *,
    raw_value: RawTimestampValue,
    raw_field_name: str,
    source_artifact_id: str,
    unit: TimestampUnit = TimestampUnit.UNKNOWN,
    epoch: TimestampEpoch = TimestampEpoch.UNKNOWN,
    zero_policy: ZeroTimestampPolicy = ZeroTimestampPolicy.UNINTERPRETED,
    sub_microsecond_policy: SubMicrosecondPolicy = SubMicrosecondPolicy.REJECT,
    display_timezone: TimezoneDisplayMetadata | None = None,
    uncertainty: TimestampUncertainty | None = None,
) -> TimestampRecord:
    """Safely interpret a raw timestamp without discarding raw metadata.

    Rules:
        - ``None`` -> ``NULL``.
        - Numeric zero (``0``, ``0.0``, ``"0"``) obeys ``zero_policy``:
            * ``UNINTERPRETED`` (default): preserved as ``UNINTERPRETED`` with
              ``normalized_utc=None`` when sentinel semantics are unknown.
            * ``SENTINEL``: classified as ``ZERO_SENTINEL`` with ``normalized_utc=None``.
            * ``VALID_EPOCH``: normalized to ``epoch`` origin ONLY when ``unit``
              and ``epoch`` are explicitly known (otherwise ``UNINTERPRETED``).
        - Non-numeric strings or out-of-range values -> ``UNINTERPRETED`` with
          explanatory ``interpretation_note``.
        - ``TimestampUnit.UNKNOWN`` or ``TimestampEpoch.UNKNOWN`` -> ``UNINTERPRETED``.
        - Sub-microsecond fractional values follow ``sub_microsecond_policy``:
            * ``REJECT`` (default): preserved as ``UNINTERPRETED`` to prevent
              silent precision loss.
            * ``ROUND_HALF_EVEN``: rounded to nearest microsecond (half-even).
            * ``TRUNCATE``: rounded toward zero (``ROUND_DOWN``) to microsecond.
        - Never applies device clock correction implicitly.
    """
    if not isinstance(unit, TimestampUnit):
        raise TypeError("unit must be a TimestampUnit.")
    if not isinstance(epoch, TimestampEpoch):
        raise TypeError("epoch must be a TimestampEpoch.")
    if not isinstance(zero_policy, ZeroTimestampPolicy):
        raise TypeError("zero_policy must be a ZeroTimestampPolicy.")
    if not isinstance(sub_microsecond_policy, SubMicrosecondPolicy):
        raise TypeError("sub_microsecond_policy must be a SubMicrosecondPolicy.")
    if display_timezone is not None and not isinstance(display_timezone, TimezoneDisplayMetadata):
        raise TypeError("display_timezone must be a TimezoneDisplayMetadata or None.")
    if uncertainty is not None and not isinstance(uncertainty, TimestampUncertainty):
        raise TypeError("uncertainty must be a TimestampUncertainty or None.")

    resolved_uncertainty = uncertainty if uncertainty is not None else TimestampUncertainty()

    if raw_value is None:
        return TimestampRecord(
            raw_value=None,
            raw_field_name=raw_field_name,
            unit=unit,
            epoch=epoch,
            source_artifact_id=source_artifact_id,
            status=TimestampInterpretationStatus.NULL,
            normalized_utc=None,
            zero_policy=zero_policy,
            display_timezone=display_timezone,
            uncertainty=resolved_uncertainty,
            clock_correction_applied=False,
            interpretation_method="null_check",
            interpretation_note="Source field is NULL.",
            sub_microsecond_policy=sub_microsecond_policy,
        )

    if isinstance(raw_value, bool):
        raise TypeError("raw_value cannot be a boolean.")

    if isinstance(raw_value, float) and not math.isfinite(raw_value):
        raise ValueError(f"Non-finite float raw_value is not permitted: {raw_value!r}")

    try:
        numeric_decimal = _to_finite_decimal(raw_value)
    except (ValueError, TypeError) as exc:
        return TimestampRecord(
            raw_value=raw_value,
            raw_field_name=raw_field_name,
            unit=unit,
            epoch=epoch,
            source_artifact_id=source_artifact_id,
            status=TimestampInterpretationStatus.UNINTERPRETED,
            normalized_utc=None,
            zero_policy=zero_policy,
            display_timezone=display_timezone,
            uncertainty=resolved_uncertainty,
            clock_correction_applied=False,
            interpretation_method="numeric_validation_failed",
            interpretation_note=f"Invalid numeric raw value: {exc}",
            sub_microsecond_policy=sub_microsecond_policy,
        )

    if numeric_decimal == 0:
        if zero_policy == ZeroTimestampPolicy.UNINTERPRETED:
            return TimestampRecord(
                raw_value=raw_value,
                raw_field_name=raw_field_name,
                unit=unit,
                epoch=epoch,
                source_artifact_id=source_artifact_id,
                status=TimestampInterpretationStatus.UNINTERPRETED,
                normalized_utc=None,
                zero_policy=zero_policy,
                display_timezone=display_timezone,
                uncertainty=resolved_uncertainty,
                clock_correction_applied=False,
                interpretation_method="zero_uninterpreted",
                interpretation_note=(
                    "Raw value is numeric zero and source/field sentinel semantics "
                    "are not explicitly specified; preserved as UNINTERPRETED."
                ),
                sub_microsecond_policy=sub_microsecond_policy,
            )
        if zero_policy == ZeroTimestampPolicy.SENTINEL:
            return TimestampRecord(
                raw_value=raw_value,
                raw_field_name=raw_field_name,
                unit=unit,
                epoch=epoch,
                source_artifact_id=source_artifact_id,
                status=TimestampInterpretationStatus.ZERO_SENTINEL,
                normalized_utc=None,
                zero_policy=zero_policy,
                display_timezone=display_timezone,
                uncertainty=resolved_uncertainty,
                clock_correction_applied=False,
                interpretation_method="zero_sentinel_explicit",
                interpretation_note=(
                    "Raw value is numeric zero and explicitly classified as "
                    "ZERO_SENTINEL by supplied interpretation context."
                ),
                sub_microsecond_policy=sub_microsecond_policy,
            )
        # ZeroTimestampPolicy.VALID_EPOCH
        if unit == TimestampUnit.UNKNOWN or epoch == TimestampEpoch.UNKNOWN:
            return TimestampRecord(
                raw_value=raw_value,
                raw_field_name=raw_field_name,
                unit=unit,
                epoch=epoch,
                source_artifact_id=source_artifact_id,
                status=TimestampInterpretationStatus.UNINTERPRETED,
                normalized_utc=None,
                zero_policy=zero_policy,
                display_timezone=display_timezone,
                uncertainty=resolved_uncertainty,
                clock_correction_applied=False,
                interpretation_method="missing_unit_or_epoch",
                interpretation_note=(
                    "VALID_EPOCH zero requires explicit unit and epoch "
                    f"(unit={unit.value}, epoch={epoch.value})."
                ),
                sub_microsecond_policy=sub_microsecond_policy,
            )
        epoch_origin = _EPOCH_ORIGINS[epoch]
        return TimestampRecord(
            raw_value=raw_value,
            raw_field_name=raw_field_name,
            unit=unit,
            epoch=epoch,
            source_artifact_id=source_artifact_id,
            status=TimestampInterpretationStatus.VALID_NUMERIC,
            normalized_utc=epoch_origin,
            zero_policy=zero_policy,
            display_timezone=display_timezone,
            uncertainty=resolved_uncertainty,
            clock_correction_applied=False,
            interpretation_method=f"zero_valid_epoch:{epoch.value}:{unit.value}",
            interpretation_note="Numeric zero explicitly authorised as epoch origin.",
            sub_microsecond_policy=sub_microsecond_policy,
        )

    if unit == TimestampUnit.UNKNOWN or epoch == TimestampEpoch.UNKNOWN:
        return TimestampRecord(
            raw_value=raw_value,
            raw_field_name=raw_field_name,
            unit=unit,
            epoch=epoch,
            source_artifact_id=source_artifact_id,
            status=TimestampInterpretationStatus.UNINTERPRETED,
            normalized_utc=None,
            zero_policy=zero_policy,
            display_timezone=display_timezone,
            uncertainty=resolved_uncertainty,
            clock_correction_applied=False,
            interpretation_method="missing_unit_or_epoch",
            interpretation_note=(
                f"Cannot normalize without explicit unit and epoch "
                f"(unit={unit.value}, epoch={epoch.value})."
            ),
            sub_microsecond_policy=sub_microsecond_policy,
        )

    try:
        normalized_utc, has_sub_us = _convert_decimal_to_utc(
            numeric_decimal,
            unit,
            epoch,
            sub_microsecond_policy,
        )
    except _SubMicrosecondRejectedError:
        return TimestampRecord(
            raw_value=raw_value,
            raw_field_name=raw_field_name,
            unit=unit,
            epoch=epoch,
            source_artifact_id=source_artifact_id,
            status=TimestampInterpretationStatus.UNINTERPRETED,
            normalized_utc=None,
            zero_policy=zero_policy,
            display_timezone=display_timezone,
            uncertainty=resolved_uncertainty,
            clock_correction_applied=False,
            interpretation_method="sub_microsecond_rejected",
            interpretation_note=(
                "Timestamp contains sub-microsecond fraction and "
                "sub_microsecond_policy=REJECT; preserved as UNINTERPRETED."
            ),
            sub_microsecond_policy=sub_microsecond_policy,
        )
    except (DecimalException, OverflowError) as exc:
        return TimestampRecord(
            raw_value=raw_value,
            raw_field_name=raw_field_name,
            unit=unit,
            epoch=epoch,
            source_artifact_id=source_artifact_id,
            status=TimestampInterpretationStatus.UNINTERPRETED,
            normalized_utc=None,
            zero_policy=zero_policy,
            display_timezone=display_timezone,
            uncertainty=resolved_uncertainty,
            clock_correction_applied=False,
            interpretation_method="range_overflow",
            interpretation_note=f"Converted timestamp exceeds representable range: {exc}",
            sub_microsecond_policy=sub_microsecond_policy,
        )

    if has_sub_us:
        method = f"decimal_{sub_microsecond_policy.value.lower()}:{epoch.value}:{unit.value}"
        note = (
            f"Sub-microsecond fraction handled with explicit policy "
            f"{sub_microsecond_policy.value}."
        )
    else:
        method = f"decimal_exact:{epoch.value}:{unit.value}"
        note = None

    return TimestampRecord(
        raw_value=raw_value,
        raw_field_name=raw_field_name,
        unit=unit,
        epoch=epoch,
        source_artifact_id=source_artifact_id,
        status=TimestampInterpretationStatus.VALID_NUMERIC,
        normalized_utc=normalized_utc,
        zero_policy=zero_policy,
        display_timezone=display_timezone,
        uncertainty=resolved_uncertainty,
        clock_correction_applied=False,
        interpretation_method=method,
        interpretation_note=note,
        sub_microsecond_policy=sub_microsecond_policy,
    )


__all__ = [
    "RawTimestampValue",
    "TimestampRecord",
    "TimestampUncertainty",
    "TimezoneDisplayMetadata",
    "interpret_timestamp",
]
