"""Foundational frozen data contracts and deterministic serialization.

Only concepts supported by verified WP4.0/WP4.1 decisions, Phase 1 research,
and the six critical audit patches (CRIT-01..CRIT-06) are modeled here.
Domain-specific semantics whose original WP2/WP3 documents are unavailable
(e.g., the 14 correlation rules, 10 contradiction categories, 17 competing
hypothesis templates, and BFU/AFU state classification rules) are explicitly
omitted or deferred.

Forensic safety restrictions:
    The prohibited fields ``authenticity_score``, ``confidence_score``,
    ``tampering_probability``, and ``human_operator_id`` must never appear on
    any contract model.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, fields, is_dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from enum import Enum
import json
import math
from types import MappingProxyType
from typing import Any

from chronoforensics.contracts.enums import (
    ClockBaselineStatus,
    EvidenceIntegrityStatus,
    MarkerObservationStatus,
    StorageOrigin,
    TemporalRelationshipType,
)
from chronoforensics.contracts.identifiers import (
    canonical_encode_value,
    validate_identifier,
)
from chronoforensics.contracts.timestamps import TimestampRecord

PROHIBITED_FORENSIC_FIELDS: frozenset[str] = frozenset(
    {
        "authenticity_score",
        "confidence_score",
        "tampering_probability",
        "human_operator_id",
    }
)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value


def _require_int_or_none(
    value: Any, field_name: str, *, min_value: int | None = None
) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field_name} must be an int or None, got {type(value).__name__}.")
    if min_value is not None and value < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}, got {value}.")
    return value


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{field_name} must be a bool, got {type(value).__name__}.")
    return value


def _validate_sha256_hex(digest: Any, field_name: str = "sha256_digest") -> str:
    if not isinstance(digest, str):
        raise TypeError(f"{field_name} must be a string.")
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise ValueError(f"{field_name} must be a 64-character lowercase hex SHA-256 digest.")
    return digest


def _normalize_id_tuple(
    ids: Iterable[str],
    expected_prefixes: tuple[str, ...],
    field_name: str,
    *,
    allow_empty: bool = False,
) -> tuple[str, ...]:
    if isinstance(ids, (str, bytes)):
        raise TypeError(f"{field_name} must be an iterable of identifier strings, not {type(ids).__name__}.")
    validated: list[str] = []
    for item in ids:
        if not isinstance(item, str):
            raise TypeError(f"{field_name} elements must be strings, got {type(item).__name__}.")
        matched = False
        for prefix in expected_prefixes:
            if item.startswith(prefix):
                validate_identifier(item, expected_prefix=prefix)
                matched = True
                break
        if not matched:
            raise ValueError(
                f"{field_name} element {item!r} must begin with one of {expected_prefixes}."
            )
        validated.append(item)
    unique_sorted = tuple(sorted(set(validated)))
    if not allow_empty and not unique_sorted:
        raise ValueError(f"{field_name} cannot be empty.")
    return unique_sorted


def _normalize_str_tuple(
    values: Iterable[str], field_name: str, *, allow_empty: bool = True, deduplicate_sort: bool = True
) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)):
        raise TypeError(f"{field_name} must be an iterable of strings, not {type(values).__name__}.")
    items = [_require_non_empty_str(v, f"{field_name}[]") for v in values]
    result = tuple(sorted(set(items))) if deduplicate_sort else tuple(items)
    if not allow_empty and not result:
        raise ValueError(f"{field_name} cannot be empty.")
    return result


def _normalize_storage_origins(origins: Iterable[StorageOrigin]) -> tuple[StorageOrigin, ...]:
    if isinstance(origins, (str, bytes)):
        raise TypeError("storage_origins_referenced must be an iterable of StorageOrigin.")
    collected: list[StorageOrigin] = []
    for origin in origins:
        if not isinstance(origin, StorageOrigin):
            raise TypeError(
                f"storage_origins_referenced elements must be StorageOrigin, got {type(origin).__name__}."
            )
        collected.append(origin)
    unique_sorted = tuple(sorted(set(collected), key=lambda o: o.value))
    if not unique_sorted:
        raise ValueError("storage_origins_referenced must contain at least one StorageOrigin.")
    return unique_sorted


def _validate_provenance_fields(
    *,
    user_id: int | None,
    rule_version: str,
    includes_non_committed_evidence: bool,
    storage_origins_referenced: Iterable[StorageOrigin],
) -> tuple[int | None, str, bool, tuple[StorageOrigin, ...]]:
    norm_user_id = _require_int_or_none(user_id, "user_id", min_value=0)
    norm_rule_version = _require_non_empty_str(rule_version, "rule_version")
    norm_non_committed = _require_bool(
        includes_non_committed_evidence, "includes_non_committed_evidence"
    )
    norm_origins = _normalize_storage_origins(storage_origins_referenced)

    if StorageOrigin.SQLITE_WAL_UNCOMMITTED in norm_origins and not norm_non_committed:
        raise ValueError(
            "includes_non_committed_evidence must be True when SQLITE_WAL_UNCOMMITTED "
            "is included in storage_origins_referenced."
        )
    return norm_user_id, norm_rule_version, norm_non_committed, norm_origins


def _assert_deeply_immutable(value: Any, owner_name: str) -> None:
    """Verify a frozen dataclass holds no nested mutable containers or dataclasses."""
    if isinstance(value, (list, set, bytearray)):
        raise TypeError(
            f"Frozen dataclass {owner_name} contains mutable {type(value).__name__}, "
            "which is not permitted."
        )
    if isinstance(value, Mapping) and not isinstance(value, MappingProxyType):
        raise TypeError(
            f"Frozen dataclass {owner_name} contains mutable mapping "
            f"{type(value).__name__}, which is not permitted."
        )
    if isinstance(value, (tuple, frozenset)):
        for item in value:
            _assert_deeply_immutable(item, owner_name)
    elif isinstance(value, MappingProxyType):
        for k, v in value.items():
            _assert_deeply_immutable(k, owner_name)
            _assert_deeply_immutable(v, owner_name)
    elif is_dataclass(value) and not isinstance(value, type):
        params = getattr(type(value), "__dataclass_params__", None)
        if params is None or not params.frozen:
            raise TypeError(
                f"Frozen dataclass {owner_name} contains mutable dataclass "
                f"{type(value).__name__}, which is not permitted."
            )
        for f in fields(value):
            _assert_deeply_immutable(getattr(value, f.name), type(value).__name__)


def _freeze_value(value: Any) -> Any:
    """Recursively freeze supported mutable containers and enforce immutability.

    Policy:
        - ``list`` / ``tuple`` -> ``tuple`` of frozen elements.
        - ``set`` / ``frozenset`` -> ``frozenset`` of frozen elements.
        - ``bytearray`` -> ``bytes``.
        - ``Mapping`` -> ``MappingProxyType`` with recursively frozen values.
        - Mutable (non-frozen) dataclass instances are rejected with ``TypeError``.
        - Frozen dataclass instances are permitted only when all of their field
          values (including nested containers) are deeply immutable; frozen
          dataclasses holding mutable containers are rejected with ``TypeError``.
    """
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze_value(item) for item in value)
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, Mapping):
        frozen_dict: dict[Any, Any] = {}
        seen_str_keys: set[str] = set()
        for k, v in sorted(value.items(), key=lambda kv: str(kv[0])):
            sk = str(k)
            if sk in seen_str_keys:
                raise ValueError(
                    f"Mapping key collision after string conversion: {sk!r}"
                )
            seen_str_keys.add(sk)
            frozen_dict[k] = _freeze_value(v)
        return MappingProxyType(frozen_dict)
    if is_dataclass(value) and not isinstance(value, type):
        _assert_deeply_immutable(value, type(value).__name__)
        return value
    return value


def _normalize_kv_tuple(
    metadata: Mapping[str, Any] | Iterable[tuple[str, Any]], field_name: str
) -> tuple[tuple[str, Any], ...]:
    if isinstance(metadata, (str, bytes)):
        raise TypeError(f"{field_name} must be a mapping or iterable of (key, value) pairs.")
    if isinstance(metadata, Mapping):
        pairs = list(metadata.items())
    else:
        pairs = list(metadata)
    normalized: list[tuple[str, Any]] = []
    seen_keys: set[str] = set()
    for item in pairs:
        if not isinstance(item, tuple) or len(item) != 2:
            raise ValueError(f"{field_name} entries must be (key, value) pairs.")
        k, v = item
        _require_non_empty_str(k, f"{field_name} key")
        if k in seen_keys:
            raise ValueError(f"{field_name} contains duplicate key {k!r}.")
        seen_keys.add(k)
        frozen_v = _freeze_value(v)
        to_serializable(frozen_v)
        normalized.append((k, frozen_v))
    normalized.sort(key=lambda pair: pair[0])
    return tuple(normalized)


@dataclass(frozen=True)
class Artifact:
    """Acquired forensic source file or sidecar with SHA-256 provenance."""

    artifact_id: str
    logical_name: str
    sha256_digest: str
    byte_size: int
    storage_origin: StorageOrigin
    integrity_status: EvidenceIntegrityStatus
    user_id: int | None = None
    associated_sidecar_ids: tuple[str, ...] = ()
    acquisition_metadata: tuple[tuple[str, Any], ...] = ()
    notes: str | None = None

    def __post_init__(self) -> None:
        validate_identifier(self.artifact_id, expected_prefix="art_")
        _require_non_empty_str(self.logical_name, "logical_name")
        _validate_sha256_hex(self.sha256_digest, "sha256_digest")
        if isinstance(self.byte_size, bool) or not isinstance(self.byte_size, int):
            raise TypeError("byte_size must be an int.")
        if self.byte_size < 0:
            raise ValueError(f"byte_size must be >= 0, got {self.byte_size}.")
        if not isinstance(self.storage_origin, StorageOrigin):
            raise TypeError("storage_origin must be a StorageOrigin.")
        if not isinstance(self.integrity_status, EvidenceIntegrityStatus):
            raise TypeError("integrity_status must be an EvidenceIntegrityStatus.")
        _require_int_or_none(self.user_id, "user_id", min_value=0)
        object.__setattr__(
            self,
            "associated_sidecar_ids",
            _normalize_id_tuple(
                self.associated_sidecar_ids,
                ("art_",),
                "associated_sidecar_ids",
                allow_empty=True,
            ),
        )
        object.__setattr__(
            self,
            "acquisition_metadata",
            _normalize_kv_tuple(self.acquisition_metadata, "acquisition_metadata"),
        )


@dataclass(frozen=True)
class TimelineEntry:
    """Single source-attributed record placed onto a forensic timeline."""

    timeline_entry_id: str
    artifact_id: str
    timestamp: TimestampRecord
    storage_origin: StorageOrigin
    record_locator: str
    user_id: int | None = None
    boot_session_id: str | None = None
    clock_domain_id: str | None = None
    attributes: tuple[tuple[str, Any], ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.timeline_entry_id, expected_prefix="te_")
        validate_identifier(self.artifact_id, expected_prefix="art_")
        if not isinstance(self.timestamp, TimestampRecord):
            raise TypeError("timestamp must be a TimestampRecord.")
        if self.timestamp.source_artifact_id != self.artifact_id:
            raise ValueError(
                "TimelineEntry.artifact_id must match timestamp.source_artifact_id."
            )
        if not isinstance(self.storage_origin, StorageOrigin):
            raise TypeError("storage_origin must be a StorageOrigin.")
        _require_non_empty_str(self.record_locator, "record_locator")
        _require_int_or_none(self.user_id, "user_id", min_value=0)
        if self.boot_session_id is not None:
            validate_identifier(self.boot_session_id, expected_prefix="bs_")
        if self.clock_domain_id is not None:
            _require_non_empty_str(self.clock_domain_id, "clock_domain_id")
        object.__setattr__(
            self, "attributes", _normalize_kv_tuple(self.attributes, "attributes")
        )


@dataclass(frozen=True)
class Event:
    """Observed artefact event normalized from one or more timeline entries.

    Note:
        ``event_kind`` is an open non-empty string; parser-specific event
        taxonomies are deferred until WP2/WP4.3.
    """

    event_id: str
    event_kind: str
    primary_timestamp: TimestampRecord
    timeline_entry_ids: tuple[str, ...]
    artifact_ids: tuple[str, ...]
    storage_origin: StorageOrigin
    user_id: int | None = None
    boot_session_id: str | None = None
    attributes: tuple[tuple[str, Any], ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.event_id, expected_prefix="ev_")
        _require_non_empty_str(self.event_kind, "event_kind")
        if not isinstance(self.primary_timestamp, TimestampRecord):
            raise TypeError("primary_timestamp must be a TimestampRecord.")
        norm_te = _normalize_id_tuple(
            self.timeline_entry_ids, ("te_",), "timeline_entry_ids", allow_empty=False
        )
        norm_art = _normalize_id_tuple(
            self.artifact_ids, ("art_",), "artifact_ids", allow_empty=False
        )
        if self.primary_timestamp.source_artifact_id not in norm_art:
            raise ValueError(
                "primary_timestamp.source_artifact_id must be present in Event.artifact_ids."
            )
        if not isinstance(self.storage_origin, StorageOrigin):
            raise TypeError("storage_origin must be a StorageOrigin.")
        _require_int_or_none(self.user_id, "user_id", min_value=0)
        if self.boot_session_id is not None:
            validate_identifier(self.boot_session_id, expected_prefix="bs_")
        object.__setattr__(self, "timeline_entry_ids", norm_te)
        object.__setattr__(self, "artifact_ids", norm_art)
        object.__setattr__(
            self, "attributes", _normalize_kv_tuple(self.attributes, "attributes")
        )


@dataclass(frozen=True)
class InferredEvent:
    """Derived event produced by correlation rules with mandatory CRIT-05 provenance."""

    inferred_event_id: str
    inferred_kind: str
    rule_id: str
    rule_version: str
    user_id: int | None
    includes_non_committed_evidence: bool
    storage_origins_referenced: tuple[StorageOrigin, ...]
    supporting_event_ids: tuple[str, ...]
    supporting_timeline_entry_ids: tuple[str, ...] = ()
    timestamp: TimestampRecord | None = None
    explanation: str = ""

    def __post_init__(self) -> None:
        validate_identifier(self.inferred_event_id, expected_prefix="inf_")
        _require_non_empty_str(self.inferred_kind, "inferred_kind")
        _require_non_empty_str(self.rule_id, "rule_id")
        uid, rver, inc_nc, origins = _validate_provenance_fields(
            user_id=self.user_id,
            rule_version=self.rule_version,
            includes_non_committed_evidence=self.includes_non_committed_evidence,
            storage_origins_referenced=self.storage_origins_referenced,
        )
        norm_ev = _normalize_id_tuple(
            self.supporting_event_ids, ("ev_", "inf_"), "supporting_event_ids", allow_empty=False
        )
        norm_te = _normalize_id_tuple(
            self.supporting_timeline_entry_ids,
            ("te_",),
            "supporting_timeline_entry_ids",
            allow_empty=True,
        )
        if self.timestamp is not None and not isinstance(self.timestamp, TimestampRecord):
            raise TypeError("timestamp must be a TimestampRecord or None.")
        _require_non_empty_str(self.explanation, "explanation")

        object.__setattr__(self, "user_id", uid)
        object.__setattr__(self, "rule_version", rver)
        object.__setattr__(self, "includes_non_committed_evidence", inc_nc)
        object.__setattr__(self, "storage_origins_referenced", origins)
        object.__setattr__(self, "supporting_event_ids", norm_ev)
        object.__setattr__(self, "supporting_timeline_entry_ids", norm_te)


@dataclass(frozen=True)
class ClockAnchor:
    """Clock comparison anchor preserving CRIT-04 jump-correction semantics.

    When a clock jump is measured via ``Δjump = (W2 - W1) - (M2 - M1)``,
    ``jump_correction_ms`` equals ``-measured_jump_ms`` and applies only to the
    measured jump, never silently replacing pre-existing offset/uncertainty.
    """

    clock_anchor_id: str
    artifact_id: str
    device_timestamp: TimestampRecord
    baseline_status: ClockBaselineStatus
    reference_timestamp: TimestampRecord | None = None
    monotonic_elapsed_ms: int | None = None
    measured_jump_ms: int | None = None
    jump_correction_ms: int | None = None
    pre_existing_offset_ms: int | None = None
    uncertainty_ms: int | None = None
    notes: str | None = None

    def __post_init__(self) -> None:
        validate_identifier(self.clock_anchor_id, expected_prefix="ca_")
        validate_identifier(self.artifact_id, expected_prefix="art_")
        if not isinstance(self.device_timestamp, TimestampRecord):
            raise TypeError("device_timestamp must be a TimestampRecord.")
        if self.device_timestamp.source_artifact_id != self.artifact_id:
            raise ValueError(
                "ClockAnchor.artifact_id must match device_timestamp.source_artifact_id."
            )
        if not isinstance(self.baseline_status, ClockBaselineStatus):
            raise TypeError("baseline_status must be a ClockBaselineStatus.")
        if self.reference_timestamp is not None and not isinstance(
            self.reference_timestamp, TimestampRecord
        ):
            raise TypeError("reference_timestamp must be a TimestampRecord or None.")
        _require_int_or_none(self.monotonic_elapsed_ms, "monotonic_elapsed_ms", min_value=0)
        _require_int_or_none(self.measured_jump_ms, "measured_jump_ms")
        _require_int_or_none(self.jump_correction_ms, "jump_correction_ms")
        _require_int_or_none(self.pre_existing_offset_ms, "pre_existing_offset_ms")
        _require_int_or_none(self.uncertainty_ms, "uncertainty_ms", min_value=0)

        if self.jump_correction_ms is not None and self.measured_jump_ms is None:
            raise ValueError(
                "CRIT-04 violation: jump_correction_ms cannot be set without measured_jump_ms."
            )

        if self.measured_jump_ms is not None and self.jump_correction_ms is not None:
            if self.jump_correction_ms != -self.measured_jump_ms:
                raise ValueError(
                    "CRIT-04 violation: jump_correction_ms must equal -measured_jump_ms."
                )

        if (
            self.pre_existing_offset_ms is not None
            and self.baseline_status != ClockBaselineStatus.VERIFIED_UTC
        ):
            raise ValueError(
                "CRIT-04 violation: absolute pre_existing_offset_ms may only be asserted "
                "when baseline_status is VERIFIED_UTC."
            )


@dataclass(frozen=True)
class BootSession:
    """Minimal foundational boot-session container.

    Deferred:
        BFU/AFU classification rules and shutdown/reboot WAL transition rules are
        deferred pending unavailable WP2/WP3 specifications. Per CRIT-06,
        missing ``USER_UNLOCKED=28`` markers must default to ``ABSENT_UNOBSERVED``.
    """

    boot_session_id: str
    supporting_artifact_ids: tuple[str, ...]
    session_index: int | None = None
    boot_start_monotonic_ms: int | None = None
    boot_end_monotonic_ms: int | None = None
    user_unlocked_marker_status: MarkerObservationStatus = (
        MarkerObservationStatus.ABSENT_UNOBSERVED
    )
    observed_user_ids: tuple[int, ...] = ()
    notes: str | None = None

    def __post_init__(self) -> None:
        validate_identifier(self.boot_session_id, expected_prefix="bs_")
        norm_art = _normalize_id_tuple(
            self.supporting_artifact_ids,
            ("art_",),
            "supporting_artifact_ids",
            allow_empty=False,
        )
        _require_int_or_none(self.session_index, "session_index", min_value=0)
        _require_int_or_none(
            self.boot_start_monotonic_ms, "boot_start_monotonic_ms", min_value=0
        )
        _require_int_or_none(
            self.boot_end_monotonic_ms, "boot_end_monotonic_ms", min_value=0
        )
        if (
            self.boot_start_monotonic_ms is not None
            and self.boot_end_monotonic_ms is not None
            and self.boot_end_monotonic_ms < self.boot_start_monotonic_ms
        ):
            raise ValueError("boot_end_monotonic_ms cannot be earlier than boot_start_monotonic_ms.")
        if not isinstance(self.user_unlocked_marker_status, MarkerObservationStatus):
            raise TypeError(
                "user_unlocked_marker_status must be a MarkerObservationStatus."
            )
        if isinstance(self.observed_user_ids, (str, bytes)):
            raise TypeError(
                f"observed_user_ids must be an iterable of integers, not "
                f"{type(self.observed_user_ids).__name__}."
            )
        validated_users: list[int] = []
        for uid in self.observed_user_ids:
            if isinstance(uid, bool) or not isinstance(uid, int):
                raise TypeError(
                    f"observed_user_ids[] must be an int, got {type(uid).__name__}."
                )
            if uid < 0:
                raise ValueError(f"observed_user_ids[] must be >= 0, got {uid}.")
            validated_users.append(uid)
        norm_users = tuple(sorted(set(validated_users)))
        object.__setattr__(self, "supporting_artifact_ids", norm_art)
        object.__setattr__(self, "observed_user_ids", norm_users)


@dataclass(frozen=True)
class CorrelationRule:
    """Minimal metadata descriptor for a correlation rule.

    Deferred:
        Specific definitions, predicates, and thresholds of the 14 WP3
        correlation rules are unavailable and deferred.
    """

    rule_id: str
    rule_version: str
    name: str
    description: str

    def __post_init__(self) -> None:
        _require_non_empty_str(self.rule_id, "rule_id")
        _require_non_empty_str(self.rule_version, "rule_version")
        _require_non_empty_str(self.name, "name")
        _require_non_empty_str(self.description, "description")


@dataclass(frozen=True)
class CorrelationResult:
    """Minimal execution output header for a correlation rule evaluation."""

    rule_id: str
    rule_version: str
    user_id: int | None
    includes_non_committed_evidence: bool
    storage_origins_referenced: tuple[StorageOrigin, ...]
    evaluated_event_ids: tuple[str, ...]
    produced_inferred_event_ids: tuple[str, ...] = ()
    produced_contradiction_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str(self.rule_id, "rule_id")
        uid, rver, inc_nc, origins = _validate_provenance_fields(
            user_id=self.user_id,
            rule_version=self.rule_version,
            includes_non_committed_evidence=self.includes_non_committed_evidence,
            storage_origins_referenced=self.storage_origins_referenced,
        )
        object.__setattr__(self, "user_id", uid)
        object.__setattr__(self, "rule_version", rver)
        object.__setattr__(self, "includes_non_committed_evidence", inc_nc)
        object.__setattr__(self, "storage_origins_referenced", origins)
        object.__setattr__(
            self,
            "evaluated_event_ids",
            _normalize_id_tuple(
                self.evaluated_event_ids, ("ev_", "inf_"), "evaluated_event_ids", allow_empty=False
            ),
        )
        object.__setattr__(
            self,
            "produced_inferred_event_ids",
            _normalize_id_tuple(
                self.produced_inferred_event_ids,
                ("inf_",),
                "produced_inferred_event_ids",
                allow_empty=True,
            ),
        )
        object.__setattr__(
            self,
            "produced_contradiction_ids",
            _normalize_id_tuple(
                self.produced_contradiction_ids,
                ("cnt_",),
                "produced_contradiction_ids",
                allow_empty=True,
            ),
        )


@dataclass(frozen=True)
class Contradiction:
    """Minimal cross-source contradiction record with CRIT-05 provenance.

    Deferred:
        The authoritative 10-category WP3 contradiction taxonomy is unavailable
        and deferred; ``category`` is preserved as an open non-empty string.
    """

    contradiction_id: str
    category: str
    rule_id: str
    rule_version: str
    user_id: int | None
    includes_non_committed_evidence: bool
    storage_origins_referenced: tuple[StorageOrigin, ...]
    conflicting_event_ids: tuple[str, ...]
    supporting_artifact_ids: tuple[str, ...]
    summary: str

    def __post_init__(self) -> None:
        validate_identifier(self.contradiction_id, expected_prefix="cnt_")
        _require_non_empty_str(self.category, "category")
        _require_non_empty_str(self.rule_id, "rule_id")
        uid, rver, inc_nc, origins = _validate_provenance_fields(
            user_id=self.user_id,
            rule_version=self.rule_version,
            includes_non_committed_evidence=self.includes_non_committed_evidence,
            storage_origins_referenced=self.storage_origins_referenced,
        )
        norm_events = _normalize_id_tuple(
            self.conflicting_event_ids,
            ("ev_", "inf_"),
            "conflicting_event_ids",
            allow_empty=False,
        )
        norm_arts = _normalize_id_tuple(
            self.supporting_artifact_ids,
            ("art_",),
            "supporting_artifact_ids",
            allow_empty=False,
        )
        _require_non_empty_str(self.summary, "summary")

        object.__setattr__(self, "user_id", uid)
        object.__setattr__(self, "rule_version", rver)
        object.__setattr__(self, "includes_non_committed_evidence", inc_nc)
        object.__setattr__(self, "storage_origins_referenced", origins)
        object.__setattr__(self, "conflicting_event_ids", norm_events)
        object.__setattr__(self, "supporting_artifact_ids", norm_arts)


@dataclass(frozen=True)
class CompetingHypothesis:
    """Minimal competing explanation structure preserving non-exclusive hypotheses.

    Deferred:
        The 17 WP3 competing hypothesis templates and elimination logic are
        unavailable and deferred. No probability or confidence score is stored.
    """

    hypothesis_key: str
    summary: str
    supporting_event_ids: tuple[str, ...] = ()
    inconsistent_event_ids: tuple[str, ...] = ()
    unresolved_questions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str(self.hypothesis_key, "hypothesis_key")
        _require_non_empty_str(self.summary, "summary")
        object.__setattr__(
            self,
            "supporting_event_ids",
            _normalize_id_tuple(
                self.supporting_event_ids,
                ("ev_", "inf_"),
                "supporting_event_ids",
                allow_empty=True,
            ),
        )
        object.__setattr__(
            self,
            "inconsistent_event_ids",
            _normalize_id_tuple(
                self.inconsistent_event_ids,
                ("ev_", "inf_"),
                "inconsistent_event_ids",
                allow_empty=True,
            ),
        )
        object.__setattr__(
            self,
            "unresolved_questions",
            _normalize_str_tuple(
                self.unresolved_questions, "unresolved_questions", allow_empty=True
            ),
        )


@dataclass(frozen=True)
class ForensicFinding:
    """Explainable forensic finding with single- and multi-rule CRIT-05 provenance.

    Multi-rule aggregation preserves deduplicated, deterministically sorted
    ``rule_ids`` and ``rule_versions`` arrays alongside ``user_id``,
    ``rule_version``, ``includes_non_committed_evidence``, and
    ``storage_origins_referenced``.
    """

    finding_id: str
    title: str
    summary: str
    user_id: int | None
    rule_version: str
    rule_ids: tuple[str, ...]
    rule_versions: tuple[str, ...]
    includes_non_committed_evidence: bool
    storage_origins_referenced: tuple[StorageOrigin, ...]
    supporting_event_ids: tuple[str, ...]
    contradiction_ids: tuple[str, ...] = ()
    competing_hypotheses: tuple[CompetingHypothesis, ...] = ()
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.finding_id, expected_prefix="fnd_")
        _require_non_empty_str(self.title, "title")
        _require_non_empty_str(self.summary, "summary")
        uid, rver, inc_nc, origins = _validate_provenance_fields(
            user_id=self.user_id,
            rule_version=self.rule_version,
            includes_non_committed_evidence=self.includes_non_committed_evidence,
            storage_origins_referenced=self.storage_origins_referenced,
        )
        norm_rule_ids = _normalize_str_tuple(
            self.rule_ids, "rule_ids", allow_empty=False, deduplicate_sort=True
        )
        norm_rule_versions = _normalize_str_tuple(
            self.rule_versions, "rule_versions", allow_empty=False, deduplicate_sort=True
        )
        if rver not in norm_rule_versions:
            raise ValueError(
                "ForensicFinding.rule_version must be present in rule_versions."
            )
        norm_events = _normalize_id_tuple(
            self.supporting_event_ids, ("ev_", "inf_"), "supporting_event_ids", allow_empty=False
        )
        norm_cnts = _normalize_id_tuple(
            self.contradiction_ids, ("cnt_",), "contradiction_ids", allow_empty=True
        )
        if isinstance(self.competing_hypotheses, (str, bytes)):
            raise TypeError(
                f"competing_hypotheses must be an iterable of CompetingHypothesis, not "
                f"{type(self.competing_hypotheses).__name__}."
            )
        materialized_hypotheses = tuple(self.competing_hypotheses)
        for hyp in materialized_hypotheses:
            if not isinstance(hyp, CompetingHypothesis):
                raise TypeError("competing_hypotheses must contain CompetingHypothesis instances.")
        norm_limits = _normalize_str_tuple(
            self.limitations, "limitations", allow_empty=True, deduplicate_sort=True
        )

        object.__setattr__(self, "user_id", uid)
        object.__setattr__(self, "rule_version", rver)
        object.__setattr__(self, "rule_ids", norm_rule_ids)
        object.__setattr__(self, "rule_versions", norm_rule_versions)
        object.__setattr__(self, "includes_non_committed_evidence", inc_nc)
        object.__setattr__(self, "storage_origins_referenced", origins)
        object.__setattr__(self, "supporting_event_ids", norm_events)
        object.__setattr__(self, "contradiction_ids", norm_cnts)
        object.__setattr__(self, "competing_hypotheses", materialized_hypotheses)
        object.__setattr__(self, "limitations", norm_limits)


@dataclass(frozen=True)
class TemporalRelationship:
    """Directed temporal relationship between two events.

    Enforces the forensic safety rule that overlapping uncertainty intervals
    cannot assert strict ``BEFORE`` or ``AFTER`` ordering.
    """

    source_event_id: str
    target_event_id: str
    relationship: TemporalRelationshipType
    uncertainty_overlap_exists: bool = False
    rationale: str | None = None

    def __post_init__(self) -> None:
        _normalize_id_tuple(
            (self.source_event_id,), ("ev_", "inf_"), "source_event_id", allow_empty=False
        )
        _normalize_id_tuple(
            (self.target_event_id,), ("ev_", "inf_"), "target_event_id", allow_empty=False
        )
        if self.source_event_id == self.target_event_id:
            raise ValueError("TemporalRelationship cannot relate an event to itself.")
        if not isinstance(self.relationship, TemporalRelationshipType):
            raise TypeError("relationship must be a TemporalRelationshipType.")
        _require_bool(self.uncertainty_overlap_exists, "uncertainty_overlap_exists")
        if self.uncertainty_overlap_exists and self.relationship in (
            TemporalRelationshipType.BEFORE,
            TemporalRelationshipType.AFTER,
        ):
            raise ValueError(
                "Strict BEFORE/AFTER relationship cannot be asserted when "
                "uncertainty_overlap_exists is True; use UNCERTAIN_ORDERING or an "
                "overlap relation."
            )


@dataclass(frozen=True)
class AuditManifest:
    """Deterministic processing and evidence registration audit manifest."""

    manifest_version: str
    case_id: str
    created_utc: datetime
    tool_version: str
    artifacts: tuple[Artifact, ...]
    hash_algorithm: str = "SHA-256"
    examiner_notes: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty_str(self.manifest_version, "manifest_version")
        _require_non_empty_str(self.case_id, "case_id")
        if not isinstance(self.created_utc, datetime) or self.created_utc.tzinfo is None:
            raise ValueError("created_utc must be a timezone-aware datetime.")
        if self.created_utc.utcoffset() != timedelta(0):
            raise ValueError("created_utc must be in UTC (offset 0).")
        _require_non_empty_str(self.tool_version, "tool_version")
        _require_non_empty_str(self.hash_algorithm, "hash_algorithm")
        if isinstance(self.artifacts, (str, bytes)):
            raise TypeError(
                f"artifacts must be an iterable of Artifact, not {type(self.artifacts).__name__}."
            )
        materialized_artifacts = tuple(self.artifacts)
        for art in materialized_artifacts:
            if not isinstance(art, Artifact):
                raise TypeError("artifacts must contain Artifact instances.")
        sorted_artifacts = tuple(sorted(materialized_artifacts, key=lambda a: a.artifact_id))
        object.__setattr__(self, "artifacts", sorted_artifacts)
        object.__setattr__(
            self,
            "examiner_notes",
            _normalize_str_tuple(
                self.examiner_notes, "examiner_notes", allow_empty=True, deduplicate_sort=False
            ),
        )
        object.__setattr__(
            self,
            "limitations",
            _normalize_str_tuple(
                self.limitations, "limitations", allow_empty=True, deduplicate_sort=True
            ),
        )


def to_serializable(value: Any) -> Any:
    """Deterministically convert a contract object or primitive to JSON-safe Python data."""
    if value is None or isinstance(value, (bool, int, str)):
        return value

    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Cannot serialize non-finite float: {value!r}")
        return value

    if isinstance(value, Enum):
        return value.value

    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"Cannot serialize non-finite Decimal: {value!r}")
        return str(value)

    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("Cannot serialize naive datetime; UTC timezone required.")
        return value.isoformat()

    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()

    if is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: to_serializable(getattr(value, f.name))
            for f in fields(value)
        }

    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in sorted(value.items(), key=lambda kv: str(kv[0])):
            sk = str(k)
            if sk in out:
                raise ValueError(
                    f"Mapping key collision after string conversion during serialization: {sk!r}"
                )
            out[sk] = to_serializable(v)
        return out

    if isinstance(value, (list, tuple)):
        return [to_serializable(item) for item in value]

    if isinstance(value, (set, frozenset)):
        items = [(canonical_encode_value(item), to_serializable(item)) for item in value]
        items.sort(key=lambda pair: pair[0])
        return [val for _, val in items]

    raise TypeError(f"Unsupported type for deterministic serialization: {type(value).__name__}")


def to_json(obj: Any, *, indent: int | None = 2) -> str:
    """Serialize a contract object deterministically to a strict JSON string."""
    return json.dumps(
        to_serializable(obj),
        ensure_ascii=False,
        allow_nan=False,
        indent=indent,
    )


__all__ = [
    "Artifact",
    "AuditManifest",
    "BootSession",
    "ClockAnchor",
    "CompetingHypothesis",
    "Contradiction",
    "CorrelationResult",
    "CorrelationRule",
    "Event",
    "ForensicFinding",
    "InferredEvent",
    "PROHIBITED_FORENSIC_FIELDS",
    "TemporalRelationship",
    "TimelineEntry",
    "to_json",
    "to_serializable",
]
