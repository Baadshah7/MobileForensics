"""Safe format identification, preservation, and semantic guardrails for Android UsageStats.

Strict Format & Schema Gate (WP4.3.5):
    Repository research (``Chronoforensics Technical Research.docx`` and WP4.1
    contract records) documents conceptual Android UsageStats/UsageEvents
    categories and notes the inspected internal ``USER_UNLOCKED = 28`` marker
    (CRIT-06), while WP2 Android Evidence Validation v1.0.1 is unavailable in the
    repository. Neither the on-disk XML/protobuf schema nor validated per-version
    field/event mappings are established in repository documentation.

    Accordingly, this module does **not** decode guessed XML schemas, guessed
    protobuf layouts, or undocumented event integers, and does **not** fabricate
    UsageStats aggregate records or UsageEvents records. It provides:
      1. Separate Component A (Aggregate UsageStats) and Component B (UsageEvents)
         read-only format identification and WP4.2 integrity preservation.
      2. Bounded binary protobuf wire-framing and DTD-safe XML structural checks.
      3. Strict per-user/profile boundaries and read-only file immutability checks.
      4. Explicit ``UNVERIFIED`` / ``FAILED`` outcomes, deterministic audit trails,
         and ``MarkerObservationStatus`` / ``USER_UNLOCKED`` BFU/AFU guardrails.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import os
from pathlib import Path
import stat
import xml.etree.ElementTree as ET

from chronoforensics.contracts.enums import (
    EvidenceIntegrityStatus,
    MarkerObservationStatus,
    StorageOrigin,
    TimestampEpoch,
    TimestampInterpretationStatus,
    TimestampUnit,
)
from chronoforensics.contracts.identifiers import artifact_id as make_artifact_id
from chronoforensics.contracts.models import Artifact
from chronoforensics.core.evidence_registry import EvidenceRegistry
from chronoforensics.core.integrity import (
    DEFAULT_CHUNK_SIZE,
    FileMetadataSnapshot,
    OperationAuditRecord,
    OperationOutcome,
    PathSafetyError,
    build_integrity_record,
    build_operation_audit_record,
    capture_file_metadata,
    validate_regular_evidence_file,
    validate_sha256_digest,
)

USAGE_STATS_PARSER_NAME = "android_usage_stats"
USAGE_STATS_PARSER_VERSION = "0.1.0"

# Inspected implementation-specific internal marker documented in WP4.1/WP4.3.5 context.
# Never treated as universally exposed, universally persisted, or proof of BFU/AFU.
INSPECTED_INTERNAL_USER_UNLOCKED_EVENT_TYPE = 28

_PROTOBUF_WIRE_TYPE_NAMES: dict[int, str] = {
    0: "VARINT",
    1: "I64",
    2: "LEN",
    3: "SGROUP",
    4: "EGROUP",
    5: "I32",
}

_MAX_INSPECTION_BYTES = 16 * 1024 * 1024  # 16 MiB bounded read guard


class UsageStatsFormatStatus(str, Enum):
    """Safe format-identification status without speculative schema decoding."""

    PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE = "PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE"
    XML_WELL_FORMED_SCHEMA_UNAVAILABLE = "XML_WELL_FORMED_SCHEMA_UNAVAILABLE"
    EMPTY_FILE = "EMPTY_FILE"
    MISSING_FILE = "MISSING_FILE"
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    TRUNCATED_OR_MALFORMED_CONTENT = "TRUNCATED_OR_MALFORMED_CONTENT"
    INTEGRITY_OR_ACCESS_ERROR = "INTEGRITY_OR_ACCESS_ERROR"


@dataclass(frozen=True)
class UsageStatsWireFieldSummary:
    """Observed top-level protobuf wire tag summary (no field-name inference)."""

    field_number: int
    wire_type: int
    wire_type_name: str
    occurrence_count: int


@dataclass(frozen=True)
class UsageStatsXmlStructureSummary:
    """Safe structural summary of a well-formed XML file without schema assumptions."""

    root_tag: str
    element_count: int
    distinct_tag_names: tuple[str, ...]


@dataclass(frozen=True)
class RawUsageEventCodePreservation:
    """Conservative preservation of a raw event integer without invented labels."""

    raw_event_type: int
    decoded_label: str | None
    is_verified_mapping: bool
    semantic_note: str


@dataclass(frozen=True)
class UserUnlockedMarkerAssessment:
    """Forensically bounded assessment of ``USER_UNLOCKED`` marker observation (CRIT-06)."""

    marker_status: MarkerObservationStatus
    raw_event_type: int | None
    bfu_established: bool
    afu_established: bool
    locked_state_established: bool
    deletion_or_tampering_established: bool
    human_identity_established: bool
    semantic_status: str
    limitation_note: str

    def __post_init__(self) -> None:
        if not isinstance(self.marker_status, MarkerObservationStatus):
            raise TypeError("marker_status must be a MarkerObservationStatus.")
        if self.bfu_established:
            raise ValueError("Missing or observed USER_UNLOCKED marker cannot establish BFU.")
        if self.locked_state_established:
            raise ValueError("Missing USER_UNLOCKED marker cannot establish locked device state.")
        if self.deletion_or_tampering_established:
            raise ValueError("Missing USER_UNLOCKED marker cannot establish deletion or tampering.")
        if self.human_identity_established:
            raise ValueError("Android USER_UNLOCKED never establishes human identity.")


@dataclass(frozen=True)
class UsageStatsAggregateInspection:
    """Component A — Aggregate UsageStats file inspection (schema-gated, zero fabricated records)."""

    component_kind: str
    outcome: OperationOutcome
    format_status: UsageStatsFormatStatus
    schema_status: str
    parser_name: str
    parser_version: str
    artifact_id: str | None
    file_name: str
    sha256_digest: str | None
    byte_size: int | None
    integrity_status: EvidenceIntegrityStatus
    storage_origin: StorageOrigin
    user_id: int | None
    wire_tag_count: int
    observed_wire_fields: tuple[UsageStatsWireFieldSummary, ...]
    xml_summary: UsageStatsXmlStructureSummary | None
    timestamp_interpretation_status: TimestampInterpretationStatus
    timestamp_unit: TimestampUnit
    timestamp_epoch: TimestampEpoch
    aggregate_records: tuple[()]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    limitations: tuple[str, ...]
    audit_record: OperationAuditRecord

    def __post_init__(self) -> None:
        if self.component_kind != "usage_stats_aggregate":
            raise ValueError("component_kind must be 'usage_stats_aggregate'.")
        if self.aggregate_records != ():
            raise ValueError("aggregate_records must remain empty while schema is unavailable.")
        if self.user_id is not None and (
            isinstance(self.user_id, bool) or not isinstance(self.user_id, int) or self.user_id < 0
        ):
            raise ValueError("user_id must be a non-negative integer or None.")


@dataclass(frozen=True)
class UsageEventsInspection:
    """Component B — UsageEvents file inspection (schema-gated, zero fabricated records)."""

    component_kind: str
    outcome: OperationOutcome
    format_status: UsageStatsFormatStatus
    schema_status: str
    parser_name: str
    parser_version: str
    artifact_id: str | None
    file_name: str
    sha256_digest: str | None
    byte_size: int | None
    integrity_status: EvidenceIntegrityStatus
    storage_origin: StorageOrigin
    user_id: int | None
    wire_tag_count: int
    observed_wire_fields: tuple[UsageStatsWireFieldSummary, ...]
    xml_summary: UsageStatsXmlStructureSummary | None
    timestamp_interpretation_status: TimestampInterpretationStatus
    timestamp_unit: TimestampUnit
    timestamp_epoch: TimestampEpoch
    user_unlocked_assessment: UserUnlockedMarkerAssessment
    usage_events: tuple[()]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    limitations: tuple[str, ...]
    audit_record: OperationAuditRecord

    def __post_init__(self) -> None:
        if self.component_kind != "usage_events":
            raise ValueError("component_kind must be 'usage_events'.")
        if self.usage_events != ():
            raise ValueError("usage_events must remain empty while schema is unavailable.")
        if self.user_id is not None and (
            isinstance(self.user_id, bool) or not isinstance(self.user_id, int) or self.user_id < 0
        ):
            raise ValueError("user_id must be a non-negative integer or None.")


@dataclass(frozen=True)
class UsageStatsDirectoryInspection:
    """Per-user directory inspection keeping aggregate vs event sources separated."""

    outcome: OperationOutcome
    parser_name: str
    parser_version: str
    user_id: int | None
    files_inspected: int
    aggregate_inspections: tuple[UsageStatsAggregateInspection, ...]
    event_inspections: tuple[UsageEventsInspection, ...]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    limitations: tuple[str, ...]
    audit_record: OperationAuditRecord


_MISSING_EVIDENCE_LIMITATIONS: tuple[str, ...] = (
    "Validated on-disk UsageStats XML/protobuf schema and per-version event mappings are unavailable in repository research (WP2 unavailable); zero speculative records were decoded.",
    "Timestamp units, epochs, and field names in persisted UsageStats/UsageEvents files are not validated against repository research; timestamp interpretation remains UNINTERPRETED.",
    "Aggregate usage duration does not establish continuous foreground activity, human screen viewing, or physical operator identity.",
    "Activity lifecycle, screen-interactive, keyguard, shutdown, startup, and USER_UNLOCKED markers do not independently establish human interaction, physical power-loss instant, boot completion, or BFU/AFU state.",
    "Flush intervals, daily file caps, retention/pruning rules, and clock-jump side effects are version/OEM-dependent; missing files or events never prove inactivity, deletion, or tampering.",
    "Separate Android user/profile boundaries are preserved strictly and never combined implicitly.",
)


def preserve_raw_usage_event_code(raw_value: int) -> RawUsageEventCodePreservation:
    """Preserve an observed UsageEvents integer without inventing undocumented labels."""
    if isinstance(raw_value, bool) or not isinstance(raw_value, int):
        raise TypeError(
            f"UsageEvents event code must be an integer, got {type(raw_value).__name__}."
        )
    if raw_value == INSPECTED_INTERNAL_USER_UNLOCKED_EVENT_TYPE:
        return RawUsageEventCodePreservation(
            raw_event_type=raw_value,
            decoded_label="USER_UNLOCKED",
            is_verified_mapping=False,
            semantic_note=(
                "Inspected-context internal event type 28 (USER_UNLOCKED); not universally "
                "exposed or persisted across Android versions and does not prove human identity."
            ),
        )
    return RawUsageEventCodePreservation(
        raw_event_type=raw_value,
        decoded_label=None,
        is_verified_mapping=False,
        semantic_note=(
            f"Event integer {raw_value} preserved raw without inventing an undocumented "
            "version-specific label."
        ),
    )


def evaluate_user_unlocked_observation(
    *,
    observed: bool,
    raw_event_type: int | None = None,
    unrelated_app_events_present: bool = False,
) -> UserUnlockedMarkerAssessment:
    """Evaluate ``USER_UNLOCKED`` marker status while enforcing CRIT-06 / BFU-AFU guards.

    Presence of unrelated application events never promotes a missing marker to
    ``OBSERVED``, and an absent marker never establishes BFU, locked state, or
    tampering.
    """
    if not isinstance(observed, bool):
        raise TypeError("observed must be a bool.")
    if not isinstance(unrelated_app_events_present, bool):
        raise TypeError("unrelated_app_events_present must be a bool.")
    if raw_event_type is not None and (
        isinstance(raw_event_type, bool) or not isinstance(raw_event_type, int)
    ):
        raise TypeError("raw_event_type must be an int or None.")

    if observed:
        return UserUnlockedMarkerAssessment(
            marker_status=MarkerObservationStatus.OBSERVED,
            raw_event_type=(
                raw_event_type
                if raw_event_type is not None
                else INSPECTED_INTERNAL_USER_UNLOCKED_EVENT_TYPE
            ),
            bfu_established=False,
            afu_established=False,
            locked_state_established=False,
            deletion_or_tampering_established=False,
            human_identity_established=False,
            semantic_status="UNVERIFIED_VERSION_SEMANTICS",
            limitation_note=(
                "Observed USER_UNLOCKED marker is retained as a framework-event record subject "
                "to version-specific semantics; it does not establish human identity or "
                "universal BFU/AFU boundaries without validated version context."
            ),
        )

    note = (
        "USER_UNLOCKED marker is ABSENT_UNOBSERVED; absence does not establish BFU, "
        "locked state, deletion, or tampering."
    )
    if unrelated_app_events_present:
        note += " Presence of unrelated application events does not infer AFU or unlock."
    return UserUnlockedMarkerAssessment(
        marker_status=MarkerObservationStatus.ABSENT_UNOBSERVED,
        raw_event_type=None,
        bfu_established=False,
        afu_established=False,
        locked_state_established=False,
        deletion_or_tampering_established=False,
        human_identity_established=False,
        semantic_status="UNINTERPRETED_ABSENT_MARKER",
        limitation_note=note,
    )


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for count in range(10):
        if offset >= len(data):
            raise ValueError("Truncated protobuf varint.")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            if count == 9 and byte > 1:
                raise ValueError("Overlong 64-bit protobuf varint.")
            return value, offset
        shift += 7
    raise ValueError("Malformed protobuf varint exceeding 10 bytes.")


def _scan_protobuf_wire_framing(
    data: bytes,
) -> tuple[bool, int, tuple[UsageStatsWireFieldSummary, ...], str | None]:
    offset = 0
    length = len(data)
    tag_count = 0
    counts: dict[tuple[int, int], int] = {}
    group_stack: list[int] = []

    while offset < length:
        try:
            tag, offset = _read_varint(data, offset)
        except ValueError as exc:
            return False, tag_count, (), str(exc)

        field_number = tag >> 3
        wire_type = tag & 0x07
        if field_number <= 0:
            return False, tag_count, (), f"Invalid protobuf field number {field_number}."
        if wire_type not in _PROTOBUF_WIRE_TYPE_NAMES:
            return False, tag_count, (), f"Unsupported protobuf wire type {wire_type}."

        if wire_type == 3:
            group_stack.append(field_number)
        elif wire_type == 4:
            if not group_stack or group_stack[-1] != field_number:
                return False, tag_count, (), f"Unmatched EGROUP tag for field {field_number}."
            group_stack.pop()
        elif wire_type == 0:
            try:
                _, offset = _read_varint(data, offset)
            except ValueError as exc:
                return False, tag_count, (), str(exc)
        elif wire_type == 1:
            if offset + 8 > length:
                return False, tag_count, (), "Truncated 64-bit fixed protobuf field."
            offset += 8
        elif wire_type == 5:
            if offset + 4 > length:
                return False, tag_count, (), "Truncated 32-bit fixed protobuf field."
            offset += 4
        elif wire_type == 2:
            try:
                payload_len, offset = _read_varint(data, offset)
            except ValueError as exc:
                return False, tag_count, (), str(exc)
            if payload_len < 0 or offset + payload_len > length:
                return (
                    False,
                    tag_count,
                    (),
                    f"Truncated length-delimited field {field_number} (declared length {payload_len}).",
                )
            offset += payload_len

        tag_count += 1
        key = (field_number, wire_type)
        counts[key] = counts.get(key, 0) + 1

    if group_stack:
        return False, tag_count, (), f"Unclosed protobuf SGROUP tag(s): {group_stack}."

    summaries = tuple(
        UsageStatsWireFieldSummary(
            field_number=field_num,
            wire_type=wtype,
            wire_type_name=_PROTOBUF_WIRE_TYPE_NAMES[wtype],
            occurrence_count=occ,
        )
        for (field_num, wtype), occ in sorted(counts.items())
    )
    return True, tag_count, summaries, None


def _detect_known_non_usagestats_magic(data: bytes) -> str | None:
    if data.startswith(b"SQLite format 3\x00"):
        return "SQLite database header detected instead of XML/protobuf UsageStats file."
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return "ZIP archive magic bytes detected instead of XML/protobuf UsageStats file."
    if data.startswith(b"%PDF-"):
        return "PDF magic bytes detected instead of XML/protobuf UsageStats file."
    if data.startswith(b"\x7fELF"):
        return "ELF binary magic bytes detected instead of XML/protobuf UsageStats file."
    stripped = data.lstrip()
    if stripped.startswith(b"{") or stripped.startswith(b"["):
        return "JSON-like text content detected instead of XML/protobuf UsageStats file."
    return None


def _inspect_xml_if_applicable(
    data: bytes,
) -> tuple[bool, UsageStatsXmlStructureSummary | None, str | None]:
    """Check XML well-formedness safely if payload starts with XML markup."""
    stripped = data.lstrip()
    if not stripped.startswith(b"<"):
        return False, None, None

    upper_head = stripped[:2048].upper()
    if b"<!DOCTYPE" in upper_head or b"<!ENTITY" in upper_head:
        return True, None, "XML DOCTYPE/ENTITY declarations are rejected for safety."

    try:
        text = data.decode("utf-8")
        root = ET.fromstring(text)
    except (UnicodeDecodeError, ET.ParseError) as exc:
        return True, None, f"Malformed XML content: {exc}"

    tags: set[str] = set()
    elem_count = 0
    for elem in root.iter():
        elem_count += 1
        tags.add(str(elem.tag))
    return (
        True,
        UsageStatsXmlStructureSummary(
            root_tag=str(root.tag),
            element_count=elem_count,
            distinct_tag_names=tuple(sorted(tags)),
        ),
        None,
    )


def _inspect_common_usage_file(
    *,
    file_path: str | Path,
    operation_type: str,
    component_kind: str,
    expected_sha256: str | None,
    artifact: Artifact | None,
    registry: EvidenceRegistry | None,
    user_id: int | None,
    chunk_size: int,
) -> dict[str, object]:
    if user_id is not None and (
        isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 0
    ):
        raise ValueError("user_id must be a non-negative integer or None.")
    if expected_sha256 is not None:
        validate_sha256_digest(expected_sha256, field_name="expected_sha256")
    if artifact is not None and not isinstance(artifact, Artifact):
        raise TypeError("artifact must be an Artifact or None.")
    if (
        artifact is not None
        and user_id is not None
        and artifact.user_id is not None
        and artifact.user_id != user_id
    ):
        raise ValueError(
            f"User boundary mismatch: artifact.user_id={artifact.user_id} != user_id={user_id}."
        )

    effective_user_id = (
        user_id
        if user_id is not None
        else (artifact.user_id if artifact is not None else None)
    )
    path_obj = Path(file_path)
    file_name = path_obj.name or "usagestats_file"
    started_utc = datetime.now(timezone.utc)
    errors: list[str] = []
    warnings: list[str] = []
    limitations: list[str] = list(_MISSING_EVIDENCE_LIMITATIONS)

    resolved_expected_sha = expected_sha256
    resolved_artifact_id = artifact.artifact_id if artifact is not None else None

    if artifact is not None:
        if resolved_expected_sha is not None and resolved_expected_sha != artifact.sha256_digest:
            errors.append("Supplied expected_sha256 does not match Artifact.sha256_digest.")
            return _finalize_common(
                operation_type=operation_type,
                component_kind=component_kind,
                outcome=OperationOutcome.FAILED,
                format_status=UsageStatsFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
                integrity_status=EvidenceIntegrityStatus.FAILED,
                storage_origin=artifact.storage_origin,
                artifact_id=artifact.artifact_id,
                file_name=file_name,
                sha256_digest=None,
                byte_size=None,
                user_id=effective_user_id,
                wire_tag_count=0,
                observed_wire_fields=(),
                xml_summary=None,
                started_utc=started_utc,
                errors=errors,
                warnings=warnings,
                limitations=limitations,
            )
        resolved_expected_sha = artifact.sha256_digest

    if registry is not None and resolved_artifact_id is not None:
        try:
            reg_art = registry.get_artifact(resolved_artifact_id)
        except KeyError as exc:
            errors.append(f"Artifact missing from EvidenceRegistry: {exc}")
            return _finalize_common(
                operation_type=operation_type,
                component_kind=component_kind,
                outcome=OperationOutcome.FAILED,
                format_status=UsageStatsFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
                integrity_status=EvidenceIntegrityStatus.FAILED,
                storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
                artifact_id=resolved_artifact_id,
                file_name=file_name,
                sha256_digest=None,
                byte_size=None,
                user_id=effective_user_id,
                wire_tag_count=0,
                observed_wire_fields=(),
                xml_summary=None,
                started_utc=started_utc,
                errors=errors,
                warnings=warnings,
                limitations=limitations,
            )
        if resolved_expected_sha is not None and reg_art.sha256_digest != resolved_expected_sha:
            errors.append("Expected SHA-256 does not match registered Artifact digest.")
            return _finalize_common(
                operation_type=operation_type,
                component_kind=component_kind,
                outcome=OperationOutcome.FAILED,
                format_status=UsageStatsFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
                integrity_status=EvidenceIntegrityStatus.FAILED,
                storage_origin=reg_art.storage_origin,
                artifact_id=resolved_artifact_id,
                file_name=file_name,
                sha256_digest=None,
                byte_size=None,
                user_id=effective_user_id,
                wire_tag_count=0,
                observed_wire_fields=(),
                xml_summary=None,
                started_utc=started_utc,
                errors=errors,
                warnings=warnings,
                limitations=limitations,
            )
        if reg_art.integrity_status != EvidenceIntegrityStatus.VERIFIED:
            status_val = reg_art.integrity_status
            out = (
                OperationOutcome.UNVERIFIED
                if status_val == EvidenceIntegrityStatus.UNVERIFIED
                else OperationOutcome.FAILED
            )
            errors.append(f"Registered Artifact integrity_status is {status_val.value}.")
            return _finalize_common(
                operation_type=operation_type,
                component_kind=component_kind,
                outcome=out,
                format_status=UsageStatsFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
                integrity_status=status_val,
                storage_origin=reg_art.storage_origin,
                artifact_id=resolved_artifact_id,
                file_name=file_name,
                sha256_digest=None,
                byte_size=None,
                user_id=effective_user_id,
                wire_tag_count=0,
                observed_wire_fields=(),
                xml_summary=None,
                started_utc=started_utc,
                errors=errors,
                warnings=warnings,
                limitations=limitations,
            )

    if not path_obj.exists() and not path_obj.is_symlink():
        errors.append(f"UsageStats evidence file not found: {file_name}.")
        return _finalize_common(
            operation_type=operation_type,
            component_kind=component_kind,
            outcome=OperationOutcome.FAILED,
            format_status=UsageStatsFormatStatus.MISSING_FILE,
            integrity_status=EvidenceIntegrityStatus.ABSENT_UNOBSERVED,
            storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
            artifact_id=resolved_artifact_id,
            file_name=file_name,
            sha256_digest=None,
            byte_size=None,
            user_id=effective_user_id,
            wire_tag_count=0,
            observed_wire_fields=(),
            xml_summary=None,
            started_utc=started_utc,
            errors=errors,
            warnings=warnings,
            limitations=limitations,
        )

    integrity = build_integrity_record(
        path_obj,
        expected_digest=resolved_expected_sha,
        chunk_size=chunk_size,
    )
    if integrity.status in (EvidenceIntegrityStatus.FAILED, EvidenceIntegrityStatus.ABSENT_UNOBSERVED):
        errors.append(f"Integrity verification failed for {file_name} ({integrity.status.value}).")
        return _finalize_common(
            operation_type=operation_type,
            component_kind=component_kind,
            outcome=OperationOutcome.FAILED,
            format_status=UsageStatsFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
            integrity_status=integrity.status,
            storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
            artifact_id=resolved_artifact_id,
            file_name=file_name,
            sha256_digest=integrity.sha256_digest,
            byte_size=integrity.byte_size,
            user_id=effective_user_id,
            wire_tag_count=0,
            observed_wire_fields=(),
            xml_summary=None,
            started_utc=started_utc,
            errors=errors,
            warnings=warnings,
            limitations=limitations,
        )
    if not integrity.source_stable:
        errors.append(f"Source file metadata changed during verification for {file_name}.")
        return _finalize_common(
            operation_type=operation_type,
            component_kind=component_kind,
            outcome=OperationOutcome.UNVERIFIED,
            format_status=UsageStatsFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
            integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
            storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
            artifact_id=resolved_artifact_id,
            file_name=file_name,
            sha256_digest=integrity.sha256_digest,
            byte_size=integrity.byte_size,
            user_id=effective_user_id,
            wire_tag_count=0,
            observed_wire_fields=(),
            xml_summary=None,
            started_utc=started_utc,
            errors=errors,
            warnings=warnings,
            limitations=limitations,
        )

    if resolved_artifact_id is None and integrity.sha256_digest is not None:
        resolved_artifact_id = make_artifact_id(
            {
                "logical_name": file_name,
                "sha256_digest": integrity.sha256_digest,
                "user_id": effective_user_id,
                "component_kind": component_kind,
            }
        )

    try:
        validate_regular_evidence_file(path_obj)
        pre_snap: FileMetadataSnapshot = capture_file_metadata(path_obj)
        if pre_snap.size_bytes > _MAX_INSPECTION_BYTES:
            raise ValueError(
                f"File size {pre_snap.size_bytes} exceeds bounded inspection limit {_MAX_INSPECTION_BYTES}."
            )
        with open(path_obj, "rb") as handle:
            raw_bytes = handle.read()
        post_snap: FileMetadataSnapshot = capture_file_metadata(path_obj)
    except (OSError, PathSafetyError, ValueError) as exc:
        errors.append(f"Failed read-only inspection of {file_name}: {exc}")
        return _finalize_common(
            operation_type=operation_type,
            component_kind=component_kind,
            outcome=OperationOutcome.FAILED,
            format_status=UsageStatsFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
            integrity_status=EvidenceIntegrityStatus.FAILED,
            storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
            artifact_id=resolved_artifact_id,
            file_name=file_name,
            sha256_digest=integrity.sha256_digest,
            byte_size=integrity.byte_size,
            user_id=effective_user_id,
            wire_tag_count=0,
            observed_wire_fields=(),
            xml_summary=None,
            started_utc=started_utc,
            errors=errors,
            warnings=warnings,
            limitations=limitations,
        )

    if pre_snap.stability_key() != post_snap.stability_key() or (
        integrity.post_stat is not None
        and post_snap.stability_key() != integrity.post_stat.stability_key()
    ):
        errors.append(f"Source file metadata changed during read-only inspection for {file_name}.")
        return _finalize_common(
            operation_type=operation_type,
            component_kind=component_kind,
            outcome=OperationOutcome.UNVERIFIED,
            format_status=UsageStatsFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
            integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
            storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
            artifact_id=resolved_artifact_id,
            file_name=file_name,
            sha256_digest=integrity.sha256_digest,
            byte_size=integrity.byte_size,
            user_id=effective_user_id,
            wire_tag_count=0,
            observed_wire_fields=(),
            xml_summary=None,
            started_utc=started_utc,
            errors=errors,
            warnings=warnings,
            limitations=limitations,
        )

    wire_tag_count = 0
    observed_fields: tuple[UsageStatsWireFieldSummary, ...] = ()
    xml_summary: UsageStatsXmlStructureSummary | None = None

    if len(raw_bytes) == 0:
        format_status = UsageStatsFormatStatus.EMPTY_FILE
        outcome = OperationOutcome.UNVERIFIED
        warnings.append(f"UsageStats file {file_name} is empty (0 bytes).")
    else:
        unsupported_msg = _detect_known_non_usagestats_magic(raw_bytes)
        if unsupported_msg is not None:
            format_status = UsageStatsFormatStatus.UNSUPPORTED_FORMAT
            outcome = OperationOutcome.FAILED
            errors.append(f"{file_name}: {unsupported_msg}")
        else:
            is_xml, xml_summary, xml_err = _inspect_xml_if_applicable(raw_bytes)
            if is_xml:
                if xml_err is not None:
                    format_status = UsageStatsFormatStatus.TRUNCATED_OR_MALFORMED_CONTENT
                    outcome = OperationOutcome.FAILED
                    errors.append(f"{file_name}: {xml_err}")
                else:
                    format_status = UsageStatsFormatStatus.XML_WELL_FORMED_SCHEMA_UNAVAILABLE
                    outcome = OperationOutcome.UNVERIFIED
                    warnings.append(
                        f"{file_name}: well-formed XML structure observed, but validated Android "
                        "UsageStats XML schema is unavailable; zero speculative records decoded."
                    )
            else:
                wire_ok, wire_tag_count, observed_fields, wire_err = (
                    _scan_protobuf_wire_framing(raw_bytes)
                )
                if not wire_ok:
                    format_status = UsageStatsFormatStatus.TRUNCATED_OR_MALFORMED_CONTENT
                    outcome = OperationOutcome.FAILED
                    errors.append(
                        f"{file_name}: {wire_err or 'Malformed protobuf wire framing.'}"
                    )
                else:
                    format_status = UsageStatsFormatStatus.PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE
                    outcome = OperationOutcome.UNVERIFIED
                    warnings.append(
                        f"{file_name}: valid protobuf wire framing ({wire_tag_count} tag(s)), "
                        "but validated Android UsageStats protobuf schema is unavailable; "
                        "zero speculative records decoded."
                    )

    return _finalize_common(
        operation_type=operation_type,
        component_kind=component_kind,
        outcome=outcome,
        format_status=format_status,
        integrity_status=integrity.status,
        storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
        artifact_id=resolved_artifact_id,
        file_name=file_name,
        sha256_digest=integrity.sha256_digest,
        byte_size=integrity.byte_size,
        user_id=effective_user_id,
        wire_tag_count=wire_tag_count,
        observed_wire_fields=observed_fields,
        xml_summary=xml_summary,
        started_utc=started_utc,
        errors=errors,
        warnings=warnings,
        limitations=limitations,
    )


def _finalize_common(
    *,
    operation_type: str,
    component_kind: str,
    outcome: OperationOutcome,
    format_status: UsageStatsFormatStatus,
    integrity_status: EvidenceIntegrityStatus,
    storage_origin: StorageOrigin,
    artifact_id: str | None,
    file_name: str,
    sha256_digest: str | None,
    byte_size: int | None,
    user_id: int | None,
    wire_tag_count: int,
    observed_wire_fields: tuple[UsageStatsWireFieldSummary, ...],
    xml_summary: UsageStatsXmlStructureSummary | None,
    started_utc: datetime,
    errors: list[str],
    warnings: list[str],
    limitations: list[str],
) -> dict[str, object]:
    audit = build_operation_audit_record(
        operation_type=operation_type,
        outcome=outcome,
        input_artifact_ids=(artifact_id,) if artifact_id else (),
        output_artifact_ids=(),
        started_utc=started_utc,
        completed_utc=datetime.now(timezone.utc),
        verification_outcome=integrity_status.value,
        include_sqlite_version=False,
        errors=errors,
        limitations=limitations,
        parameters={
            "parser_name": USAGE_STATS_PARSER_NAME,
            "parser_version": USAGE_STATS_PARSER_VERSION,
            "component_kind": component_kind,
            "file_name": file_name,
            "sha256_digest": sha256_digest,
            "byte_size": byte_size,
            "format_status": format_status.value,
            "schema_status": "UNAVAILABLE_USAGESTATS_SCHEMA",
            "wire_tag_count": wire_tag_count,
            "distinct_wire_field_count": len(observed_wire_fields),
            "xml_root_tag": xml_summary.root_tag if xml_summary is not None else None,
            "decoded_record_count": 0,
            "user_id": user_id,
        },
    )
    return {
        "component_kind": component_kind,
        "outcome": outcome,
        "format_status": format_status,
        "schema_status": "UNAVAILABLE_USAGESTATS_SCHEMA",
        "parser_name": USAGE_STATS_PARSER_NAME,
        "parser_version": USAGE_STATS_PARSER_VERSION,
        "artifact_id": artifact_id,
        "file_name": file_name,
        "sha256_digest": sha256_digest,
        "byte_size": byte_size,
        "integrity_status": integrity_status,
        "storage_origin": storage_origin,
        "user_id": user_id,
        "wire_tag_count": wire_tag_count,
        "observed_wire_fields": observed_wire_fields,
        "xml_summary": xml_summary,
        "timestamp_interpretation_status": TimestampInterpretationStatus.UNINTERPRETED,
        "timestamp_unit": TimestampUnit.UNKNOWN,
        "timestamp_epoch": TimestampEpoch.UNKNOWN,
        "warnings": tuple(warnings),
        "errors": tuple(errors),
        "limitations": tuple(sorted(set(limitations))),
        "audit_record": audit,
    }


def inspect_android_usage_stats_aggregate_file(
    file_path: str | Path,
    *,
    expected_sha256: str | None = None,
    artifact: Artifact | None = None,
    registry: EvidenceRegistry | None = None,
    user_id: int | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> UsageStatsAggregateInspection:
    """Component A: Safely inspect an aggregate UsageStats file without guessing schema."""
    common = _inspect_common_usage_file(
        file_path=file_path,
        operation_type="inspect_android_usage_stats_aggregate",
        component_kind="usage_stats_aggregate",
        expected_sha256=expected_sha256,
        artifact=artifact,
        registry=registry,
        user_id=user_id,
        chunk_size=chunk_size,
    )
    return UsageStatsAggregateInspection(
        **common,  # type: ignore[arg-type]
        aggregate_records=(),
    )


def inspect_android_usage_events_file(
    file_path: str | Path,
    *,
    expected_sha256: str | None = None,
    artifact: Artifact | None = None,
    registry: EvidenceRegistry | None = None,
    user_id: int | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> UsageEventsInspection:
    """Component B: Safely inspect a UsageEvents file without guessing event/schema mappings."""
    common = _inspect_common_usage_file(
        file_path=file_path,
        operation_type="inspect_android_usage_events",
        component_kind="usage_events",
        expected_sha256=expected_sha256,
        artifact=artifact,
        registry=registry,
        user_id=user_id,
        chunk_size=chunk_size,
    )
    return UsageEventsInspection(
        **common,  # type: ignore[arg-type]
        user_unlocked_assessment=evaluate_user_unlocked_observation(observed=False),
        usage_events=(),
    )


def inspect_android_usage_stats_directory(
    usagestats_dir: str | Path,
    *,
    user_id: int | None = None,
    expected_digests: dict[str, str] | None = None,
    registry: EvidenceRegistry | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> UsageStatsDirectoryInspection:
    """Inspect files inside a single-user UsageStats directory without crossing profiles."""
    if user_id is not None and (
        isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 0
    ):
        raise ValueError("user_id must be a non-negative integer or None.")

    started_utc = datetime.now(timezone.utc)
    dir_path = Path(usagestats_dir)
    errors: list[str] = []
    warnings: list[str] = []
    limitations: list[str] = list(_MISSING_EVIDENCE_LIMITATIONS)

    try:
        st = os.lstat(dir_path)
    except OSError as exc:
        errors.append(
            f"UsageStats directory {dir_path.name or '<root>'} unavailable ({type(exc).__name__})."
        )
        audit = build_operation_audit_record(
            operation_type="inspect_android_usage_stats_directory",
            outcome=OperationOutcome.FAILED,
            input_artifact_ids=(),
            output_artifact_ids=(),
            started_utc=started_utc,
            completed_utc=datetime.now(timezone.utc),
            verification_outcome=EvidenceIntegrityStatus.ABSENT_UNOBSERVED.value,
            include_sqlite_version=False,
            errors=errors,
            limitations=limitations,
            parameters={"user_id": user_id, "files_inspected": 0},
        )
        return UsageStatsDirectoryInspection(
            outcome=OperationOutcome.FAILED,
            parser_name=USAGE_STATS_PARSER_NAME,
            parser_version=USAGE_STATS_PARSER_VERSION,
            user_id=user_id,
            files_inspected=0,
            aggregate_inspections=(),
            event_inspections=(),
            warnings=(),
            errors=tuple(errors),
            limitations=tuple(sorted(set(limitations))),
            audit_record=audit,
        )

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        errors.append("UsageStats directory path must be a non-symlink directory.")
        audit = build_operation_audit_record(
            operation_type="inspect_android_usage_stats_directory",
            outcome=OperationOutcome.FAILED,
            input_artifact_ids=(),
            output_artifact_ids=(),
            started_utc=started_utc,
            completed_utc=datetime.now(timezone.utc),
            verification_outcome=EvidenceIntegrityStatus.FAILED.value,
            include_sqlite_version=False,
            errors=errors,
            limitations=limitations,
            parameters={"user_id": user_id, "files_inspected": 0},
        )
        return UsageStatsDirectoryInspection(
            outcome=OperationOutcome.FAILED,
            parser_name=USAGE_STATS_PARSER_NAME,
            parser_version=USAGE_STATS_PARSER_VERSION,
            user_id=user_id,
            files_inspected=0,
            aggregate_inspections=(),
            event_inspections=(),
            warnings=(),
            errors=tuple(errors),
            limitations=tuple(sorted(set(limitations))),
            audit_record=audit,
        )

    entries = sorted(dir_path.iterdir(), key=lambda p: p.name)
    agg_results: list[UsageStatsAggregateInspection] = []
    ev_results: list[UsageEventsInspection] = []
    inspected_count = 0

    for entry in entries:
        entry_st = os.lstat(entry)
        if stat.S_ISLNK(entry_st.st_mode):
            errors.append(f"Skipped symlink entry inside UsageStats directory: {entry.name}.")
            continue
        if stat.S_ISDIR(entry_st.st_mode):
            warnings.append(
                f"Subdirectory {entry.name!r} preserved untouched; directory recursion across "
                "interval/profile boundaries is not performed."
            )
            continue
        exp_sha = expected_digests.get(entry.name) if expected_digests else None
        agg_res = inspect_android_usage_stats_aggregate_file(
            entry,
            expected_sha256=exp_sha,
            registry=registry,
            user_id=user_id,
            chunk_size=chunk_size,
        )
        ev_res = inspect_android_usage_events_file(
            entry,
            expected_sha256=exp_sha,
            registry=registry,
            user_id=user_id,
            chunk_size=chunk_size,
        )
        agg_results.append(agg_res)
        ev_results.append(ev_res)
        inspected_count += 1
        warnings.extend(agg_res.warnings)
        errors.extend(agg_res.errors)

    if inspected_count == 0 and not errors:
        warnings.append(
            "UsageStats directory contains zero regular files; absence does not prove inactivity, deletion, or BFU state."
        )
        outcome = OperationOutcome.UNVERIFIED
    elif any(r.outcome == OperationOutcome.FAILED for r in agg_results) or errors:
        outcome = (
            OperationOutcome.PARTIAL
            if any(r.outcome != OperationOutcome.FAILED for r in agg_results)
            else OperationOutcome.FAILED
        )
    else:
        outcome = OperationOutcome.UNVERIFIED

    input_ids = tuple(
        sorted({r.artifact_id for r in agg_results if r.artifact_id is not None})
    )
    audit = build_operation_audit_record(
        operation_type="inspect_android_usage_stats_directory",
        outcome=outcome,
        input_artifact_ids=input_ids,
        output_artifact_ids=(),
        started_utc=started_utc,
        completed_utc=datetime.now(timezone.utc),
        verification_outcome=(
            EvidenceIntegrityStatus.VERIFIED.value
            if agg_results
            and all(r.integrity_status == EvidenceIntegrityStatus.VERIFIED for r in agg_results)
            else EvidenceIntegrityStatus.UNVERIFIED.value
        ),
        include_sqlite_version=False,
        errors=errors,
        limitations=limitations,
        parameters={
            "parser_name": USAGE_STATS_PARSER_NAME,
            "parser_version": USAGE_STATS_PARSER_VERSION,
            "user_id": user_id,
            "files_inspected": inspected_count,
            "decoded_aggregate_count": 0,
            "decoded_event_count": 0,
        },
    )

    return UsageStatsDirectoryInspection(
        outcome=outcome,
        parser_name=USAGE_STATS_PARSER_NAME,
        parser_version=USAGE_STATS_PARSER_VERSION,
        user_id=user_id,
        files_inspected=inspected_count,
        aggregate_inspections=tuple(agg_results),
        event_inspections=tuple(ev_results),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


__all__ = [
    "INSPECTED_INTERNAL_USER_UNLOCKED_EVENT_TYPE",
    "RawUsageEventCodePreservation",
    "USAGE_STATS_PARSER_NAME",
    "USAGE_STATS_PARSER_VERSION",
    "UsageEventsInspection",
    "UsageStatsAggregateInspection",
    "UsageStatsDirectoryInspection",
    "UsageStatsFormatStatus",
    "UsageStatsWireFieldSummary",
    "UsageStatsXmlStructureSummary",
    "UserUnlockedMarkerAssessment",
    "evaluate_user_unlocked_observation",
    "inspect_android_usage_events_file",
    "inspect_android_usage_stats_aggregate_file",
    "inspect_android_usage_stats_directory",
    "preserve_raw_usage_event_code",
]
