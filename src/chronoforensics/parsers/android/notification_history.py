"""Safe format identification and preservation for Android Notification History.

Strict Implementation Gate (WP4.3.4):
    Inspected AOSP Notification History uses protobuf-serialized files stored via
    AtomicFiles under version-dependent locations (for example,
    ``/data/system_ce/<user_id>/notification_history/history/``). However, no
    validated protobuf schema (message names, field numbers, wire types, or
    timestamp semantics) is available in the ChronoForensics repository research
    documentation.

    Accordingly, this module does **not** build a speculative protobuf decoder
    and does **not** fabricate parsed notification records. It performs:
      1. Read-only integrity & stability verification via WP4.2 primitives.
      2. Safe binary header and Protobuf wire-level framing identification.
      3. Preservation of hashes, file metadata, and user/profile boundaries.
      4. Explicit ``UNVERIFIED`` / ``FAILED`` structured outcomes and audit trails.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import os
from pathlib import Path
import stat

from chronoforensics.contracts.enums import EvidenceIntegrityStatus, StorageOrigin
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

NOTIFICATION_HISTORY_PARSER_NAME = "android_notification_history"
NOTIFICATION_HISTORY_PARSER_VERSION = "0.1.0"

PROTOBUF_WIRE_TYPE_NAMES: dict[int, str] = {
    0: "VARINT",
    1: "I64",
    2: "LEN",
    3: "SGROUP",
    4: "EGROUP",
    5: "I32",
}

_MAX_WIRE_SCAN_BYTES = 16 * 1024 * 1024  # 16 MiB bounded read guard


class NotificationHistoryFormatStatus(str, Enum):
    """Safe format-identification state without speculative protobuf decoding."""

    PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE = "PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE"
    EMPTY_FILE = "EMPTY_FILE"
    MISSING_FILE = "MISSING_FILE"
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    TRUNCATED_OR_MALFORMED_WIRE = "TRUNCATED_OR_MALFORMED_WIRE"
    INTEGRITY_OR_ACCESS_ERROR = "INTEGRITY_OR_ACCESS_ERROR"


@dataclass(frozen=True)
class ProtobufWireFieldSummary:
    """Observed top-level protobuf wire tag summary (no field-name inference)."""

    field_number: int
    wire_type: int
    wire_type_name: str
    occurrence_count: int


@dataclass(frozen=True)
class NotificationHistoryFileInspection:
    """Structured read-only format-identification & preservation outcome for one file."""

    outcome: OperationOutcome
    format_status: NotificationHistoryFormatStatus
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
    observed_wire_fields: tuple[ProtobufWireFieldSummary, ...]
    decoded_records: tuple[()]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    limitations: tuple[str, ...]
    audit_record: OperationAuditRecord

    def __post_init__(self) -> None:
        if self.decoded_records != ():
            raise ValueError(
                "decoded_records must remain empty while protobuf schema is unavailable."
            )
        if self.user_id is not None and (
            isinstance(self.user_id, bool) or not isinstance(self.user_id, int) or self.user_id < 0
        ):
            raise ValueError("user_id must be a non-negative integer or None.")


@dataclass(frozen=True)
class NotificationHistoryBatchResult:
    """Structured inspection outcome across multiple files for a single user boundary."""

    outcome: OperationOutcome
    parser_name: str
    parser_version: str
    user_id: int | None
    files_inspected: int
    file_results: tuple[NotificationHistoryFileInspection, ...]
    decoded_records: tuple[()]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    limitations: tuple[str, ...]
    audit_record: OperationAuditRecord


_REQUIRED_PROTOBUF_EVIDENCE: tuple[str, ...] = (
    "Validated NotificationHistoryProto / HistoricalNotification protobuf message definitions for the target Android release/OEM.",
    "Confirmed field numbers, wire types, and nested message structures.",
    "Confirmed timestamp field representation, unit, and epoch semantics.",
    "Confirmed semantics for multiple updates and partial/incremental history files.",
    "Confirmed user/profile directory boundaries and AtomicFiles rollover/retention behaviour.",
)

_COMMON_LIMITATIONS: tuple[str, ...] = (
    "Validated protobuf schema for Android Notification History is unavailable in repository research; zero speculative records were decoded.",
    "Notification History availability, enabled-by-default state, and retention period (e.g., 24 hours in an inspected revision) are version- and configuration-dependent.",
    "Missing Notification History files do not prove the feature was disabled, that no notifications existed, or that records were deleted.",
    "A single file is not assumed to correspond to a single notification, and Notification History is never merged with Notification SQLiteLog.",
)


def _detect_unsupported_magic(data: bytes) -> str | None:
    if data.startswith(b"SQLite format 3\x00"):
        return "SQLite database header detected instead of protobuf stream."
    stripped = data.lstrip()
    if stripped.startswith(b"<?xml") or stripped.startswith(b"<"):
        return "XML-like text content detected instead of protobuf stream."
    if stripped.startswith(b"{") or stripped.startswith(b"["):
        return "JSON-like text content detected instead of protobuf stream."
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return "ZIP archive magic bytes detected instead of protobuf stream."
    if data.startswith(b"%PDF-"):
        return "PDF magic bytes detected instead of protobuf stream."
    if data.startswith(b"\x7fELF"):
        return "ELF binary magic bytes detected instead of protobuf stream."
    return None


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Decode an unsigned base-128 protobuf varint (up to 10 bytes / 64-bit)."""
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
) -> tuple[bool, int, tuple[ProtobufWireFieldSummary, ...], str | None]:
    """Verify binary protobuf wire framing without assigning field semantics."""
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
            return False, tag_count, (), f"Invalid protobuf field number {field_number} at offset {offset}."
        if wire_type not in PROTOBUF_WIRE_TYPE_NAMES:
            return False, tag_count, (), f"Unsupported protobuf wire type {wire_type} for field {field_number}."

        if wire_type == 3:  # SGROUP
            group_stack.append(field_number)
        elif wire_type == 4:  # EGROUP
            if not group_stack or group_stack[-1] != field_number:
                return False, tag_count, (), f"Unmatched EGROUP tag for field {field_number}."
            group_stack.pop()
        elif wire_type == 0:  # VARINT
            try:
                _, offset = _read_varint(data, offset)
            except ValueError as exc:
                return False, tag_count, (), str(exc)
        elif wire_type == 1:  # I64
            if offset + 8 > length:
                return False, tag_count, (), "Truncated 64-bit fixed protobuf field."
            offset += 8
        elif wire_type == 5:  # I32
            if offset + 4 > length:
                return False, tag_count, (), "Truncated 32-bit fixed protobuf field."
            offset += 4
        elif wire_type == 2:  # LEN
            try:
                payload_len, offset = _read_varint(data, offset)
            except ValueError as exc:
                return False, tag_count, (), str(exc)
            if payload_len < 0 or offset + payload_len > length:
                return (
                    False,
                    tag_count,
                    (),
                    f"Truncated length-delimited protobuf field {field_number} (declared length {payload_len}).",
                )
            offset += payload_len

        tag_count += 1
        key = (field_number, wire_type)
        counts[key] = counts.get(key, 0) + 1

    if group_stack:
        return False, tag_count, (), f"Unclosed protobuf SGROUP tag(s): {group_stack}."

    summaries = tuple(
        ProtobufWireFieldSummary(
            field_number=field_num,
            wire_type=wtype,
            wire_type_name=PROTOBUF_WIRE_TYPE_NAMES[wtype],
            occurrence_count=occ,
        )
        for (field_num, wtype), occ in sorted(counts.items())
    )
    return True, tag_count, summaries, None


def inspect_android_notification_history_file(
    file_path: str | Path,
    *,
    expected_sha256: str | None = None,
    artifact: Artifact | None = None,
    registry: EvidenceRegistry | None = None,
    user_id: int | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> NotificationHistoryFileInspection:
    """Safely verify and identify a single Android Notification History file.

    Preserves hashes and metadata without modifying the source file and never
    performs speculative protobuf record decoding.
    """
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
    file_name = path_obj.name or "notification_history_entry"
    started_utc = datetime.now(timezone.utc)
    errors: list[str] = []
    warnings: list[str] = []
    limitations: list[str] = [*_COMMON_LIMITATIONS, *_REQUIRED_PROTOBUF_EVIDENCE]

    resolved_expected_sha = expected_sha256
    resolved_artifact_id = artifact.artifact_id if artifact is not None else None

    if artifact is not None:
        if resolved_expected_sha is not None and resolved_expected_sha != artifact.sha256_digest:
            errors.append(
                "Supplied expected_sha256 does not match Artifact.sha256_digest."
            )
            audit = build_operation_audit_record(
                operation_type="inspect_android_notification_history",
                outcome=OperationOutcome.FAILED,
                input_artifact_ids=(artifact.artifact_id,),
                output_artifact_ids=(),
                started_utc=started_utc,
                completed_utc=datetime.now(timezone.utc),
                verification_outcome=EvidenceIntegrityStatus.FAILED.value,
                include_sqlite_version=False,
                errors=errors,
                limitations=limitations,
                parameters={
                    "parser_name": NOTIFICATION_HISTORY_PARSER_NAME,
                    "parser_version": NOTIFICATION_HISTORY_PARSER_VERSION,
                    "file_name": file_name,
                    "format_status": NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR.value,
                    "schema_status": "UNAVAILABLE_PROTOBUF_SCHEMA",
                    "user_id": effective_user_id,
                },
            )
            return NotificationHistoryFileInspection(
                outcome=OperationOutcome.FAILED,
                format_status=NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
                schema_status="UNAVAILABLE_PROTOBUF_SCHEMA",
                parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
                parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
                artifact_id=artifact.artifact_id,
                file_name=file_name,
                sha256_digest=None,
                byte_size=None,
                integrity_status=EvidenceIntegrityStatus.FAILED,
                storage_origin=artifact.storage_origin,
                user_id=effective_user_id,
                wire_tag_count=0,
                observed_wire_fields=(),
                decoded_records=(),
                warnings=(),
                errors=tuple(errors),
                limitations=tuple(sorted(set(limitations))),
                audit_record=audit,
            )
        resolved_expected_sha = artifact.sha256_digest

    if registry is not None and resolved_artifact_id is not None:
        try:
            reg_art = registry.get_artifact(resolved_artifact_id)
        except KeyError as exc:
            errors.append(f"Artifact missing from supplied EvidenceRegistry: {exc}")
            audit = build_operation_audit_record(
                operation_type="inspect_android_notification_history",
                outcome=OperationOutcome.FAILED,
                input_artifact_ids=(resolved_artifact_id,),
                output_artifact_ids=(),
                started_utc=started_utc,
                completed_utc=datetime.now(timezone.utc),
                verification_outcome=EvidenceIntegrityStatus.FAILED.value,
                include_sqlite_version=False,
                errors=errors,
                limitations=limitations,
                parameters={
                    "parser_name": NOTIFICATION_HISTORY_PARSER_NAME,
                    "parser_version": NOTIFICATION_HISTORY_PARSER_VERSION,
                    "file_name": file_name,
                    "format_status": NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR.value,
                    "schema_status": "UNAVAILABLE_PROTOBUF_SCHEMA",
                    "user_id": effective_user_id,
                },
            )
            return NotificationHistoryFileInspection(
                outcome=OperationOutcome.FAILED,
                format_status=NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
                schema_status="UNAVAILABLE_PROTOBUF_SCHEMA",
                parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
                parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
                artifact_id=resolved_artifact_id,
                file_name=file_name,
                sha256_digest=None,
                byte_size=None,
                integrity_status=EvidenceIntegrityStatus.FAILED,
                storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
                user_id=effective_user_id,
                wire_tag_count=0,
                observed_wire_fields=(),
                decoded_records=(),
                warnings=(),
                errors=tuple(errors),
                limitations=tuple(sorted(set(limitations))),
                audit_record=audit,
            )
        if (
            resolved_expected_sha is not None
            and reg_art.sha256_digest != resolved_expected_sha
        ):
            errors.append(
                "Supplied expected digest does not match registered Artifact sha256_digest."
            )
            return _build_failed_inspection(
                format_status=NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
                integrity_status=EvidenceIntegrityStatus.FAILED,
                artifact_id=resolved_artifact_id,
                file_name=file_name,
                sha256_digest=None,
                byte_size=None,
                user_id=effective_user_id,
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
            errors.append(
                f"Registered Artifact integrity_status is {status_val.value}."
            )
            audit = build_operation_audit_record(
                operation_type="inspect_android_notification_history",
                outcome=out,
                input_artifact_ids=(resolved_artifact_id,),
                output_artifact_ids=(),
                started_utc=started_utc,
                completed_utc=datetime.now(timezone.utc),
                verification_outcome=status_val.value,
                include_sqlite_version=False,
                errors=errors,
                limitations=limitations,
                parameters={
                    "parser_name": NOTIFICATION_HISTORY_PARSER_NAME,
                    "parser_version": NOTIFICATION_HISTORY_PARSER_VERSION,
                    "file_name": file_name,
                    "format_status": NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR.value,
                    "schema_status": "UNAVAILABLE_PROTOBUF_SCHEMA",
                    "user_id": effective_user_id,
                },
            )
            return NotificationHistoryFileInspection(
                outcome=out,
                format_status=NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
                schema_status="UNAVAILABLE_PROTOBUF_SCHEMA",
                parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
                parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
                artifact_id=resolved_artifact_id,
                file_name=file_name,
                sha256_digest=None,
                byte_size=None,
                integrity_status=status_val,
                storage_origin=reg_art.storage_origin,
                user_id=effective_user_id,
                wire_tag_count=0,
                observed_wire_fields=(),
                decoded_records=(),
                warnings=(),
                errors=tuple(errors),
                limitations=tuple(sorted(set(limitations))),
                audit_record=audit,
            )

    # Check existence / regular file without leaking raw host filesystem path in public errors
    if not path_obj.exists() and not path_obj.is_symlink():
        errors.append(f"Notification History file not found: {file_name}.")
        audit = build_operation_audit_record(
            operation_type="inspect_android_notification_history",
            outcome=OperationOutcome.FAILED,
            input_artifact_ids=(resolved_artifact_id,) if resolved_artifact_id else (),
            output_artifact_ids=(),
            started_utc=started_utc,
            completed_utc=datetime.now(timezone.utc),
            verification_outcome=EvidenceIntegrityStatus.ABSENT_UNOBSERVED.value,
            include_sqlite_version=False,
            errors=errors,
            limitations=limitations,
            parameters={
                "parser_name": NOTIFICATION_HISTORY_PARSER_NAME,
                "parser_version": NOTIFICATION_HISTORY_PARSER_VERSION,
                "file_name": file_name,
                "format_status": NotificationHistoryFormatStatus.MISSING_FILE.value,
                "schema_status": "UNAVAILABLE_PROTOBUF_SCHEMA",
                "user_id": effective_user_id,
            },
        )
        return NotificationHistoryFileInspection(
            outcome=OperationOutcome.FAILED,
            format_status=NotificationHistoryFormatStatus.MISSING_FILE,
            schema_status="UNAVAILABLE_PROTOBUF_SCHEMA",
            parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
            parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
            artifact_id=resolved_artifact_id,
            file_name=file_name,
            sha256_digest=None,
            byte_size=None,
            integrity_status=EvidenceIntegrityStatus.ABSENT_UNOBSERVED,
            storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
            user_id=effective_user_id,
            wire_tag_count=0,
            observed_wire_fields=(),
            decoded_records=(),
            warnings=(),
            errors=tuple(errors),
            limitations=tuple(sorted(set(limitations))),
            audit_record=audit,
        )

    integrity = build_integrity_record(
        path_obj,
        expected_digest=resolved_expected_sha,
        chunk_size=chunk_size,
    )
    if integrity.status in (EvidenceIntegrityStatus.FAILED, EvidenceIntegrityStatus.ABSENT_UNOBSERVED):
        errors.append(f"Integrity verification failed for {file_name} ({integrity.status.value}).")
        audit = build_operation_audit_record(
            operation_type="inspect_android_notification_history",
            outcome=OperationOutcome.FAILED,
            input_artifact_ids=(resolved_artifact_id,) if resolved_artifact_id else (),
            output_artifact_ids=(),
            started_utc=started_utc,
            completed_utc=datetime.now(timezone.utc),
            verification_outcome=integrity.status.value,
            include_sqlite_version=False,
            errors=errors,
            limitations=limitations,
            parameters={
                "parser_name": NOTIFICATION_HISTORY_PARSER_NAME,
                "parser_version": NOTIFICATION_HISTORY_PARSER_VERSION,
                "file_name": file_name,
                "format_status": NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR.value,
                "schema_status": "UNAVAILABLE_PROTOBUF_SCHEMA",
                "user_id": effective_user_id,
            },
        )
        return NotificationHistoryFileInspection(
            outcome=OperationOutcome.FAILED,
            format_status=NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
            schema_status="UNAVAILABLE_PROTOBUF_SCHEMA",
            parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
            parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
            artifact_id=resolved_artifact_id,
            file_name=file_name,
            sha256_digest=integrity.sha256_digest,
            byte_size=integrity.byte_size,
            integrity_status=integrity.status,
            storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
            user_id=effective_user_id,
            wire_tag_count=0,
            observed_wire_fields=(),
            decoded_records=(),
            warnings=(),
            errors=tuple(errors),
            limitations=tuple(sorted(set(limitations))),
            audit_record=audit,
        )

    if not integrity.source_stable:
        errors.append(f"Source file metadata changed during verification for {file_name}.")
        audit = build_operation_audit_record(
            operation_type="inspect_android_notification_history",
            outcome=OperationOutcome.UNVERIFIED,
            input_artifact_ids=(resolved_artifact_id,) if resolved_artifact_id else (),
            output_artifact_ids=(),
            started_utc=started_utc,
            completed_utc=datetime.now(timezone.utc),
            verification_outcome=EvidenceIntegrityStatus.UNVERIFIED.value,
            include_sqlite_version=False,
            errors=errors,
            limitations=limitations,
            parameters={
                "parser_name": NOTIFICATION_HISTORY_PARSER_NAME,
                "parser_version": NOTIFICATION_HISTORY_PARSER_VERSION,
                "file_name": file_name,
                "format_status": NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR.value,
                "schema_status": "UNAVAILABLE_PROTOBUF_SCHEMA",
                "user_id": effective_user_id,
            },
        )
        return NotificationHistoryFileInspection(
            outcome=OperationOutcome.UNVERIFIED,
            format_status=NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
            schema_status="UNAVAILABLE_PROTOBUF_SCHEMA",
            parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
            parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
            artifact_id=resolved_artifact_id,
            file_name=file_name,
            sha256_digest=integrity.sha256_digest,
            byte_size=integrity.byte_size,
            integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
            storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
            user_id=effective_user_id,
            wire_tag_count=0,
            observed_wire_fields=(),
            decoded_records=(),
            warnings=(),
            errors=tuple(errors),
            limitations=tuple(sorted(set(limitations))),
            audit_record=audit,
        )

    if resolved_artifact_id is None and integrity.sha256_digest is not None:
        resolved_artifact_id = make_artifact_id(
            {
                "logical_name": file_name,
                "sha256_digest": integrity.sha256_digest,
                "user_id": effective_user_id,
                "source_kind": "android_notification_history",
            }
        )

    # Read strictly in binary 'rb' mode after regular-file validation
    try:
        validate_regular_evidence_file(path_obj)
        pre_snap: FileMetadataSnapshot = capture_file_metadata(path_obj)
        if pre_snap.size_bytes > _MAX_WIRE_SCAN_BYTES:
            raise ValueError(
                f"File size {pre_snap.size_bytes} exceeds bounded wire-inspection limit {_MAX_WIRE_SCAN_BYTES}."
            )
        with open(path_obj, "rb") as handle:
            raw_bytes = handle.read()
        post_snap: FileMetadataSnapshot = capture_file_metadata(path_obj)
    except (OSError, PathSafetyError, ValueError) as exc:
        errors.append(f"Failed read-only inspection of {file_name}: {exc}")
        return _build_failed_inspection(
            format_status=NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
            integrity_status=EvidenceIntegrityStatus.FAILED,
            artifact_id=resolved_artifact_id,
            file_name=file_name,
            sha256_digest=integrity.sha256_digest,
            byte_size=integrity.byte_size,
            user_id=effective_user_id,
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
        audit = build_operation_audit_record(
            operation_type="inspect_android_notification_history",
            outcome=OperationOutcome.UNVERIFIED,
            input_artifact_ids=(resolved_artifact_id,) if resolved_artifact_id else (),
            output_artifact_ids=(),
            started_utc=started_utc,
            completed_utc=datetime.now(timezone.utc),
            verification_outcome=EvidenceIntegrityStatus.UNVERIFIED.value,
            include_sqlite_version=False,
            errors=errors,
            limitations=limitations,
            parameters={
                "parser_name": NOTIFICATION_HISTORY_PARSER_NAME,
                "parser_version": NOTIFICATION_HISTORY_PARSER_VERSION,
                "file_name": file_name,
                "format_status": NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR.value,
                "schema_status": "UNAVAILABLE_PROTOBUF_SCHEMA",
                "user_id": effective_user_id,
            },
        )
        return NotificationHistoryFileInspection(
            outcome=OperationOutcome.UNVERIFIED,
            format_status=NotificationHistoryFormatStatus.INTEGRITY_OR_ACCESS_ERROR,
            schema_status="UNAVAILABLE_PROTOBUF_SCHEMA",
            parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
            parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
            artifact_id=resolved_artifact_id,
            file_name=file_name,
            sha256_digest=integrity.sha256_digest,
            byte_size=integrity.byte_size,
            integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
            storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
            user_id=effective_user_id,
            wire_tag_count=0,
            observed_wire_fields=(),
            decoded_records=(),
            warnings=(),
            errors=tuple(errors),
            limitations=tuple(sorted(set(limitations))),
            audit_record=audit,
        )

    wire_tag_count = 0
    observed_fields: tuple[ProtobufWireFieldSummary, ...] = ()
    if len(raw_bytes) == 0:
        format_status = NotificationHistoryFormatStatus.EMPTY_FILE
        outcome = OperationOutcome.UNVERIFIED
        warnings.append(f"Notification History file {file_name} is empty (0 bytes).")
    else:
        unsupported_msg = _detect_unsupported_magic(raw_bytes)
        if unsupported_msg is not None:
            format_status = NotificationHistoryFormatStatus.UNSUPPORTED_FORMAT
            outcome = OperationOutcome.FAILED
            errors.append(f"{file_name}: {unsupported_msg}")
        else:
            wire_ok, wire_tag_count, observed_fields, wire_err = _scan_protobuf_wire_framing(
                raw_bytes
            )
            if not wire_ok:
                format_status = NotificationHistoryFormatStatus.TRUNCATED_OR_MALFORMED_WIRE
                outcome = OperationOutcome.FAILED
                errors.append(f"{file_name}: {wire_err or 'Malformed protobuf wire framing.'}")
            else:
                format_status = (
                    NotificationHistoryFormatStatus.PROTOBUF_WIRE_VALID_SCHEMA_UNAVAILABLE
                )
                outcome = OperationOutcome.UNVERIFIED
                warnings.append(
                    f"{file_name}: valid protobuf wire framing ({wire_tag_count} tag(s) across "
                    f"{len(observed_fields)} distinct field/wire-type pair(s)), but protobuf "
                    "message schema is unavailable; no speculative notification records decoded."
                )

    completed_utc = datetime.now(timezone.utc)
    audit = build_operation_audit_record(
        operation_type="inspect_android_notification_history",
        outcome=outcome,
        input_artifact_ids=(resolved_artifact_id,) if resolved_artifact_id else (),
        output_artifact_ids=(),
        started_utc=started_utc,
        completed_utc=completed_utc,
        verification_outcome=integrity.status.value,
        include_sqlite_version=False,
        errors=errors,
        limitations=limitations,
        parameters={
            "parser_name": NOTIFICATION_HISTORY_PARSER_NAME,
            "parser_version": NOTIFICATION_HISTORY_PARSER_VERSION,
            "file_name": file_name,
            "sha256_digest": integrity.sha256_digest,
            "byte_size": integrity.byte_size,
            "format_status": format_status.value,
            "schema_status": "UNAVAILABLE_PROTOBUF_SCHEMA",
            "wire_tag_count": wire_tag_count,
            "distinct_wire_field_count": len(observed_fields),
            "decoded_record_count": 0,
            "user_id": effective_user_id,
        },
    )

    return NotificationHistoryFileInspection(
        outcome=outcome,
        format_status=format_status,
        schema_status="UNAVAILABLE_PROTOBUF_SCHEMA",
        parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
        parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
        artifact_id=resolved_artifact_id,
        file_name=file_name,
        sha256_digest=integrity.sha256_digest,
        byte_size=integrity.byte_size,
        integrity_status=integrity.status,
        storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
        user_id=effective_user_id,
        wire_tag_count=wire_tag_count,
        observed_wire_fields=observed_fields,
        decoded_records=(),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


def _build_failed_inspection(
    *,
    format_status: NotificationHistoryFormatStatus,
    integrity_status: EvidenceIntegrityStatus,
    artifact_id: str | None,
    file_name: str,
    sha256_digest: str | None,
    byte_size: int | None,
    user_id: int | None,
    started_utc: datetime,
    errors: list[str],
    warnings: list[str],
    limitations: list[str],
) -> NotificationHistoryFileInspection:
    audit = build_operation_audit_record(
        operation_type="inspect_android_notification_history",
        outcome=OperationOutcome.FAILED,
        input_artifact_ids=(artifact_id,) if artifact_id else (),
        output_artifact_ids=(),
        started_utc=started_utc,
        completed_utc=datetime.now(timezone.utc),
        verification_outcome=integrity_status.value,
        include_sqlite_version=False,
        errors=errors,
        limitations=limitations,
        parameters={
            "parser_name": NOTIFICATION_HISTORY_PARSER_NAME,
            "parser_version": NOTIFICATION_HISTORY_PARSER_VERSION,
            "file_name": file_name,
            "format_status": format_status.value,
            "schema_status": "UNAVAILABLE_PROTOBUF_SCHEMA",
            "user_id": user_id,
        },
    )
    return NotificationHistoryFileInspection(
        outcome=OperationOutcome.FAILED,
        format_status=format_status,
        schema_status="UNAVAILABLE_PROTOBUF_SCHEMA",
        parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
        parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
        artifact_id=artifact_id,
        file_name=file_name,
        sha256_digest=sha256_digest,
        byte_size=byte_size,
        integrity_status=integrity_status,
        storage_origin=StorageOrigin.FILESYSTEM_ARTIFACT,
        user_id=user_id,
        wire_tag_count=0,
        observed_wire_fields=(),
        decoded_records=(),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


def inspect_android_notification_history_directory(
    history_dir: str | Path,
    *,
    user_id: int | None = None,
    expected_digests: dict[str, str] | None = None,
    registry: EvidenceRegistry | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> NotificationHistoryBatchResult:
    """Inspect multiple Notification History files within a single user boundary.

    Does not recurse across user directories and does not merge records across
    files or users.
    """
    if user_id is not None and (
        isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 0
    ):
        raise ValueError("user_id must be a non-negative integer or None.")

    started_utc = datetime.now(timezone.utc)
    dir_path = Path(history_dir)
    errors: list[str] = []
    warnings: list[str] = []
    limitations: list[str] = [*_COMMON_LIMITATIONS, *_REQUIRED_PROTOBUF_EVIDENCE]

    try:
        st = os.lstat(dir_path)
    except OSError as exc:
        errors.append(
            f"Notification History directory {dir_path.name or '<root>'} unavailable ({type(exc).__name__})."
        )
        audit = build_operation_audit_record(
            operation_type="inspect_android_notification_history_batch",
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
        return NotificationHistoryBatchResult(
            outcome=OperationOutcome.FAILED,
            parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
            parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
            user_id=user_id,
            files_inspected=0,
            file_results=(),
            decoded_records=(),
            warnings=(),
            errors=tuple(errors),
            limitations=tuple(sorted(set(limitations))),
            audit_record=audit,
        )

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        errors.append("Notification History directory path must be a non-symlink directory.")
        audit = build_operation_audit_record(
            operation_type="inspect_android_notification_history_batch",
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
        return NotificationHistoryBatchResult(
            outcome=OperationOutcome.FAILED,
            parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
            parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
            user_id=user_id,
            files_inspected=0,
            file_results=(),
            decoded_records=(),
            warnings=(),
            errors=tuple(errors),
            limitations=tuple(sorted(set(limitations))),
            audit_record=audit,
        )

    entries = sorted(dir_path.iterdir(), key=lambda p: p.name)
    file_results: list[NotificationHistoryFileInspection] = []
    for entry in entries:
        entry_st = os.lstat(entry)
        if stat.S_ISLNK(entry_st.st_mode):
            errors.append(f"Skipped symlink entry inside Notification History directory: {entry.name}.")
            continue
        if stat.S_ISDIR(entry_st.st_mode):
            warnings.append(
                f"Subdirectory {entry.name!r} preserved untouched; directory recursion across "
                "profile boundaries is not performed."
            )
            continue
        exp_sha = expected_digests.get(entry.name) if expected_digests else None
        res = inspect_android_notification_history_file(
            entry,
            expected_sha256=exp_sha,
            registry=registry,
            user_id=user_id,
            chunk_size=chunk_size,
        )
        file_results.append(res)
        warnings.extend(res.warnings)
        errors.extend(res.errors)

    if not file_results and not errors:
        warnings.append(
            "Notification History directory contains zero files; absence does not prove feature was disabled or notifications never existed."
        )
        batch_outcome = OperationOutcome.UNVERIFIED
    elif any(r.outcome == OperationOutcome.FAILED for r in file_results) or errors:
        batch_outcome = (
            OperationOutcome.PARTIAL
            if any(r.outcome != OperationOutcome.FAILED for r in file_results)
            else OperationOutcome.FAILED
        )
    else:
        batch_outcome = OperationOutcome.UNVERIFIED

    input_ids = tuple(
        sorted({r.artifact_id for r in file_results if r.artifact_id is not None})
    )
    audit = build_operation_audit_record(
        operation_type="inspect_android_notification_history_batch",
        outcome=batch_outcome,
        input_artifact_ids=input_ids,
        output_artifact_ids=(),
        started_utc=started_utc,
        completed_utc=datetime.now(timezone.utc),
        verification_outcome=(
            EvidenceIntegrityStatus.VERIFIED.value
            if file_results
            and all(
                r.integrity_status == EvidenceIntegrityStatus.VERIFIED
                for r in file_results
            )
            else EvidenceIntegrityStatus.UNVERIFIED.value
        ),
        include_sqlite_version=False,
        errors=errors,
        limitations=limitations,
        parameters={
            "parser_name": NOTIFICATION_HISTORY_PARSER_NAME,
            "parser_version": NOTIFICATION_HISTORY_PARSER_VERSION,
            "user_id": user_id,
            "files_inspected": len(file_results),
            "decoded_record_count": 0,
        },
    )

    return NotificationHistoryBatchResult(
        outcome=batch_outcome,
        parser_name=NOTIFICATION_HISTORY_PARSER_NAME,
        parser_version=NOTIFICATION_HISTORY_PARSER_VERSION,
        user_id=user_id,
        files_inspected=len(file_results),
        file_results=tuple(file_results),
        decoded_records=(),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


__all__ = [
    "NOTIFICATION_HISTORY_PARSER_NAME",
    "NOTIFICATION_HISTORY_PARSER_VERSION",
    "NotificationHistoryBatchResult",
    "NotificationHistoryFileInspection",
    "NotificationHistoryFormatStatus",
    "PROTOBUF_WIRE_TYPE_NAMES",
    "ProtobufWireFieldSummary",
    "inspect_android_notification_history_directory",
    "inspect_android_notification_history_file",
]
