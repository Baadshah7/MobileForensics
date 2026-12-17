"""Streaming SHA-256 evidence integrity and audit-trail primitives (WP4.2).

Key forensic invariants:
    1. Original evidence is opened strictly read-only (``'rb'``) and streamed
       in bounded-size chunks without loading entire files into memory.
    2. Missing or unreadable files are never classified as ``VERIFIED``.
    3. When no independent reference digest is provided, computed digests are
       recorded as ``UNVERIFIED`` (never inventing an expected hash).
    4. Pre- and post-hashing filesystem metadata snapshots detect source
       instability during hashing; metadata stability alone never proves the
       file could not have changed outside observed metadata fields.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import os
from pathlib import Path
import platform
import sqlite3
import stat
from typing import Any

from chronoforensics import __version__ as PACKAGE_VERSION
from chronoforensics.contracts.enums import EvidenceIntegrityStatus
from chronoforensics.contracts.identifiers import canonical_encode_value, validate_identifier
from chronoforensics.contracts.models import _normalize_kv_tuple, _normalize_str_tuple

DEFAULT_CHUNK_SIZE: int = 65536


class PathSafetyError(ValueError):
    """Raised when a filesystem path violates forensic safety constraints."""


class OperationOutcome(str, Enum):
    """Explicit forensic operation completion outcome."""

    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"
    UNVERIFIED = "UNVERIFIED"


@dataclass(frozen=True)
class FileMetadataSnapshot:
    """Point-in-time filesystem metadata captured without modifying the file."""

    path: str
    size_bytes: int
    mtime_ns: int
    ctime_ns: int
    inode: int
    device: int
    mode: int
    birth_timestamp_ns: int | None = None

    def stability_key(self) -> tuple[int, int, int, int, int]:
        """Return tuple of metadata fields compared before and after hashing."""
        return (self.size_bytes, self.mtime_ns, self.ctime_ns, self.inode, self.device)

    @property
    def modified_utc(self) -> datetime:
        """Return modification time as UTC datetime (microsecond resolution)."""
        sec, rem_ns = divmod(self.mtime_ns, 1_000_000_000)
        return datetime.fromtimestamp(sec, tz=timezone.utc).replace(
            microsecond=rem_ns // 1000
        )

    @property
    def created_utc(self) -> datetime | None:
        """Return birth/creation time as UTC datetime when available, else None."""
        if self.birth_timestamp_ns is None:
            return None
        sec, rem_ns = divmod(self.birth_timestamp_ns, 1_000_000_000)
        return datetime.fromtimestamp(sec, tz=timezone.utc).replace(
            microsecond=rem_ns // 1000
        )


@dataclass(frozen=True)
class IntegrityRecord:
    """Outcome of hashing and/or verifying a single filesystem evidence object."""

    source_path: str
    file_name: str
    sha256_digest: str | None
    byte_size: int | None
    status: EvidenceIntegrityStatus
    source_stable: bool
    pre_stat: FileMetadataSnapshot | None
    post_stat: FileMetadataSnapshot | None
    chunk_size: int
    hash_algorithm: str = "SHA-256"
    expected_digest: str | None = None
    error: str | None = None
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.source_path, str) or not self.source_path.strip():
            raise ValueError("source_path must be a non-empty string.")
        if not isinstance(self.file_name, str) or not self.file_name.strip():
            raise ValueError("file_name must be a non-empty string.")
        if self.sha256_digest is not None:
            validate_sha256_digest(self.sha256_digest, field_name="sha256_digest")
        if self.expected_digest is not None:
            validate_sha256_digest(self.expected_digest, field_name="expected_digest")
        if self.byte_size is not None and (
            isinstance(self.byte_size, bool) or self.byte_size < 0
        ):
            raise ValueError("byte_size must be a non-negative integer or None.")
        if not isinstance(self.status, EvidenceIntegrityStatus):
            raise TypeError("status must be an EvidenceIntegrityStatus.")
        if not isinstance(self.source_stable, bool):
            raise TypeError("source_stable must be a bool.")
        if isinstance(self.chunk_size, bool) or not isinstance(self.chunk_size, int) or self.chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer.")
        if self.status == EvidenceIntegrityStatus.VERIFIED:
            if self.sha256_digest is None or self.expected_digest is None:
                raise ValueError("VERIFIED status requires both sha256_digest and expected_digest.")
            if not self.source_stable:
                raise ValueError("VERIFIED status requires source_stable=True.")


@dataclass(frozen=True)
class OperationAuditRecord:
    """Structured deterministic audit record for acquisition and inspection operations."""

    operation_id: str
    operation_type: str
    outcome: OperationOutcome
    input_artifact_ids: tuple[str, ...]
    output_artifact_ids: tuple[str, ...]
    started_utc: datetime
    completed_utc: datetime
    tool_version: str
    python_version: str
    sqlite_version: str | None
    hash_algorithm: str
    verification_outcome: str
    errors: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    parameters: tuple[tuple[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.operation_id, str) or not self.operation_id.startswith("op_"):
            raise ValueError("operation_id must start with 'op_'.")
        hex_part = self.operation_id[3:]
        if len(hex_part) != 64 or any(ch not in "0123456789abcdef" for ch in hex_part):
            raise ValueError("operation_id must end with 64 lowercase hex characters.")
        if not isinstance(self.operation_type, str) or not self.operation_type.strip():
            raise ValueError("operation_type must be a non-empty string.")
        if not isinstance(self.outcome, OperationOutcome):
            raise TypeError("outcome must be an OperationOutcome.")
        if self.started_utc.tzinfo is None or self.completed_utc.tzinfo is None:
            raise ValueError("started_utc and completed_utc must be timezone-aware.")
        if self.completed_utc < self.started_utc:
            raise ValueError("completed_utc cannot precede started_utc.")
        if not isinstance(self.verification_outcome, str) or not self.verification_outcome.strip():
            raise ValueError("verification_outcome must be a non-empty string.")
        for art_id in self.input_artifact_ids:
            validate_identifier(art_id, expected_prefix="art_")
        for art_id in self.output_artifact_ids:
            validate_identifier(art_id, expected_prefix="art_")
        object.__setattr__(
            self,
            "input_artifact_ids",
            tuple(sorted(set(self.input_artifact_ids))),
        )
        object.__setattr__(
            self,
            "output_artifact_ids",
            tuple(sorted(set(self.output_artifact_ids))),
        )
        object.__setattr__(
            self,
            "errors",
            _normalize_str_tuple(self.errors, "errors", allow_empty=True, deduplicate_sort=False),
        )
        object.__setattr__(
            self,
            "limitations",
            _normalize_str_tuple(
                self.limitations, "limitations", allow_empty=True, deduplicate_sort=True
            ),
        )
        object.__setattr__(
            self,
            "parameters",
            _normalize_kv_tuple(self.parameters, "parameters"),
        )


def validate_sha256_digest(digest: str, *, field_name: str = "sha256_digest") -> str:
    """Validate and return a 64-character lowercase hexadecimal SHA-256 digest."""
    if not isinstance(digest, str):
        raise TypeError(f"{field_name} must be a string, got {type(digest).__name__}.")
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise ValueError(
            f"{field_name} must be a 64-character lowercase hexadecimal SHA-256 digest."
        )
    return digest


def _validate_chunk_size(chunk_size: int) -> int:
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError(f"chunk_size must be a positive integer, got {chunk_size!r}.")
    return chunk_size


def _extract_birth_timestamp_ns(st: os.stat_result) -> int | None:
    """Extract file birth/creation timestamp in nanoseconds when reliably available."""
    birth_ns = getattr(st, "st_birthtime_ns", None)
    if isinstance(birth_ns, int):
        return birth_ns
    birth_sec = getattr(st, "st_birthtime", None)
    if isinstance(birth_sec, (int, float)):
        return int(birth_sec * 1_000_000_000)
    # On Windows NT, st_ctime_ns represents file creation time rather than POSIX inode change time.
    if os.name == "nt":
        return st.st_ctime_ns
    return None


def validate_regular_evidence_file(path: str | Path) -> Path:
    """Verify ``path`` is an existing, non-symlink regular file without modifying it."""
    if isinstance(path, Path):
        raw_str = str(path)
    elif isinstance(path, str):
        raw_str = path
    else:
        raise TypeError(f"path must be str or Path, got {type(path).__name__}.")
    if not raw_str.strip() or "\x00" in raw_str:
        raise PathSafetyError(f"Unsafe or empty source path: {raw_str!r}")

    candidate = Path(raw_str)
    # Check each existing ancestor and the target for symlinks where possible via lstat on target.
    st = os.lstat(candidate)
    if stat.S_ISLNK(st.st_mode):
        raise PathSafetyError(f"Symlink source paths are not permitted: {candidate}")
    if not stat.S_ISREG(st.st_mode):
        raise PathSafetyError(f"Source path is not a regular file: {candidate}")
    return candidate


def capture_file_metadata(path: str | Path) -> FileMetadataSnapshot:
    """Capture a read-only ``FileMetadataSnapshot`` via ``os.lstat``."""
    target = validate_regular_evidence_file(path)
    st = os.lstat(target)
    return FileMetadataSnapshot(
        path=str(target.resolve()),
        size_bytes=st.st_size,
        mtime_ns=st.st_mtime_ns,
        ctime_ns=st.st_ctime_ns,
        inode=st.st_ino,
        device=st.st_dev,
        mode=stat.S_IMODE(st.st_mode),
        birth_timestamp_ns=_extract_birth_timestamp_ns(st),
    )


def calculate_file_size(path: str | Path) -> int:
    """Return exact byte size of a regular non-symlink file."""
    return capture_file_metadata(path).size_bytes


def calculate_sha256(path: str | Path, *, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Stream-hash ``path`` in bounded chunks and return 64-char lowercase SHA-256 hex."""
    resolved_chunk_size = _validate_chunk_size(chunk_size)
    target = validate_regular_evidence_file(path)
    hasher = hashlib.sha256()
    with open(target, "rb") as handle:
        while True:
            chunk = handle.read(resolved_chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_sha256(
    path: str | Path,
    expected_digest: str,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> IntegrityRecord:
    """Verify ``path`` against ``expected_digest`` with pre/post metadata stability checks."""
    validated_expected = validate_sha256_digest(expected_digest, field_name="expected_digest")
    return build_integrity_record(
        path,
        expected_digest=validated_expected,
        chunk_size=chunk_size,
    )


def build_integrity_record(
    path: str | Path,
    *,
    expected_digest: str | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> IntegrityRecord:
    """Hash ``path`` safely and return a structured ``IntegrityRecord``.

    If ``expected_digest`` is ``None``, no expected hash is invented and the
    returned status is ``UNVERIFIED`` (or ``ABSENT_UNOBSERVED`` / ``FAILED`` on
    filesystem errors). Metadata stability between pre- and post-hashing
    snapshots is checked, while noting that metadata alone cannot prove no
    concurrent modification occurred.
    """
    resolved_chunk_size = _validate_chunk_size(chunk_size)
    validated_expected = (
        validate_sha256_digest(expected_digest, field_name="expected_digest")
        if expected_digest is not None
        else None
    )

    path_str = str(path)
    file_name = Path(path_str).name or path_str
    pre_stat: FileMetadataSnapshot | None = None
    post_stat: FileMetadataSnapshot | None = None
    limitations: list[str] = [
        "Metadata stability checks cannot independently prove absence of concurrent sub-granularity writes.",
        "Digest equality reflects byte identity at hashing time, not historical authenticity.",
    ]

    try:
        pre_stat = capture_file_metadata(path)
        digest = calculate_sha256(path, chunk_size=resolved_chunk_size)
        post_stat = capture_file_metadata(path)
    except FileNotFoundError as exc:
        return IntegrityRecord(
            source_path=path_str,
            file_name=file_name,
            sha256_digest=None,
            byte_size=None,
            status=EvidenceIntegrityStatus.ABSENT_UNOBSERVED,
            source_stable=False,
            pre_stat=pre_stat,
            post_stat=post_stat,
            chunk_size=resolved_chunk_size,
            expected_digest=validated_expected,
            error=f"File not found: {exc}",
            limitations=tuple(limitations),
        )
    except (OSError, PathSafetyError) as exc:
        return IntegrityRecord(
            source_path=path_str,
            file_name=file_name,
            sha256_digest=None,
            byte_size=pre_stat.size_bytes if pre_stat is not None else None,
            status=EvidenceIntegrityStatus.FAILED,
            source_stable=False,
            pre_stat=pre_stat,
            post_stat=post_stat,
            chunk_size=resolved_chunk_size,
            expected_digest=validated_expected,
            error=f"Filesystem or safety error during hashing: {exc}",
            limitations=tuple(limitations),
        )

    stable = pre_stat.stability_key() == post_stat.stability_key()
    if not stable:
        limitations.append(
            "Source file metadata changed between pre-hash and post-hash inspection."
        )
        return IntegrityRecord(
            source_path=pre_stat.path,
            file_name=file_name,
            sha256_digest=digest,
            byte_size=post_stat.size_bytes,
            status=EvidenceIntegrityStatus.UNVERIFIED,
            source_stable=False,
            pre_stat=pre_stat,
            post_stat=post_stat,
            chunk_size=resolved_chunk_size,
            expected_digest=validated_expected,
            error="Source file changed during hashing.",
            limitations=tuple(limitations),
        )

    if validated_expected is None:
        limitations.append("No reference digest supplied; hash computed without verification target.")
        return IntegrityRecord(
            source_path=pre_stat.path,
            file_name=file_name,
            sha256_digest=digest,
            byte_size=post_stat.size_bytes,
            status=EvidenceIntegrityStatus.UNVERIFIED,
            source_stable=True,
            pre_stat=pre_stat,
            post_stat=post_stat,
            chunk_size=resolved_chunk_size,
            expected_digest=None,
            error=None,
            limitations=tuple(limitations),
        )

    if digest != validated_expected:
        return IntegrityRecord(
            source_path=pre_stat.path,
            file_name=file_name,
            sha256_digest=digest,
            byte_size=post_stat.size_bytes,
            status=EvidenceIntegrityStatus.FAILED,
            source_stable=True,
            pre_stat=pre_stat,
            post_stat=post_stat,
            chunk_size=resolved_chunk_size,
            expected_digest=validated_expected,
            error=(
                f"SHA-256 mismatch: expected {validated_expected}, computed {digest}."
            ),
            limitations=tuple(limitations),
        )

    return IntegrityRecord(
        source_path=pre_stat.path,
        file_name=file_name,
        sha256_digest=digest,
        byte_size=post_stat.size_bytes,
        status=EvidenceIntegrityStatus.VERIFIED,
        source_stable=True,
        pre_stat=pre_stat,
        post_stat=post_stat,
        chunk_size=resolved_chunk_size,
        expected_digest=validated_expected,
        error=None,
        limitations=tuple(limitations),
    )


def build_operation_audit_record(
    *,
    operation_type: str,
    outcome: OperationOutcome,
    input_artifact_ids: Iterable[str] = (),
    output_artifact_ids: Iterable[str] = (),
    started_utc: datetime,
    completed_utc: datetime,
    verification_outcome: str,
    include_sqlite_version: bool = False,
    errors: Iterable[str] = (),
    limitations: Iterable[str] = (),
    parameters: Mapping[str, Any] | Iterable[tuple[str, Any]] = (),
) -> OperationAuditRecord:
    """Construct a deterministic ``OperationAuditRecord`` with SHA-256 ``op_`` ID."""
    inputs = tuple(sorted(set(input_artifact_ids)))
    outputs = tuple(sorted(set(output_artifact_ids)))
    err_tuple = tuple(errors)
    lim_tuple = tuple(sorted(set(limitations)))
    norm_params = _normalize_kv_tuple(parameters, "parameters")
    sqlite_ver = sqlite3.sqlite_version if include_sqlite_version else None

    id_payload = {
        "operation_type": operation_type,
        "outcome": outcome.value,
        "input_artifact_ids": list(inputs),
        "output_artifact_ids": list(outputs),
        "started_utc": started_utc,
        "completed_utc": completed_utc,
        "tool_version": PACKAGE_VERSION,
        "python_version": platform.python_version(),
        "sqlite_version": sqlite_ver,
        "hash_algorithm": "SHA-256",
        "verification_outcome": verification_outcome,
        "errors": list(err_tuple),
        "limitations": list(lim_tuple),
        "parameters": [[k, v] for k, v in norm_params],
    }
    op_digest = hashlib.sha256(
        canonical_encode_value({"domain_prefix": "op_", "payload": id_payload})
    ).hexdigest()

    return OperationAuditRecord(
        operation_id=f"op_{op_digest}",
        operation_type=operation_type,
        outcome=outcome,
        input_artifact_ids=inputs,
        output_artifact_ids=outputs,
        started_utc=started_utc,
        completed_utc=completed_utc,
        tool_version=PACKAGE_VERSION,
        python_version=platform.python_version(),
        sqlite_version=sqlite_ver,
        hash_algorithm="SHA-256",
        verification_outcome=verification_outcome,
        errors=err_tuple,
        limitations=lim_tuple,
        parameters=norm_params,
    )


__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "FileMetadataSnapshot",
    "IntegrityRecord",
    "OperationAuditRecord",
    "OperationOutcome",
    "PathSafetyError",
    "build_integrity_record",
    "build_operation_audit_record",
    "calculate_file_size",
    "calculate_sha256",
    "capture_file_metadata",
    "validate_regular_evidence_file",
    "validate_sha256_digest",
    "verify_sha256",
]
