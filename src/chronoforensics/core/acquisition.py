"""Read-only evidence acquisition and working-copy publication (WP4.2).

Safety guarantees:
    1. Original evidence is opened strictly read-only (``'rb'``) and never
       altered, renamed, deleted, or modified in metadata or contents.
    2. Destination directories and target filenames are validated against path
       traversal, symlinks, NUL bytes, and existing-file collisions.
    3. Copies stream in bounded chunks into a temporary file inside the
       destination directory, are fsynced, closed, and SHA-256 verified before
       non-overwriting publication.
    4. Every failed, partial, or unstable acquisition cleans up temporary files,
       never silently overwrites existing outputs, and returns a structured
       ``AcquisitionResult`` with an ``OperationAuditRecord``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import stat
import tempfile

from chronoforensics.contracts.enums import EvidenceIntegrityStatus, StorageOrigin
from chronoforensics.contracts.identifiers import artifact_id
from chronoforensics.contracts.models import Artifact
from chronoforensics.core.integrity import (
    DEFAULT_CHUNK_SIZE,
    FileMetadataSnapshot,
    OperationAuditRecord,
    OperationOutcome,
    PathSafetyError,
    build_operation_audit_record,
    calculate_sha256,
    capture_file_metadata,
)


@dataclass(frozen=True)
class AcquisitionResult:
    """Complete provenance and verification outcome of a single-file acquisition."""

    outcome: OperationOutcome
    source_path: str
    destination_path: str | None
    file_name: str
    byte_size: int | None
    source_sha256: str | None
    destination_sha256: str | None
    integrity_status: EvidenceIntegrityStatus
    source_stable: bool
    started_utc: datetime
    completed_utc: datetime
    source_modified_utc: datetime | None
    source_created_utc: datetime | None
    source_pre_stat: FileMetadataSnapshot | None
    source_post_stat: FileMetadataSnapshot | None
    destination_stat: FileMetadataSnapshot | None
    acquired_artifact: Artifact | None
    audit_record: OperationAuditRecord
    error: str | None = None
    limitations: tuple[str, ...] = ()


def validate_safe_filename(filename: str) -> str:
    """Validate that ``filename`` is a pure single-segment safe filename."""
    if not isinstance(filename, str) or not filename or not filename.strip():
        raise PathSafetyError("Target filename must be a non-empty string.")
    if "\x00" in filename:
        raise PathSafetyError("Target filename contains NUL byte.")
    if filename in (".", ".."):
        raise PathSafetyError(f"Unsafe relative filename: {filename!r}")
    if "/" in filename or "\\" in filename or os.sep in filename:
        raise PathSafetyError(f"Target filename must not contain path separators: {filename!r}")
    if ":" in filename:
        raise PathSafetyError(f"Target filename must not contain drive/stream separator: {filename!r}")
    return filename


def validate_destination_dir(destination_dir: str | Path, *, create: bool = False) -> Path:
    """Validate that ``destination_dir`` is a non-symlink directory."""
    if not isinstance(destination_dir, (str, Path)):
        raise TypeError(
            f"destination_dir must be str or Path, got {type(destination_dir).__name__}."
        )
    raw = str(destination_dir)
    if not raw.strip() or "\x00" in raw:
        raise PathSafetyError(f"Unsafe or empty destination_dir: {raw!r}")

    dest = Path(raw)
    if dest.exists() or dest.is_symlink():
        st = os.lstat(dest)
        if stat.S_ISLNK(st.st_mode):
            raise PathSafetyError(f"Symlink destination directory is not permitted: {dest}")
        if not stat.S_ISDIR(st.st_mode):
            raise PathSafetyError(f"Destination path is not a directory: {dest}")
        return dest.resolve()

    if not create:
        raise PathSafetyError(f"Destination directory does not exist: {dest}")

    dest.mkdir(parents=True, exist_ok=True)
    return dest.resolve()


def resolve_safe_destination_path(
    destination_dir: str | Path,
    filename: str,
    *,
    create_dir: bool = False,
) -> Path:
    """Resolve destination path safely inside ``destination_dir`` without overwriting."""
    resolved_dir = validate_destination_dir(destination_dir, create=create_dir)
    safe_name = validate_safe_filename(filename)
    candidate = (resolved_dir / safe_name).resolve()
    if candidate.parent != resolved_dir:
        raise PathSafetyError(
            f"Destination path escapes destination_dir: {candidate} vs {resolved_dir}"
        )
    if candidate.exists() or candidate.is_symlink():
        raise FileExistsError(
            f"Destination file already exists and will not be overwritten: {candidate}"
        )
    return candidate


def _publish_exclusive(temp_path: Path, dest_path: Path) -> None:
    """Publish ``temp_path`` to ``dest_path`` without overwriting any existing file.

    Uses ``os.link`` (kernel-atomic exclusive creation) where supported. If
    hardlinks are unsupported by the filesystem, falls back to an
    existence-checked ``os.replace`` (which is not race-safe against concurrent
    external writers).
    """
    if dest_path.exists() or dest_path.is_symlink():
        raise FileExistsError(
            f"Destination file already exists and will not be overwritten: {dest_path}"
        )
    try:
        os.link(temp_path, dest_path)
    except FileExistsError:
        raise
    except (OSError, NotImplementedError):
        # Fallback only when hardlinks are unsupported by the filesystem.
        if dest_path.exists() or dest_path.is_symlink():
            raise FileExistsError(
                f"Destination file already exists and will not be overwritten: {dest_path}"
            )
        os.replace(temp_path, dest_path)
    else:
        os.unlink(temp_path)


def _cleanup_temp_file(temp_path: Path | None) -> None:
    """Remove temporary file if still present after an aborted or failed acquisition."""
    if temp_path is not None and temp_path.exists():
        try:
            temp_path.unlink()
        except OSError:
            pass


def acquire_file(
    source_path: str | Path,
    destination_dir: str | Path,
    *,
    target_filename: str | None = None,
    storage_origin: StorageOrigin = StorageOrigin.FILESYSTEM_ARTIFACT,
    user_id: int | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    create_dest_dir: bool = False,
) -> AcquisitionResult:
    """Acquire a verified read-only working copy of ``source_path`` into ``destination_dir``.

    Original evidence is never opened in write mode and never modified.
    """
    if not isinstance(storage_origin, StorageOrigin):
        raise TypeError("storage_origin must be a StorageOrigin.")
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError(f"chunk_size must be a positive integer, got {chunk_size!r}.")

    started_utc = datetime.now(timezone.utc)
    src_str = str(source_path)
    resolved_name = target_filename if target_filename is not None else Path(src_str).name
    limitations = [
        "Filesystem timestamps are distinct from internal forensic artefact timestamps.",
        "Hash verification proves byte equality at acquisition time, not historical authenticity.",
    ]

    pre_stat: FileMetadataSnapshot | None = None
    post_stat: FileMetadataSnapshot | None = None
    dest_stat: FileMetadataSnapshot | None = None
    source_sha256: str | None = None
    dest_sha256: str | None = None
    temp_path: Path | None = None
    dest_path: Path | None = None

    def _failure_result(
        *,
        outcome: OperationOutcome,
        integrity_status: EvidenceIntegrityStatus,
        source_stable: bool,
        error_msg: str,
    ) -> AcquisitionResult:
        _cleanup_temp_file(temp_path)
        completed_utc = datetime.now(timezone.utc)
        audit = build_operation_audit_record(
            operation_type="file_acquisition",
            outcome=outcome,
            input_artifact_ids=(),
            output_artifact_ids=(),
            started_utc=started_utc,
            completed_utc=completed_utc,
            verification_outcome=integrity_status.value,
            errors=(error_msg,),
            limitations=limitations,
            parameters={
                "source_path": src_str,
                "destination_dir": str(destination_dir),
                "target_filename": resolved_name,
                "chunk_size": chunk_size,
                "storage_origin": storage_origin.value,
            },
        )
        return AcquisitionResult(
            outcome=outcome,
            source_path=pre_stat.path if pre_stat is not None else src_str,
            destination_path=None,
            file_name=resolved_name or src_str,
            byte_size=pre_stat.size_bytes if pre_stat is not None else None,
            source_sha256=source_sha256,
            destination_sha256=dest_sha256,
            integrity_status=integrity_status,
            source_stable=source_stable,
            started_utc=started_utc,
            completed_utc=completed_utc,
            source_modified_utc=pre_stat.modified_utc if pre_stat is not None else None,
            source_created_utc=pre_stat.created_utc if pre_stat is not None else None,
            source_pre_stat=pre_stat,
            source_post_stat=post_stat,
            destination_stat=None,
            acquired_artifact=None,
            audit_record=audit,
            error=error_msg,
            limitations=tuple(limitations),
        )

    try:
        pre_stat = capture_file_metadata(source_path)
        safe_name = validate_safe_filename(
            target_filename if target_filename is not None else Path(pre_stat.path).name
        )
        resolved_name = safe_name
        dest_path = resolve_safe_destination_path(
            destination_dir, safe_name, create_dir=create_dest_dir
        )
    except FileNotFoundError as exc:
        return _failure_result(
            outcome=OperationOutcome.FAILED,
            integrity_status=EvidenceIntegrityStatus.ABSENT_UNOBSERVED,
            source_stable=False,
            error_msg=f"Source file not found: {exc}",
        )
    except (FileExistsError, PathSafetyError, OSError) as exc:
        return _failure_result(
            outcome=OperationOutcome.FAILED,
            integrity_status=EvidenceIntegrityStatus.FAILED,
            source_stable=False,
            error_msg=f"Acquisition pre-check failed: {exc}",
        )

    # Stream source once to hash and write temp copy cleanly without modifying original.
    try:
        src_hasher = hashlib.sha256()
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest_path.parent,
            prefix=f".{safe_name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_handle:
            temp_path = Path(tmp_handle.name)
            with open(pre_stat.path, "rb") as src_handle:
                while True:
                    chunk = src_handle.read(chunk_size)
                    if not chunk:
                        break
                    src_hasher.update(chunk)
                    tmp_handle.write(chunk)
            tmp_handle.flush()
            os.fsync(tmp_handle.fileno())
        source_sha256 = src_hasher.hexdigest()

        dest_sha256 = calculate_sha256(temp_path, chunk_size=chunk_size)
        post_stat = capture_file_metadata(pre_stat.path)
    except (OSError, PathSafetyError) as exc:
        return _failure_result(
            outcome=OperationOutcome.FAILED,
            integrity_status=EvidenceIntegrityStatus.FAILED,
            source_stable=False,
            error_msg=f"Error during streaming acquisition: {exc}",
        )

    source_stable = pre_stat.stability_key() == post_stat.stability_key()
    if not source_stable:
        limitations.append("Source file metadata changed during acquisition.")
        return _failure_result(
            outcome=OperationOutcome.UNVERIFIED,
            integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
            source_stable=False,
            error_msg="Source file modified during acquisition; working copy discarded.",
        )

    if source_sha256 != dest_sha256:
        return _failure_result(
            outcome=OperationOutcome.FAILED,
            integrity_status=EvidenceIntegrityStatus.FAILED,
            source_stable=True,
            error_msg=(
                f"Acquisition hash mismatch: source {source_sha256} != working copy {dest_sha256}."
            ),
        )

    try:
        _publish_exclusive(temp_path, dest_path)
        temp_path = None
        dest_stat = capture_file_metadata(dest_path)
    except (OSError, FileExistsError, PathSafetyError) as exc:
        return _failure_result(
            outcome=OperationOutcome.FAILED,
            integrity_status=EvidenceIntegrityStatus.FAILED,
            source_stable=True,
            error_msg=f"Failed to publish verified working copy: {exc}",
        )

    completed_utc = datetime.now(timezone.utc)
    acq_meta: dict[str, str | int | None] = {
        "source_path": pre_stat.path,
        "working_copy_path": str(dest_path),
        "source_sha256": source_sha256,
        "acquisition_started_utc": started_utc.isoformat(),
        "acquisition_completed_utc": completed_utc.isoformat(),
        "source_modified_utc": post_stat.modified_utc.isoformat(),
        "source_created_utc": (
            post_stat.created_utc.isoformat() if post_stat.created_utc is not None else None
        ),
        "source_inode": post_stat.inode,
        "source_device": post_stat.device,
    }
    art_id = artifact_id(
        {
            "logical_name": safe_name,
            "sha256_digest": dest_sha256,
            "byte_size": dest_stat.size_bytes,
            "storage_origin": storage_origin.value,
            "source_path": pre_stat.path,
        }
    )
    artifact = Artifact(
        artifact_id=art_id,
        logical_name=safe_name,
        sha256_digest=dest_sha256,
        byte_size=dest_stat.size_bytes,
        storage_origin=storage_origin,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
        user_id=user_id,
        acquisition_metadata=acq_meta,  # type: ignore[arg-type]
    )

    audit = build_operation_audit_record(
        operation_type="file_acquisition",
        outcome=OperationOutcome.SUCCESS,
        input_artifact_ids=(),
        output_artifact_ids=(art_id,),
        started_utc=started_utc,
        completed_utc=completed_utc,
        verification_outcome=EvidenceIntegrityStatus.VERIFIED.value,
        limitations=limitations,
        parameters={
            "source_path": pre_stat.path,
            "destination_path": str(dest_path),
            "chunk_size": chunk_size,
            "storage_origin": storage_origin.value,
        },
    )

    return AcquisitionResult(
        outcome=OperationOutcome.SUCCESS,
        source_path=pre_stat.path,
        destination_path=str(dest_path),
        file_name=safe_name,
        byte_size=dest_stat.size_bytes,
        source_sha256=source_sha256,
        destination_sha256=dest_sha256,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
        source_stable=True,
        started_utc=started_utc,
        completed_utc=completed_utc,
        source_modified_utc=post_stat.modified_utc,
        source_created_utc=post_stat.created_utc,
        source_pre_stat=pre_stat,
        source_post_stat=post_stat,
        destination_stat=dest_stat,
        acquired_artifact=artifact,
        audit_record=audit,
        error=None,
        limitations=tuple(limitations),
    )


__all__ = [
    "AcquisitionResult",
    "acquire_file",
    "resolve_safe_destination_path",
    "validate_destination_dir",
    "validate_safe_filename",
]
