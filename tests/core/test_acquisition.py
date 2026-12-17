"""Unit tests for core/acquisition.py."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from unittest import mock

import pytest

from chronoforensics.contracts.enums import EvidenceIntegrityStatus, StorageOrigin
from chronoforensics.core.acquisition import (
    _publish_exclusive,
    acquire_file,
    resolve_safe_destination_path,
    validate_destination_dir,
    validate_safe_filename,
)
from chronoforensics.core.integrity import OperationOutcome, PathSafetyError, capture_file_metadata


def test_successful_acquisition_empty_and_large_files(tmp_path: Path) -> None:
    src_dir = tmp_path / "originals"
    dst_dir = tmp_path / "acquired"
    src_dir.mkdir()

    # Empty file
    empty_src = src_dir / "empty.db"
    empty_src.write_bytes(b"")
    pre_empty = capture_file_metadata(empty_src)
    res_empty = acquire_file(empty_src, dst_dir, create_dest_dir=True)
    post_empty = capture_file_metadata(empty_src)

    assert res_empty.outcome is OperationOutcome.SUCCESS
    assert res_empty.integrity_status is EvidenceIntegrityStatus.VERIFIED
    assert res_empty.source_sha256 == hashlib.sha256(b"").hexdigest()
    assert res_empty.source_sha256 == res_empty.destination_sha256
    assert res_empty.acquired_artifact is not None
    assert res_empty.acquired_artifact.byte_size == 0
    assert pre_empty.stability_key() == post_empty.stability_key()
    assert res_empty.audit_record.outcome is OperationOutcome.SUCCESS

    # Large ~1.2 MiB file
    large_src = src_dir / "large.db"
    data = os.urandom(1200 * 1024)
    large_src.write_bytes(data)
    pre_large = capture_file_metadata(large_src)
    res_large = acquire_file(
        large_src,
        dst_dir,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        chunk_size=16384,
    )
    post_large = capture_file_metadata(large_src)

    assert res_large.outcome is OperationOutcome.SUCCESS
    assert res_large.source_sha256 == hashlib.sha256(data).hexdigest()
    assert res_large.destination_sha256 == res_large.source_sha256
    assert Path(res_large.destination_path).read_bytes() == data
    assert large_src.read_bytes() == data
    assert pre_large.stability_key() == post_large.stability_key()
    # No leftover .tmp files
    assert not list(dst_dir.glob("*.tmp"))


def test_destination_collision_never_overwrites(tmp_path: Path) -> None:
    src_dir = tmp_path / "originals"
    dst_dir = tmp_path / "acquired"
    src_dir.mkdir()
    dst_dir.mkdir()

    src = src_dir / "mmssms.db"
    src.write_bytes(b"new-source-bytes")
    existing = dst_dir / "mmssms.db"
    existing.write_bytes(b"previous-acquired-evidence")

    res = acquire_file(src, dst_dir)
    assert res.outcome is OperationOutcome.FAILED
    assert res.destination_path is None
    assert res.acquired_artifact is None
    assert existing.read_bytes() == b"previous-acquired-evidence"
    assert not list(dst_dir.glob("*.tmp"))


def test_missing_source_and_permission_errors(tmp_path: Path) -> None:
    dst_dir = tmp_path / "acquired"
    dst_dir.mkdir()

    res_missing = acquire_file(tmp_path / "missing.db", dst_dir)
    assert res_missing.outcome is OperationOutcome.FAILED
    assert res_missing.integrity_status is EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    assert res_missing.acquired_artifact is None

    locked = tmp_path / "locked.db"
    locked.write_bytes(b"locked-data")
    real_open = open

    def fail_src_open(file, mode="r", *args, **kwargs):
        if mode == "rb" and Path(file).resolve() == locked.resolve():
            raise PermissionError("Permission denied")
        return real_open(file, mode, *args, **kwargs)

    with mock.patch("builtins.open", side_effect=fail_src_open):
        res_perm = acquire_file(locked, dst_dir)
    assert res_perm.outcome is OperationOutcome.FAILED
    assert res_perm.integrity_status is EvidenceIntegrityStatus.FAILED
    assert not list(dst_dir.glob("*.tmp"))


def test_source_mutation_and_interrupted_copy_cleanup(tmp_path: Path) -> None:
    src = tmp_path / "live.db"
    dst_dir = tmp_path / "acquired"
    src.write_bytes(b"original-content")
    dst_dir.mkdir()

    # Simulate source mutation between pre-stat and post-stat
    real_capture = capture_file_metadata
    count = 0

    def mutated_post(path: str | Path):
        nonlocal count
        snap = real_capture(path)
        count += 1
        if count == 2 and Path(path).resolve() == src.resolve():
            return type(snap)(
                path=snap.path,
                size_bytes=snap.size_bytes + 1,
                mtime_ns=snap.mtime_ns + 500,
                ctime_ns=snap.ctime_ns,
                inode=snap.inode,
                device=snap.device,
                mode=snap.mode,
                birth_timestamp_ns=snap.birth_timestamp_ns,
            )
        return snap

    with mock.patch("chronoforensics.core.acquisition.capture_file_metadata", side_effect=mutated_post):
        res_mut = acquire_file(src, dst_dir)

    assert res_mut.outcome is OperationOutcome.UNVERIFIED
    assert res_mut.source_stable is False
    assert res_mut.destination_path is None
    assert not (dst_dir / "live.db").exists()
    assert not list(dst_dir.glob("*.tmp"))

    # Simulate copy verification hash mismatch / corruption
    with mock.patch(
        "chronoforensics.core.acquisition.calculate_sha256",
        return_value="0" * 64,
    ):
        res_mismatch = acquire_file(src, dst_dir)
    assert res_mismatch.outcome is OperationOutcome.FAILED
    assert res_mismatch.integrity_status is EvidenceIntegrityStatus.FAILED
    assert not (dst_dir / "live.db").exists()
    assert not list(dst_dir.glob("*.tmp"))

    # Simulate mid-stream I/O interruption after partial read
    large_src = tmp_path / "stream.db"
    large_src.write_bytes(b"X" * 4096)
    real_open = open

    class FailingReader:
        def __init__(self, inner) -> None:
            self._inner = inner
            self._calls = 0

        def read(self, size: int = -1) -> bytes:
            self._calls += 1
            if self._calls >= 2:
                raise OSError("Simulated I/O disconnect")
            return self._inner.read(size)

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            self._inner.close()

    def interrupt_open(file, mode="r", *args, **kwargs):
        f = real_open(file, mode, *args, **kwargs)
        if mode == "rb" and Path(file).resolve() == large_src.resolve():
            return FailingReader(f)
        return f

    with mock.patch("builtins.open", side_effect=interrupt_open):
        res_io = acquire_file(large_src, dst_dir, chunk_size=1024)
    assert res_io.outcome is OperationOutcome.FAILED
    assert "Simulated I/O disconnect" in (res_io.error or "")
    assert not (dst_dir / "stream.db").exists()
    assert not list(dst_dir.glob("*.tmp"))


def test_path_safety_traversal_and_symlink_rejection(tmp_path: Path) -> None:
    dst_dir = tmp_path / "acquired"
    dst_dir.mkdir()

    for bad_name in ("", " ", "../escape.db", "sub/a.db", "sub\\a.db", "C:evil.db", ".", "..", "a\x00b"):
        with pytest.raises(PathSafetyError):
            validate_safe_filename(bad_name)

    src = tmp_path / "good.db"
    src.write_bytes(b"ok")
    res_bad_target = acquire_file(src, dst_dir, target_filename="../escape.db")
    assert res_bad_target.outcome is OperationOutcome.FAILED
    assert not (tmp_path / "escape.db").exists()

    with pytest.raises(PathSafetyError):
        validate_destination_dir(src)  # regular file is not a directory

    safe_dest = resolve_safe_destination_path(dst_dir, "good.db")
    assert safe_dest == (dst_dir / "good.db").resolve()


def test_publish_exclusive_raises_without_fallback_on_file_exists(tmp_path: Path) -> None:
    src_tmp = tmp_path / "staging.tmp"
    existing_dest = tmp_path / "target.db"
    src_tmp.write_bytes(b"new-bytes")
    existing_dest.write_bytes(b"existing-evidence")

    with mock.patch("chronoforensics.core.acquisition.os.replace") as mock_replace:
        with pytest.raises(FileExistsError):
            _publish_exclusive(src_tmp, existing_dest)
        mock_replace.assert_not_called()

    assert existing_dest.read_bytes() == b"existing-evidence"
    assert src_tmp.exists()
