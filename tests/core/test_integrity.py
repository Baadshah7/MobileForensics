"""Unit tests for core/integrity.py."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from unittest import mock

import pytest

from chronoforensics.contracts.enums import EvidenceIntegrityStatus
from chronoforensics.core.integrity import (
    OperationOutcome,
    PathSafetyError,
    build_integrity_record,
    build_operation_audit_record,
    calculate_file_size,
    calculate_sha256,
    capture_file_metadata,
    verify_sha256,
)
from datetime import datetime, timezone


def test_empty_and_small_file_hashing(tmp_path: Path) -> None:
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    expected_empty = hashlib.sha256(b"").hexdigest()
    assert calculate_sha256(empty) == expected_empty
    assert len(expected_empty) == 64
    assert calculate_file_size(empty) == 0

    small = tmp_path / "small.txt"
    payload = b"ChronoForensics-WP4.2"
    small.write_bytes(payload)
    expected_small = hashlib.sha256(payload).hexdigest()
    digest = calculate_sha256(small, chunk_size=4)
    assert digest == expected_small
    assert digest == digest.lower()
    assert calculate_file_size(small) == len(payload)


def test_large_file_bounded_chunk_streaming(tmp_path: Path) -> None:
    large = tmp_path / "large.bin"
    # ~1.5 MiB synthetic fixture
    block = b"A1B2C3D4" * (16 * 1024)
    large.write_bytes(block * 12)
    expected = hashlib.sha256(block * 12).hexdigest()

    read_sizes: list[int] = []
    real_open = open

    class RecordingReader:
        def __init__(self, inner) -> None:
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            read_sizes.append(size)
            return self._inner.read(size)

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            self._inner.close()

    def wrapped_open(file, mode="r", *args, **kwargs):
        f = real_open(file, mode, *args, **kwargs)
        if mode == "rb" and Path(file).resolve() == large.resolve():
            return RecordingReader(f)
        return f

    with mock.patch("builtins.open", side_effect=wrapped_open):
        digest = calculate_sha256(large, chunk_size=32768)

    assert digest == expected
    assert read_sizes
    assert all(sz == 32768 for sz in read_sizes)


def test_unicode_filename_and_metadata_preservation(tmp_path: Path) -> None:
    uni = tmp_path / "証拠_αβγ_café.db"
    uni.write_bytes(b"sqlite-payload")
    before = capture_file_metadata(uni)
    rec = build_integrity_record(uni)
    after = capture_file_metadata(uni)

    assert rec.status is EvidenceIntegrityStatus.UNVERIFIED
    assert rec.source_stable is True
    assert rec.sha256_digest == hashlib.sha256(b"sqlite-payload").hexdigest()
    assert rec.byte_size == len(b"sqlite-payload")
    assert before.stability_key() == after.stability_key()
    assert uni.read_bytes() == b"sqlite-payload"


def test_verify_sha256_matches_and_mismatches(tmp_path: Path) -> None:
    target = tmp_path / "evidence.db"
    target.write_bytes(b"valid-bytes")
    correct = hashlib.sha256(b"valid-bytes").hexdigest()
    wrong = "f" * 64

    ok = verify_sha256(target, correct)
    assert ok.status is EvidenceIntegrityStatus.VERIFIED
    assert ok.source_stable is True
    assert ok.error is None

    bad = verify_sha256(target, wrong)
    assert bad.status is EvidenceIntegrityStatus.FAILED
    assert bad.sha256_digest == correct
    assert bad.error is not None


def test_missing_permission_and_symlink_errors(tmp_path: Path) -> None:
    missing = tmp_path / "missing.db"
    rec_missing = build_integrity_record(missing, expected_digest="0" * 64)
    assert rec_missing.status is EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    assert rec_missing.sha256_digest is None

    directory = tmp_path / "subdir"
    directory.mkdir()
    rec_dir = build_integrity_record(directory)
    assert rec_dir.status is EvidenceIntegrityStatus.FAILED
    assert rec_dir.sha256_digest is None

    # Simulate PermissionError during open('rb')
    sample = tmp_path / "locked.db"
    sample.write_bytes(b"secret")
    with mock.patch("builtins.open", side_effect=PermissionError("Access denied")):
        rec_perm = verify_sha256(sample, hashlib.sha256(b"secret").hexdigest())
    assert rec_perm.status is EvidenceIntegrityStatus.FAILED
    assert rec_perm.sha256_digest is None
    assert "Access denied" in (rec_perm.error or "")

    # Symlink rejection (when OS permits creating symlinks without elevated privileges)
    link_path = tmp_path / "link.db"
    try:
        os.symlink(sample, link_path)
    except OSError:
        pass
    else:
        with pytest.raises(PathSafetyError):
            calculate_sha256(link_path)


def test_source_changes_during_hashing_detected(tmp_path: Path) -> None:
    target = tmp_path / "mutating.db"
    target.write_bytes(b"initial")
    digest = hashlib.sha256(b"initial").hexdigest()

    real_capture = capture_file_metadata
    calls = 0

    def mutating_capture(path: str | Path):
        nonlocal calls
        snap = real_capture(path)
        calls += 1
        if calls == 2:
            return type(snap)(
                path=snap.path,
                size_bytes=snap.size_bytes + 5,
                mtime_ns=snap.mtime_ns + 1000,
                ctime_ns=snap.ctime_ns,
                inode=snap.inode,
                device=snap.device,
                mode=snap.mode,
                birth_timestamp_ns=snap.birth_timestamp_ns,
            )
        return snap

    with mock.patch("chronoforensics.core.integrity.capture_file_metadata", side_effect=mutating_capture):
        rec = verify_sha256(target, digest)

    assert rec.status is EvidenceIntegrityStatus.UNVERIFIED
    assert rec.source_stable is False
    assert "changed during hashing" in (rec.error or "").lower()


def test_operation_audit_record_determinism() -> None:
    t0 = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 12, 17, 10, 0, 1, tzinfo=timezone.utc)
    a = build_operation_audit_record(
        operation_type="file_acquisition",
        outcome=OperationOutcome.SUCCESS,
        input_artifact_ids=(),
        output_artifact_ids=(),
        started_utc=t0,
        completed_utc=t1,
        verification_outcome="VERIFIED",
        parameters={"b": 2, "a": 1},
    )
    b = build_operation_audit_record(
        operation_type="file_acquisition",
        outcome=OperationOutcome.SUCCESS,
        input_artifact_ids=(),
        output_artifact_ids=(),
        started_utc=t0,
        completed_utc=t1,
        verification_outcome="VERIFIED",
        parameters={"a": 1, "b": 2},
    )
    assert a.operation_id == b.operation_id
    assert a.operation_id.startswith("op_")
    assert len(a.operation_id) == 67
