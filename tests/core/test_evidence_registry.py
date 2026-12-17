"""Unit tests for core/evidence_registry.py."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from chronoforensics.contracts.enums import EvidenceIntegrityStatus, StorageOrigin
from chronoforensics.contracts.identifiers import artifact_id
from chronoforensics.contracts.models import Artifact
from chronoforensics.core.acquisition import acquire_file
from chronoforensics.core.evidence_registry import (
    DuplicateRegistrationError,
    EvidenceRegistry,
    RegistryConsistencyError,
    WalClassificationStatus,
    discover_candidate_sidecars,
    expected_sidecar_names,
    is_exact_shm_sidecar_name,
    is_exact_wal_sidecar_name,
)


def _make_art(
    name: str,
    seed: str,
    origin: StorageOrigin,
    *,
    source_path: str | None = None,
    working_copy_path: str | None = None,
) -> Artifact:
    digest = seed * 64
    meta: dict[str, str] = {}
    if source_path is not None:
        meta["source_path"] = source_path
    if working_copy_path is not None:
        meta["working_copy_path"] = working_copy_path
    art_id = artifact_id({"name": name, "sha256": digest, "origin": origin.value})
    return Artifact(
        artifact_id=art_id,
        logical_name=name,
        sha256_digest=digest,
        byte_size=128,
        storage_origin=origin,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
        acquisition_metadata=meta,  # type: ignore[arg-type]
    )


def test_exact_sidecar_name_matching() -> None:
    assert expected_sidecar_names("mmssms.db") == ("mmssms.db-wal", "mmssms.db-shm")
    assert is_exact_wal_sidecar_name("mmssms.db", "mmssms.db-wal")
    assert is_exact_shm_sidecar_name("mmssms.db", "mmssms.db-shm")
    assert not is_exact_wal_sidecar_name("mmssms.db", "mmssms.db.wal")
    assert not is_exact_wal_sidecar_name("mmssms.db", "other.db-wal")
    assert not is_exact_shm_sidecar_name("mmssms.db", "mmssms.db-journal")


def test_registry_main_only_wal_only_and_full_triad(tmp_path: Path) -> None:
    # Main only (missing WAL and SHM)
    reg_main = EvidenceRegistry()
    m1 = _make_art("a.db", "1", StorageOrigin.SQLITE_MAIN, source_path=str(tmp_path / "a.db"))
    g1 = reg_main.register_sqlite_group(m1)
    assert g1.wal_artifact_id is None
    assert g1.shm_artifact_id is None
    assert g1.wal_status is EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    assert g1.wal_classification_status is WalClassificationStatus.ABSENT_UNOBSERVED
    assert g1.shm_status is EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    assert g1.present_roles == ("main",)
    assert len(reg_main.list_artifacts()) == 1  # No fabricated WAL/SHM artifacts

    # Main + WAL (missing SHM) — unparsed raw WAL must not assume all frames are uncommitted
    reg_wal = EvidenceRegistry()
    m2 = _make_art("b.db", "2", StorageOrigin.SQLITE_MAIN, source_path=str(tmp_path / "b.db"))
    w2 = _make_art(
        "b.db-wal",
        "3",
        StorageOrigin.FILESYSTEM_ARTIFACT,
        source_path=str(tmp_path / "b.db-wal"),
    )
    g2 = reg_wal.register_sqlite_group(m2, wal_artifact=w2)
    assert g2.wal_artifact_id == w2.artifact_id
    assert g2.shm_artifact_id is None
    assert g2.wal_status is EvidenceIntegrityStatus.VERIFIED
    assert g2.wal_classification_status is WalClassificationStatus.PRESENT_UNINTERPRETED
    assert g2.shm_status is EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    assert g2.present_roles == ("main", "wal")
    assert reg_wal.get_artifact(m2.artifact_id).associated_sidecar_ids == (w2.artifact_id,)

    # Full triad: Main + WAL + SHM with independent hashes
    reg_triad = EvidenceRegistry()
    m3 = _make_art("c.db", "4", StorageOrigin.SQLITE_MAIN, source_path=str(tmp_path / "c.db"))
    w3 = _make_art(
        "c.db-wal",
        "5",
        StorageOrigin.FILESYSTEM_ARTIFACT,
        source_path=str(tmp_path / "c.db-wal"),
    )
    s3 = _make_art("c.db-shm", "6", StorageOrigin.SQLITE_SHM, source_path=str(tmp_path / "c.db-shm"))
    g3 = reg_triad.register_sqlite_group(m3, wal_artifact=w3, shm_artifact=s3)
    assert g3.present_roles == ("main", "wal", "shm")
    assert g3.wal_classification_status is WalClassificationStatus.PRESENT_UNINTERPRETED
    assert len({m3.sha256_digest, w3.sha256_digest, s3.sha256_digest}) == 3
    assert reg_triad.get_artifact(m3.artifact_id).associated_sidecar_ids == tuple(
        sorted((w3.artifact_id, s3.artifact_id))
    )

    manifest = reg_triad.build_audit_manifest(
        "CASE-42", created_utc=datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
    )
    assert len(manifest.artifacts) == 3


def test_registry_rejects_mismatched_names_cross_dir_and_duplicates(tmp_path: Path) -> None:
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()

    reg = EvidenceRegistry()
    main_a = _make_art("db1.db", "a", StorageOrigin.SQLITE_MAIN, source_path=str(dir_a / "db1.db"))
    bad_name_wal = _make_art(
        "db2.db-wal",
        "b",
        StorageOrigin.FILESYSTEM_ARTIFACT,
        source_path=str(dir_a / "db2.db-wal"),
    )
    with pytest.raises(RegistryConsistencyError):
        reg.register_sqlite_group(main_a, wal_artifact=bad_name_wal)

    bad_origin_wal = _make_art(
        "db1.db-wal",
        "e",
        StorageOrigin.SQLITE_MAIN,
        source_path=str(dir_a / "db1.db-wal"),
    )
    with pytest.raises(RegistryConsistencyError):
        reg.register_sqlite_group(main_a, wal_artifact=bad_origin_wal)

    cross_dir_wal = _make_art(
        "db1.db-wal",
        "c",
        StorageOrigin.FILESYSTEM_ARTIFACT,
        source_path=str(dir_b / "db1.db-wal"),
    )
    with pytest.raises(RegistryConsistencyError):
        reg.register_sqlite_group(main_a, wal_artifact=cross_dir_wal)

    # Valid registration then duplicate and shared-sidecar hijack rejected
    valid_wal = _make_art(
        "db1.db-wal",
        "d",
        StorageOrigin.FILESYSTEM_ARTIFACT,
        source_path=str(dir_a / "db1.db-wal"),
    )
    reg.register_sqlite_group(main_a, wal_artifact=valid_wal)
    with pytest.raises(DuplicateRegistrationError):
        reg.register_artifact(main_a)
    with pytest.raises(DuplicateRegistrationError):
        reg.register_sqlite_group(main_a, wal_artifact=valid_wal)

    other_main = _make_art("db1.db", "f", StorageOrigin.SQLITE_MAIN, source_path=str(dir_a / "db1.db"))
    with pytest.raises(DuplicateRegistrationError):
        reg.register_sqlite_group(other_main, wal_artifact=valid_wal)


def test_discover_candidate_sidecars_and_deterministic_registration(tmp_path: Path) -> None:
    src = tmp_path / "src"
    dst1 = tmp_path / "dst1"
    dst2 = tmp_path / "dst2"
    src.mkdir()

    db = src / "History"
    wal = src / "History-wal"
    db.write_bytes(b"main-bytes")
    wal.write_bytes(b"wal-bytes")
    (src / "History-journal").write_bytes(b"unrelated-journal")

    found = discover_candidate_sidecars(db)
    assert found["wal"] == wal
    assert found["shm"] is None

    r1 = acquire_file(db, dst1, storage_origin=StorageOrigin.SQLITE_MAIN, create_dest_dir=True)
    r2 = acquire_file(db, dst2, storage_origin=StorageOrigin.SQLITE_MAIN, create_dest_dir=True)
    assert r1.acquired_artifact is not None and r2.acquired_artifact is not None
    assert r1.acquired_artifact.artifact_id == r2.acquired_artifact.artifact_id
