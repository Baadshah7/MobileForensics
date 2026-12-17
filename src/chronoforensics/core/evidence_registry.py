"""Evidence registry and SQLite sidecar group tracking (WP4.2).

Uses WP4.1 contracts (``Artifact``, ``AuditManifest``, ``EvidenceIntegrityStatus``,
``StorageOrigin``) without redefining or duplicating contract types.

Forensic rules enforced:
    1. Reject duplicate or conflicting artifact/group registrations.
    2. Identify candidate SQLite sidecars using exact ``<db>-wal`` and
       ``<db>-shm`` filename rules plus directory co-location, while explicitly
       documenting that filename/location alone does not prove cryptographic or
       historical database binding.
    3. Represent absent WAL/SHM sidecars explicitly as ``ABSENT_UNOBSERVED``
       and never fabricate missing sidecar ``Artifact`` entries.
    4. Never treat missing WAL/SHM sidecars as proof of tampering or proof of
       historical journal mode.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
import os
from pathlib import Path
import stat

from chronoforensics import __version__ as PACKAGE_VERSION
from chronoforensics.contracts.enums import EvidenceIntegrityStatus, StorageOrigin
from chronoforensics.contracts.identifiers import validate_identifier
from chronoforensics.contracts.models import Artifact, AuditManifest
from chronoforensics.core.integrity import PathSafetyError


class DuplicateRegistrationError(ValueError):
    """Raised when an artifact or SQLite group is already registered."""


class RegistryConsistencyError(ValueError):
    """Raised when registered artifacts or sidecar relationships are inconsistent."""


class WalClassificationStatus(str, Enum):
    """Neutral WAL interpretation state before frame-level commit-boundary parsing.

    WP4.2 does not reconstruct WAL transactions or commit boundaries, so an
    observed raw ``-wal`` file is classified neutrally as ``PRESENT_UNINTERPRETED``
    rather than claiming all frames are committed or uncommitted.
    """

    ABSENT_UNOBSERVED = "ABSENT_UNOBSERVED"
    PRESENT_UNINTERPRETED = "PRESENT_UNINTERPRETED"
    UNREADABLE_OR_FAILED = "UNREADABLE_OR_FAILED"


def expected_sidecar_names(main_db_name: str) -> tuple[str, str]:
    """Return exact SQLite WAL and SHM sidecar filenames for ``main_db_name``."""
    if not isinstance(main_db_name, str) or not main_db_name.strip():
        raise ValueError("main_db_name must be a non-empty string.")
    return (f"{main_db_name}-wal", f"{main_db_name}-shm")


def is_exact_wal_sidecar_name(main_db_name: str, candidate_name: str) -> bool:
    """Return True iff ``candidate_name`` matches exact ``<main_db_name>-wal``."""
    wal_name, _ = expected_sidecar_names(main_db_name)
    return candidate_name == wal_name


def is_exact_shm_sidecar_name(main_db_name: str, candidate_name: str) -> bool:
    """Return True iff ``candidate_name`` matches exact ``<main_db_name>-shm``."""
    _, shm_name = expected_sidecar_names(main_db_name)
    return candidate_name == shm_name


def discover_candidate_sidecars(main_db_path: str | Path) -> dict[str, Path | None]:
    """Discover candidate WAL and SHM files co-located beside ``main_db_path``.

    Does not open or modify any files. Rejects symlink sidecars via ``lstat``.
    """
    main_path = Path(main_db_path)
    wal_name, shm_name = expected_sidecar_names(main_path.name)
    results: dict[str, Path | None] = {"wal": None, "shm": None}

    for role, filename in (("wal", wal_name), ("shm", shm_name)):
        candidate = main_path.parent / filename
        if candidate.exists() or candidate.is_symlink():
            st = os.lstat(candidate)
            if stat.S_ISLNK(st.st_mode):
                raise PathSafetyError(f"Symlink sidecar is not permitted: {candidate}")
            if not stat.S_ISREG(st.st_mode):
                raise PathSafetyError(f"Sidecar candidate is not a regular file: {candidate}")
            results[role] = candidate
    return results


@dataclass(frozen=True)
class SqliteGroupRecord:
    """Registry relationship record linking a SQLite main database to sidecars."""

    main_artifact_id: str
    main_logical_name: str
    wal_artifact_id: str | None = None
    shm_artifact_id: str | None = None
    wal_status: EvidenceIntegrityStatus = EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    shm_status: EvidenceIntegrityStatus = EvidenceIntegrityStatus.ABSENT_UNOBSERVED
    wal_classification_status: WalClassificationStatus = (
        WalClassificationStatus.ABSENT_UNOBSERVED
    )
    present_roles: tuple[str, ...] = ("main",)
    relationship_notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.main_artifact_id, expected_prefix="art_")
        if not isinstance(self.main_logical_name, str) or not self.main_logical_name.strip():
            raise ValueError("main_logical_name must be a non-empty string.")
        if not isinstance(self.wal_classification_status, WalClassificationStatus):
            raise TypeError("wal_classification_status must be a WalClassificationStatus.")
        if self.wal_artifact_id is not None:
            validate_identifier(self.wal_artifact_id, expected_prefix="art_")
            if self.wal_status == EvidenceIntegrityStatus.ABSENT_UNOBSERVED:
                raise RegistryConsistencyError(
                    "Present wal_artifact_id cannot have wal_status=ABSENT_UNOBSERVED."
                )
            if self.wal_classification_status == WalClassificationStatus.ABSENT_UNOBSERVED:
                raise RegistryConsistencyError(
                    "Present wal_artifact_id cannot have wal_classification_status=ABSENT_UNOBSERVED."
                )
        elif self.wal_status == EvidenceIntegrityStatus.VERIFIED:
            raise RegistryConsistencyError(
                "Missing wal_artifact_id cannot have wal_status=VERIFIED."
            )

        if self.shm_artifact_id is not None:
            validate_identifier(self.shm_artifact_id, expected_prefix="art_")
            if self.shm_status == EvidenceIntegrityStatus.ABSENT_UNOBSERVED:
                raise RegistryConsistencyError(
                    "Present shm_artifact_id cannot have shm_status=ABSENT_UNOBSERVED."
                )
        elif self.shm_status == EvidenceIntegrityStatus.VERIFIED:
            raise RegistryConsistencyError(
                "Missing shm_artifact_id cannot have shm_status=VERIFIED."
            )


def _metadata_value(artifact: Artifact, key: str) -> str | None:
    for k, v in artifact.acquisition_metadata:
        if k == key and isinstance(v, str):
            return v
    return None


class EvidenceRegistry:
    """In-memory deterministic registry of acquired WP4.1 ``Artifact`` records."""

    def __init__(self) -> None:
        self._artifacts: dict[str, Artifact] = {}
        self._working_copy_index: dict[str, str] = {}
        self._sqlite_groups: dict[str, SqliteGroupRecord] = {}
        self._claimed_sidecars: dict[str, str] = {}

    def register_artifact(self, artifact: Artifact) -> Artifact:
        """Register an ``Artifact`` while preventing duplicate or conflicting entries."""
        if not isinstance(artifact, Artifact):
            raise TypeError(f"Expected Artifact, got {type(artifact).__name__}.")
        if artifact.artifact_id in self._artifacts:
            raise DuplicateRegistrationError(
                f"Artifact {artifact.artifact_id} is already registered."
            )
        working_copy_path = _metadata_value(artifact, "working_copy_path")
        if working_copy_path is not None:
            norm_wc = str(Path(working_copy_path).resolve())
            if norm_wc in self._working_copy_index:
                raise DuplicateRegistrationError(
                    f"Working copy path {norm_wc!r} is already registered under "
                    f"{self._working_copy_index[norm_wc]}."
                )
            self._working_copy_index[norm_wc] = artifact.artifact_id

        self._artifacts[artifact.artifact_id] = artifact
        return artifact

    def get_artifact(self, art_id: str) -> Artifact:
        """Retrieve a registered ``Artifact`` by ID."""
        validate_identifier(art_id, expected_prefix="art_")
        if art_id not in self._artifacts:
            raise KeyError(f"Artifact {art_id} is not registered.")
        return self._artifacts[art_id]

    def list_artifacts(self) -> tuple[Artifact, ...]:
        """Return all registered artifacts sorted deterministically by ``artifact_id``."""
        return tuple(self._artifacts[k] for k in sorted(self._artifacts.keys()))

    def get_sqlite_group(self, main_artifact_id: str) -> SqliteGroupRecord:
        """Retrieve a registered ``SqliteGroupRecord`` by main database artifact ID."""
        validate_identifier(main_artifact_id, expected_prefix="art_")
        if main_artifact_id not in self._sqlite_groups:
            raise KeyError(f"SQLite group for {main_artifact_id} is not registered.")
        return self._sqlite_groups[main_artifact_id]

    def list_sqlite_groups(self) -> tuple[SqliteGroupRecord, ...]:
        """Return all registered SQLite groups sorted by ``main_artifact_id``."""
        return tuple(self._sqlite_groups[k] for k in sorted(self._sqlite_groups.keys()))

    def register_sqlite_group(
        self,
        main_artifact: Artifact,
        *,
        wal_artifact: Artifact | None = None,
        shm_artifact: Artifact | None = None,
        wal_status: EvidenceIntegrityStatus | None = None,
        shm_status: EvidenceIntegrityStatus | None = None,
        wal_classification_status: WalClassificationStatus | None = None,
        require_same_source_dir: bool = True,
    ) -> SqliteGroupRecord:
        """Register a SQLite main database and its observed sidecar relationships.

        Absent WAL or SHM files are recorded explicitly as ``ABSENT_UNOBSERVED``
        without fabricating synthetic sidecar ``Artifact`` entries. Observed
        unparsed WAL files default to neutral ``WalClassificationStatus.PRESENT_UNINTERPRETED``.
        """
        if not isinstance(main_artifact, Artifact):
            raise TypeError("main_artifact must be an Artifact.")
        if main_artifact.artifact_id in self._sqlite_groups:
            raise DuplicateRegistrationError(
                f"SQLite group for {main_artifact.artifact_id} is already registered."
            )
        if main_artifact.storage_origin != StorageOrigin.SQLITE_MAIN:
            raise RegistryConsistencyError(
                f"main_artifact must have storage_origin=SQLITE_MAIN, got "
                f"{main_artifact.storage_origin.value}."
            )

        main_source = _metadata_value(main_artifact, "source_path")
        sidecar_ids: list[str] = []
        present_roles: list[str] = ["main"]

        resolved_wal_status = (
            wal_status
            if wal_status is not None
            else (
                wal_artifact.integrity_status
                if wal_artifact is not None
                else EvidenceIntegrityStatus.ABSENT_UNOBSERVED
            )
        )
        resolved_shm_status = (
            shm_status
            if shm_status is not None
            else (
                shm_artifact.integrity_status
                if shm_artifact is not None
                else EvidenceIntegrityStatus.ABSENT_UNOBSERVED
            )
        )
        if wal_classification_status is not None:
            resolved_wal_class = wal_classification_status
        elif wal_artifact is not None:
            resolved_wal_class = WalClassificationStatus.PRESENT_UNINTERPRETED
        elif resolved_wal_status == EvidenceIntegrityStatus.ABSENT_UNOBSERVED:
            resolved_wal_class = WalClassificationStatus.ABSENT_UNOBSERVED
        else:
            resolved_wal_class = WalClassificationStatus.UNREADABLE_OR_FAILED

        if wal_artifact is not None:
            if not isinstance(wal_artifact, Artifact):
                raise TypeError("wal_artifact must be an Artifact or None.")
            if not is_exact_wal_sidecar_name(main_artifact.logical_name, wal_artifact.logical_name):
                raise RegistryConsistencyError(
                    f"WAL sidecar filename {wal_artifact.logical_name!r} does not match "
                    f"expected {expected_sidecar_names(main_artifact.logical_name)[0]!r}."
                )
            if wal_artifact.artifact_id == main_artifact.artifact_id:
                raise RegistryConsistencyError("WAL artifact cannot share main_artifact_id.")
            if wal_artifact.artifact_id in self._claimed_sidecars:
                raise DuplicateRegistrationError(
                    f"WAL artifact {wal_artifact.artifact_id} is already claimed by group "
                    f"{self._claimed_sidecars[wal_artifact.artifact_id]}."
                )
            if wal_artifact.storage_origin in (
                StorageOrigin.SQLITE_MAIN,
                StorageOrigin.SQLITE_SHM,
            ):
                raise RegistryConsistencyError(
                    f"WAL sidecar cannot have storage_origin={wal_artifact.storage_origin.value}."
                )
            if require_same_source_dir and main_source is not None:
                wal_source = _metadata_value(wal_artifact, "source_path")
                if wal_source is not None and Path(wal_source).parent != Path(main_source).parent:
                    raise RegistryConsistencyError(
                        "WAL sidecar source directory does not match main database source directory."
                    )
            sidecar_ids.append(wal_artifact.artifact_id)
            present_roles.append("wal")

        if shm_artifact is not None:
            if not isinstance(shm_artifact, Artifact):
                raise TypeError("shm_artifact must be an Artifact or None.")
            if not is_exact_shm_sidecar_name(main_artifact.logical_name, shm_artifact.logical_name):
                raise RegistryConsistencyError(
                    f"SHM sidecar filename {shm_artifact.logical_name!r} does not match "
                    f"expected {expected_sidecar_names(main_artifact.logical_name)[1]!r}."
                )
            if shm_artifact.artifact_id == main_artifact.artifact_id or (
                wal_artifact is not None and shm_artifact.artifact_id == wal_artifact.artifact_id
            ):
                raise RegistryConsistencyError("SHM artifact ID must be distinct.")
            if shm_artifact.artifact_id in self._claimed_sidecars:
                raise DuplicateRegistrationError(
                    f"SHM artifact {shm_artifact.artifact_id} is already claimed by group "
                    f"{self._claimed_sidecars[shm_artifact.artifact_id]}."
                )
            if shm_artifact.storage_origin != StorageOrigin.SQLITE_SHM:
                raise RegistryConsistencyError(
                    f"SHM sidecar must have storage_origin=SQLITE_SHM, got {shm_artifact.storage_origin.value}."
                )
            if require_same_source_dir and main_source is not None:
                shm_source = _metadata_value(shm_artifact, "source_path")
                if shm_source is not None and Path(shm_source).parent != Path(main_source).parent:
                    raise RegistryConsistencyError(
                        "SHM sidecar source directory does not match main database source directory."
                    )
            sidecar_ids.append(shm_artifact.artifact_id)
            present_roles.append("shm")

        # Register artifacts (preserving/updating associated_sidecar_ids on main when new)
        if main_artifact.artifact_id in self._artifacts:
            existing_main = self._artifacts[main_artifact.artifact_id]
            merged_sidecars = tuple(sorted(set(existing_main.associated_sidecar_ids) | set(sidecar_ids)))
            self._artifacts[main_artifact.artifact_id] = replace(
                existing_main, associated_sidecar_ids=merged_sidecars
            )
        else:
            linked_main = replace(
                main_artifact,
                associated_sidecar_ids=tuple(
                    sorted(set(main_artifact.associated_sidecar_ids) | set(sidecar_ids))
                ),
            )
            self.register_artifact(linked_main)

        for sidecar in (wal_artifact, shm_artifact):
            if sidecar is not None:
                if sidecar.artifact_id not in self._artifacts:
                    self.register_artifact(sidecar)
                self._claimed_sidecars[sidecar.artifact_id] = main_artifact.artifact_id

        notes = [
            "Candidate sidecar relationship recorded from exact filename suffix and co-location; "
            "filename alone does not establish database binding.",
            "Absent WAL or SHM sidecars do not establish tampering or historical journal mode.",
            "Committed/uncommitted WAL frame classification is deferred; raw WAL files are "
            "recorded neutrally as PRESENT_UNINTERPRETED when present.",
        ]
        group = SqliteGroupRecord(
            main_artifact_id=main_artifact.artifact_id,
            main_logical_name=main_artifact.logical_name,
            wal_artifact_id=wal_artifact.artifact_id if wal_artifact is not None else None,
            shm_artifact_id=shm_artifact.artifact_id if shm_artifact is not None else None,
            wal_status=resolved_wal_status,
            shm_status=resolved_shm_status,
            wal_classification_status=resolved_wal_class,
            present_roles=tuple(present_roles),
            relationship_notes=tuple(notes),
        )
        self._sqlite_groups[main_artifact.artifact_id] = group
        return group

    def build_audit_manifest(
        self,
        case_id: str,
        *,
        manifest_version: str = "1.0.0",
        created_utc: datetime | None = None,
        examiner_notes: Iterable[str] = (),
        limitations: Iterable[str] = (),
    ) -> AuditManifest:
        """Build a WP4.1 ``AuditManifest`` from all currently registered artifacts."""
        resolved_created = created_utc if created_utc is not None else datetime.now(timezone.utc)
        return AuditManifest(
            manifest_version=manifest_version,
            case_id=case_id,
            created_utc=resolved_created,
            tool_version=PACKAGE_VERSION,
            artifacts=self.list_artifacts(),
            hash_algorithm="SHA-256",
            examiner_notes=tuple(examiner_notes),
            limitations=tuple(limitations),
        )


__all__ = [
    "DuplicateRegistrationError",
    "EvidenceRegistry",
    "RegistryConsistencyError",
    "SqliteGroupRecord",
    "WalClassificationStatus",
    "discover_candidate_sidecars",
    "expected_sidecar_names",
    "is_exact_shm_sidecar_name",
    "is_exact_wal_sidecar_name",
]
