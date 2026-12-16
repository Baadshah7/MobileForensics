"""Tests for foundational models, provenance propagation, serialization, and safety rules."""

from dataclasses import FrozenInstanceError, dataclass, fields
from datetime import datetime, timezone
from decimal import Decimal
import json
import pytest

from chronoforensics.contracts.enums import (
    ClockBaselineStatus,
    EvidenceIntegrityStatus,
    MarkerObservationStatus,
    StorageOrigin,
    TemporalRelationshipType,
    TimestampEpoch,
    TimestampUnit,
)
from chronoforensics.contracts.identifiers import (
    artifact_id,
    boot_session_id,
    clock_anchor_id,
    contradiction_id,
    event_id,
    finding_id,
    inferred_event_id,
    timeline_entry_id,
)
from chronoforensics.contracts.models import (
    PROHIBITED_FORENSIC_FIELDS,
    Artifact,
    AuditManifest,
    BootSession,
    ClockAnchor,
    CompetingHypothesis,
    Contradiction,
    CorrelationResult,
    CorrelationRule,
    Event,
    ForensicFinding,
    InferredEvent,
    TemporalRelationship,
    TimelineEntry,
    to_json,
    to_serializable,
)
from chronoforensics.contracts.timestamps import TimestampUncertainty, interpret_timestamp

SHA_A = "a" * 64
SHA_B = "b" * 64
ART_MAIN_ID = artifact_id({"name": "mmssms.db", "sha256": SHA_A})
ART_WAL_ID = artifact_id({"name": "mmssms.db-wal", "sha256": SHA_B})


def _sample_timestamp(art_id: str = ART_MAIN_ID):
    return interpret_timestamp(
        raw_value=1700000000000,
        raw_field_name="date",
        source_artifact_id=art_id,
        unit=TimestampUnit.MILLISECONDS,
        epoch=TimestampEpoch.UNIX_1970,
    )


def test_artifact_timeline_entry_and_event_construction_and_immutability() -> None:
    art_main = Artifact(
        artifact_id=ART_MAIN_ID,
        logical_name="mmssms.db",
        sha256_digest=SHA_A,
        byte_size=4096,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
        user_id=0,
        associated_sidecar_ids=(ART_WAL_ID, ART_WAL_ID),
        acquisition_metadata={"b": 2, "a": 1},  # type: ignore[arg-type]
    )
    assert art_main.associated_sidecar_ids == (ART_WAL_ID,)
    assert art_main.acquisition_metadata == (("a", 1), ("b", 2))

    with pytest.raises(FrozenInstanceError):
        art_main.byte_size = 0  # type: ignore[misc]

    te_id = timeline_entry_id({"art": ART_MAIN_ID, "row": 1})
    ts = _sample_timestamp()
    te = TimelineEntry(
        timeline_entry_id=te_id,
        artifact_id=ART_MAIN_ID,
        timestamp=ts,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        record_locator="sms:rowid=1",
        user_id=0,
    )

    ev_id = event_id({"te": te_id})
    ev = Event(
        event_id=ev_id,
        event_kind="sms_record",
        primary_timestamp=ts,
        timeline_entry_ids=(te_id, te_id),
        artifact_ids=(ART_MAIN_ID,),
        storage_origin=StorageOrigin.SQLITE_MAIN,
        user_id=0,
    )
    assert ev.timeline_entry_ids == (te_id,)
    assert te.record_locator == "sms:rowid=1"


def test_mismatched_artifact_reference_rejected() -> None:
    ts = _sample_timestamp(ART_MAIN_ID)
    te_id = timeline_entry_id({"art": ART_WAL_ID, "row": 1})
    with pytest.raises(ValueError):
        TimelineEntry(
            timeline_entry_id=te_id,
            artifact_id=ART_WAL_ID,
            timestamp=ts,  # references ART_MAIN_ID
            storage_origin=StorageOrigin.SQLITE_WAL_UNCOMMITTED,
            record_locator="wal:frame=3",
        )


def test_provenance_propagation_and_deduplication() -> None:
    ev1 = event_id({"k": 1})
    ev2 = event_id({"k": 2})
    inf_id = inferred_event_id({"ev": [ev1, ev2]})
    cnt_id = contradiction_id({"ev": [ev1, ev2]})
    fnd_id = finding_id({"cnt": cnt_id})

    # Uncommitted WAL evidence requires includes_non_committed_evidence=True
    with pytest.raises(ValueError):
        InferredEvent(
            inferred_event_id=inf_id,
            inferred_kind="wal_uncommitted_correlation",
            rule_id="R01",
            rule_version="1.0.0",
            user_id=0,
            includes_non_committed_evidence=False,
            storage_origins_referenced=(
                StorageOrigin.SQLITE_WAL_UNCOMMITTED,
                StorageOrigin.SQLITE_MAIN,
            ),
            supporting_event_ids=(ev1,),
            explanation="Must fail when WAL uncommitted origin has flag=False.",
        )

    inf = InferredEvent(
        inferred_event_id=inf_id,
        inferred_kind="wal_uncommitted_correlation",
        rule_id="R01",
        rule_version="1.0.0",
        user_id=0,
        includes_non_committed_evidence=True,
        storage_origins_referenced=(
            StorageOrigin.SQLITE_WAL_UNCOMMITTED,
            StorageOrigin.SQLITE_MAIN,
            StorageOrigin.SQLITE_WAL_UNCOMMITTED,
        ),
        supporting_event_ids=(ev2, ev1, ev2),
        explanation="Correlated across main DB and uncommitted WAL frame.",
    )
    assert inf.storage_origins_referenced == (
        StorageOrigin.SQLITE_MAIN,
        StorageOrigin.SQLITE_WAL_UNCOMMITTED,
    )
    assert inf.supporting_event_ids == tuple(sorted((ev1, ev2)))

    cnt = Contradiction(
        contradiction_id=cnt_id,
        category="PENDING_WP3_CATEGORY",
        rule_id="R02",
        rule_version="1.0.1",
        user_id=10,
        includes_non_committed_evidence=False,
        storage_origins_referenced=(StorageOrigin.SQLITE_MAIN,),
        conflicting_event_ids=(ev2, ev1),
        supporting_artifact_ids=(ART_MAIN_ID,),
        summary="Committed main-DB records conflict under test fixture.",
    )
    assert cnt.includes_non_committed_evidence is False

    hyp = CompetingHypothesis(
        hypothesis_key="H_ALT_1",
        summary="Timezone display shift without clock tampering.",
        supporting_event_ids=(ev1,),
    )
    finding = ForensicFinding(
        finding_id=fnd_id,
        title="Cross-source discrepancy",
        summary="Aggregated finding across R02 and R01.",
        user_id=10,
        rule_version="1.0.1",
        rule_ids=("R02", "R01", "R02"),
        rule_versions=("1.0.1", "1.0.0", "1.0.1"),
        includes_non_committed_evidence=True,
        storage_origins_referenced=(
            StorageOrigin.SQLITE_WAL_UNCOMMITTED,
            StorageOrigin.SQLITE_MAIN,
        ),
        supporting_event_ids=(ev2, ev1),
        contradiction_ids=(cnt_id,),
        competing_hypotheses=(hyp,),
        limitations=("WP3 contradiction taxonomy deferred",),
    )
    assert finding.rule_ids == ("R01", "R02")
    assert finding.rule_versions == ("1.0.0", "1.0.1")
    assert finding.storage_origins_referenced == (
        StorageOrigin.SQLITE_MAIN,
        StorageOrigin.SQLITE_WAL_UNCOMMITTED,
    )


def test_clock_anchor_crit04_and_boot_session_crit06() -> None:
    ts = _sample_timestamp()
    ca_id = clock_anchor_id({"art": ART_MAIN_ID, "idx": 1})
    ca = ClockAnchor(
        clock_anchor_id=ca_id,
        artifact_id=ART_MAIN_ID,
        device_timestamp=ts,
        baseline_status=ClockBaselineStatus.UNVERIFIED_RELATIVE_ONLY,
        monotonic_elapsed_ms=5000,
        measured_jump_ms=3600000,
        jump_correction_ms=-3600000,
        uncertainty_ms=1000,
    )
    assert ca.jump_correction_ms == -ca.measured_jump_ms

    # Positive ClockAnchor with VERIFIED_UTC and absolute offset
    ca_verified = ClockAnchor(
        clock_anchor_id=ca_id,
        artifact_id=ART_MAIN_ID,
        device_timestamp=ts,
        baseline_status=ClockBaselineStatus.VERIFIED_UTC,
        measured_jump_ms=1000,
        jump_correction_ms=-1000,
        pre_existing_offset_ms=-5000,
        uncertainty_ms=500,
    )
    assert ca_verified.pre_existing_offset_ms == -5000

    # Wrong sign on jump_correction_ms rejected
    with pytest.raises(ValueError):
        ClockAnchor(
            clock_anchor_id=ca_id,
            artifact_id=ART_MAIN_ID,
            device_timestamp=ts,
            baseline_status=ClockBaselineStatus.VERIFIED_UTC,
            measured_jump_ms=3600000,
            jump_correction_ms=3600000,
        )

    # jump_correction_ms without measured_jump_ms rejected
    with pytest.raises(ValueError):
        ClockAnchor(
            clock_anchor_id=ca_id,
            artifact_id=ART_MAIN_ID,
            device_timestamp=ts,
            baseline_status=ClockBaselineStatus.VERIFIED_UTC,
            jump_correction_ms=-1000,
        )

    # Cannot claim absolute pre_existing_offset_ms with UNVERIFIED_RELATIVE_ONLY or UNKNOWN
    for bad_baseline in (
        ClockBaselineStatus.UNVERIFIED_RELATIVE_ONLY,
        ClockBaselineStatus.UNKNOWN,
    ):
        with pytest.raises(ValueError):
            ClockAnchor(
                clock_anchor_id=ca_id,
                artifact_id=ART_MAIN_ID,
                device_timestamp=ts,
                baseline_status=bad_baseline,
                pre_existing_offset_ms=-5000,
            )

    # CRIT-06: default marker status is ABSENT_UNOBSERVED
    bs = BootSession(
        boot_session_id=boot_session_id({"boot": 1}),
        supporting_artifact_ids=(ART_MAIN_ID,),
        observed_user_ids=(10, 0, 10),
    )
    assert bs.user_unlocked_marker_status is MarkerObservationStatus.ABSENT_UNOBSERVED
    assert bs.observed_user_ids == (0, 10)

    with pytest.raises(TypeError):
        BootSession(
            boot_session_id=boot_session_id({"boot": 2}),
            supporting_artifact_ids=(ART_MAIN_ID,),
            observed_user_ids=(None,),  # type: ignore[arg-type]
        )


def test_temporal_relationship_enforces_uncertain_ordering() -> None:
    ev1 = event_id({"k": 1})
    ev2 = event_id({"k": 2})

    rel = TemporalRelationship(
        source_event_id=ev1,
        target_event_id=ev2,
        relationship=TemporalRelationshipType.UNCERTAIN_ORDERING,
        uncertainty_overlap_exists=True,
        rationale="Uncertainty intervals overlap by 200ms.",
    )
    assert rel.relationship is TemporalRelationshipType.UNCERTAIN_ORDERING

    with pytest.raises(ValueError):
        TemporalRelationship(
            source_event_id=ev1,
            target_event_id=ev2,
            relationship=TemporalRelationshipType.BEFORE,
            uncertainty_overlap_exists=True,
        )

    with pytest.raises(ValueError):
        TemporalRelationship(
            source_event_id=ev1,
            target_event_id=ev1,
            relationship=TemporalRelationshipType.BEFORE,
        )


def test_correlation_rule_result_and_audit_manifest_deterministic_serialization() -> None:
    rule = CorrelationRule(
        rule_id="R01",
        rule_version="1.0.0",
        name="Placeholder header",
        description="Deferred predicate pending WP3 specification.",
    )
    ev1 = event_id({"k": 1})
    inf1 = inferred_event_id({"ev": ev1})
    res = CorrelationResult(
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        user_id=0,
        includes_non_committed_evidence=False,
        storage_origins_referenced=(StorageOrigin.SQLITE_MAIN,),
        evaluated_event_ids=(ev1,),
        produced_inferred_event_ids=(inf1,),
    )

    art1 = Artifact(
        artifact_id=ART_MAIN_ID,
        logical_name="mmssms.db",
        sha256_digest=SHA_A,
        byte_size=1024,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
    )
    art2 = Artifact(
        artifact_id=ART_WAL_ID,
        logical_name="mmssms.db-wal",
        sha256_digest=SHA_B,
        byte_size=0,
        storage_origin=StorageOrigin.SQLITE_WAL_UNCOMMITTED,
        integrity_status=EvidenceIntegrityStatus.ABSENT_UNOBSERVED,
    )

    created = datetime(2026, 12, 15, 9, 0, 0, tzinfo=timezone.utc)
    manifest_a = AuditManifest(
        manifest_version="1.0.0",
        case_id="CASE-001",
        created_utc=created,
        tool_version="0.1.0",
        artifacts=(art2, art1),
        limitations=("WAL persistence unvalidated",),
    )
    manifest_b = AuditManifest(
        manifest_version="1.0.0",
        case_id="CASE-001",
        created_utc=created,
        tool_version="0.1.0",
        artifacts=(art1, art2),
        limitations=("WAL persistence unvalidated",),
    )
    assert to_json(manifest_a) == to_json(manifest_b)
    parsed = json.loads(to_json(manifest_a))
    assert parsed["artifacts"][1]["integrity_status"] == "ABSENT_UNOBSERVED"
    assert to_serializable(res)["includes_non_committed_evidence"] is False


def test_forensic_safety_prohibited_fields_absent() -> None:
    model_classes = (
        Artifact,
        TimelineEntry,
        Event,
        InferredEvent,
        ClockAnchor,
        BootSession,
        CorrelationRule,
        CorrelationResult,
        Contradiction,
        CompetingHypothesis,
        ForensicFinding,
        TemporalRelationship,
        AuditManifest,
    )
    for cls in model_classes:
        field_names = {f.name for f in fields(cls)}
        assert field_names.isdisjoint(PROHIBITED_FORENSIC_FIELDS), (
            f"Prohibited field found on {cls.__name__}: "
            f"{field_names & PROHIBITED_FORENSIC_FIELDS}"
        )


def test_mutable_input_isolation_and_serialization_edge_cases() -> None:
    nested_list = [1, 2]
    nested_dict = {"inner": "original"}
    nested_set = {"x", "y"}
    nested_ba = bytearray(b"\x01\x02")
    frozen_ok = TimestampUncertainty(before_ms=10, after_ms=20)
    art = Artifact(
        artifact_id=ART_MAIN_ID,
        logical_name="mmssms.db",
        sha256_digest=SHA_A,
        byte_size=4096,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
        acquisition_metadata={
            "items": nested_list,
            "sub": nested_dict,
            "tags": nested_set,
            "raw": nested_ba,
            "unc": frozen_ok,
        },  # type: ignore[arg-type]
    )
    # Mutating caller containers after construction must not mutate the frozen Artifact
    nested_list.append(999)
    nested_dict["inner"] = "mutated"
    nested_set.add("z")
    nested_ba.append(0xFF)

    meta = dict(art.acquisition_metadata)
    assert meta["items"] == (1, 2)
    assert meta["sub"]["inner"] == "original"
    assert meta["tags"] == frozenset({"x", "y"})
    assert meta["raw"] == b"\x01\x02"
    assert meta["unc"] == frozen_ok
    with pytest.raises(TypeError):
        meta["sub"]["inner"] = "tamper"

    # Mutable dataclass and frozen dataclass with nested mutable fields must be rejected
    @dataclass
    class MutableBox:
        value: int

    @dataclass(frozen=True)
    class HalfFrozenBox:
        nested: tuple[list[int], ...]

    for bad_obj in (MutableBox(1), HalfFrozenBox(([1],)), object()):
        with pytest.raises(TypeError):
            Artifact(
                artifact_id=ART_MAIN_ID,
                logical_name="mmssms.db",
                sha256_digest=SHA_A,
                byte_size=10,
                storage_origin=StorageOrigin.SQLITE_MAIN,
                integrity_status=EvidenceIntegrityStatus.VERIFIED,
                acquisition_metadata={"bad": bad_obj},  # type: ignore[arg-type]
            )

    # Duplicate keys in kv tuple list rejected
    with pytest.raises(ValueError):
        Artifact(
            artifact_id=ART_MAIN_ID,
            logical_name="mmssms.db",
            sha256_digest=SHA_A,
            byte_size=10,
            storage_origin=StorageOrigin.SQLITE_MAIN,
            integrity_status=EvidenceIntegrityStatus.VERIFIED,
            acquisition_metadata=(("k", 1), ("k", 2)),
        )

    # Nested serialization preserves raw timestamp and handles Decimal/nested models
    ts = _sample_timestamp()
    te_id = timeline_entry_id({"art": ART_MAIN_ID, "row": 7})
    te = TimelineEntry(
        timeline_entry_id=te_id,
        artifact_id=ART_MAIN_ID,
        timestamp=ts,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        record_locator="sms:rowid=7",
        attributes={"dec": Decimal("12.34")},  # type: ignore[arg-type]
    )
    serialized_te = json.loads(to_json(te))
    assert serialized_te["timestamp"]["raw_value"] == 1700000000000
    assert serialized_te["timestamp"]["zero_policy"] == "UNINTERPRETED"
    assert serialized_te["attributes"] == [["dec", "12.34"]]

    # Reject NaN, naive datetime, key collision, and arbitrary runtime objects
    with pytest.raises(ValueError):
        to_json({"x": float("nan")})
    with pytest.raises(ValueError):
        to_json({"dt": datetime(2026, 1, 1)})
    with pytest.raises(ValueError):
        to_serializable({1: "a", "1": "b"})
    with pytest.raises(TypeError):
        to_serializable(object())


def test_generator_inputs_for_audit_manifest_and_forensic_finding() -> None:
    art1 = Artifact(
        artifact_id=ART_MAIN_ID,
        logical_name="mmssms.db",
        sha256_digest=SHA_A,
        byte_size=1024,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
    )
    art2 = Artifact(
        artifact_id=ART_WAL_ID,
        logical_name="mmssms.db-wal",
        sha256_digest=SHA_B,
        byte_size=512,
        storage_origin=StorageOrigin.SQLITE_WAL_UNCOMMITTED,
        integrity_status=EvidenceIntegrityStatus.VERIFIED,
    )
    created = datetime(2026, 12, 16, 9, 0, 0, tzinfo=timezone.utc)

    # Generator input must not be exhausted before sorting/storing
    manifest_gen = AuditManifest(
        manifest_version="1.0.0",
        case_id="CASE-GEN",
        created_utc=created,
        tool_version="0.1.0",
        artifacts=(a for a in (art2, art1)),  # type: ignore[arg-type]
    )
    manifest_tuple = AuditManifest(
        manifest_version="1.0.0",
        case_id="CASE-GEN",
        created_utc=created,
        tool_version="0.1.0",
        artifacts=(art1, art2),
    )
    manifest_empty = AuditManifest(
        manifest_version="1.0.0",
        case_id="CASE-GEN",
        created_utc=created,
        tool_version="0.1.0",
        artifacts=(a for a in ()),  # type: ignore[arg-type]
    )
    assert len(manifest_gen.artifacts) == 2
    assert manifest_gen.artifacts == manifest_tuple.artifacts
    assert manifest_empty.artifacts == ()

    ev1 = event_id({"k": 1})
    fnd_id = finding_id({"k": 1})
    hyp1 = CompetingHypothesis(hypothesis_key="H1", summary="First hypothesis")
    hyp2 = CompetingHypothesis(hypothesis_key="H2", summary="Second hypothesis")

    finding_gen = ForensicFinding(
        finding_id=fnd_id,
        title="Generator test",
        summary="Verify generator competing_hypotheses preserved.",
        user_id=0,
        rule_version="1.0.0",
        rule_ids=("R01",),
        rule_versions=("1.0.0",),
        includes_non_committed_evidence=False,
        storage_origins_referenced=(StorageOrigin.SQLITE_MAIN,),
        supporting_event_ids=(ev1,),
        competing_hypotheses=(h for h in (hyp1, hyp2)),  # type: ignore[arg-type]
    )
    finding_empty = ForensicFinding(
        finding_id=fnd_id,
        title="Generator empty test",
        summary="Verify empty generator competing_hypotheses preserved.",
        user_id=0,
        rule_version="1.0.0",
        rule_ids=("R01",),
        rule_versions=("1.0.0",),
        includes_non_committed_evidence=False,
        storage_origins_referenced=(StorageOrigin.SQLITE_MAIN,),
        supporting_event_ids=(ev1,),
        competing_hypotheses=(h for h in ()),  # type: ignore[arg-type]
    )
    assert finding_gen.competing_hypotheses == (hyp1, hyp2)
    assert finding_empty.competing_hypotheses == ()
