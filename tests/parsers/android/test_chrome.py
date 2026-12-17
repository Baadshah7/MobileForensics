"""Synthetic unit tests for WP4.3.2 Android Chrome History Parser."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

import pytest

from chronoforensics.contracts.enums import (
    EvidenceIntegrityStatus,
    StorageOrigin,
    TimestampInterpretationStatus,
    TimestampUnit,
    ZeroTimestampPolicy,
)
from chronoforensics.contracts.identifiers import artifact_id
from chronoforensics.contracts.models import Artifact, PROHIBITED_FORENSIC_FIELDS, to_json
from chronoforensics.core.evidence_registry import EvidenceRegistry
from chronoforensics.core.integrity import OperationOutcome, calculate_sha256
from chronoforensics.core.sqlite_evidence import (
    SqliteViewPreparation,
    acquire_sqlite_group,
    create_main_baseline_view,
    create_wal_aware_view,
)
from chronoforensics.parsers.android import (
    CHROME_PARSER_NAME,
    CHROME_PARSER_VERSION,
    ChromeRowStatus,
    WEBKIT_TO_UNIX_OFFSET_MICROSECONDS,
    parse_android_chrome_history_view,
)


def _stage_baseline_view(
    db_path: Path,
    work_root: Path,
    *,
    registry: EvidenceRegistry | None = None,
) -> SqliteViewPreparation:
    acq_dir = work_root / "acquired"
    view_dir = work_root / "baseline_view"
    grp = acquire_sqlite_group(db_path, acq_dir, registry=registry, create_dest_dir=True)
    assert grp.main_result.outcome is OperationOutcome.SUCCESS
    assert grp.main_result.acquired_artifact is not None
    assert grp.main_result.destination_path is not None
    return create_main_baseline_view(
        grp.main_result.destination_path,
        grp.main_result.acquired_artifact,
        view_dir,
        create_dir=True,
    )


def _create_standard_chrome_history(path: Path) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE urls (
                id INTEGER PRIMARY KEY,
                url TEXT NOT NULL,
                title TEXT,
                visit_count INTEGER,
                typed_count INTEGER,
                last_visit_time INTEGER,
                hidden INTEGER,
                favicon_id INTEGER,
                extra_url_col TEXT
            );
            CREATE TABLE visits (
                id INTEGER PRIMARY KEY,
                url INTEGER NOT NULL,
                visit_time INTEGER NOT NULL,
                from_visit INTEGER,
                transition INTEGER,
                segment_id INTEGER,
                visit_duration INTEGER,
                incremented_omnibox_typed_score INTEGER,
                opener_visit INTEGER,
                is_known_to_sync INTEGER,
                consider_for_most_visited INTEGER,
                originator_cache_guid TEXT,
                originator_visit_id INTEGER,
                external_referrer_url TEXT
            );
            CREATE TABLE downloads (
                id INTEGER PRIMARY KEY,
                guid TEXT,
                current_path TEXT,
                target_path TEXT,
                start_time INTEGER,
                received_bytes INTEGER,
                total_bytes INTEGER,
                state INTEGER,
                danger_type INTEGER,
                interrupt_reason INTEGER,
                hash BLOB,
                end_time INTEGER,
                opened INTEGER,
                last_access_time INTEGER,
                transient INTEGER,
                referrer TEXT,
                site_url TEXT,
                tab_url TEXT,
                tab_referrer_url TEXT,
                mime_type TEXT,
                original_mime_type TEXT
            );
            CREATE TABLE downloads_url_chains (
                id INTEGER NOT NULL,
                chain_index INTEGER NOT NULL,
                url TEXT NOT NULL
            );
            CREATE TABLE keyword_search_terms (
                keyword_id INTEGER NOT NULL,
                url_id INTEGER NOT NULL,
                term TEXT NOT NULL,
                normalized_term TEXT
            );
            CREATE TABLE visit_source (
                id INTEGER PRIMARY KEY,
                source INTEGER NOT NULL
            );
            CREATE TABLE meta (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            """
        )
        # 2025-01-01T00:00:00.123456 UTC in WebKit microseconds
        wk_2025 = WEBKIT_TO_UNIX_OFFSET_MICROSECONDS + 1735689600_123456
        conn.execute(
            "INSERT INTO urls VALUES (2, 'https://example.org/doc', 'Example Doc', 2, 1, ?, 0, 5, 'u-extra-2')",
            (wk_2025 + 10_000_000,),
        )
        conn.execute(
            "INSERT INTO urls VALUES (1, 'https://example.com/search?q=privacy', 'Search Page', 1, 0, ?, 0, 3, 'u-extra-1')",
            (wk_2025,),
        )
        # Transition: TYPED (1) | FROM_ADDRESS_BAR (0x02000000) | CHAIN_START (0x10000000) | CHAIN_END (0x20000000)
        trans_typed = 1 | 0x02000000 | 0x10000000 | 0x20000000
        conn.execute(
            "INSERT INTO visits VALUES (10, 1, ?, 0, ?, 0, 2500000, 1, 0, 0, 1, NULL, NULL, NULL)",
            (wk_2025, trans_typed),
        )
        conn.execute(
            "INSERT INTO visits VALUES (11, 2, ?, 10, ?, 1, 0, 0, 10, 1, 1, 'sync-guid-1', 999, 'https://ref.example/')",
            (wk_2025 + 10_000_000, 0 | 0x80000000),  # LINK | SERVER_REDIRECT (high bit 0x80000000)
        )
        conn.execute(
            """
            INSERT INTO downloads VALUES (
                100, 'dl-guid-100', '/storage/emulated/0/Download/part.tmp',
                '/storage/emulated/0/Download/report.pdf', ?, 4096, 4096, 1, 0, 0,
                X'AABBCCDD', ?, 0, ?, 0, 'https://example.org/doc', 'https://example.org',
                'https://example.org/doc', 'https://example.com', 'application/pdf', 'application/pdf'
            )
            """,
            (wk_2025 + 20_000_000, wk_2025 + 25_000_000, wk_2025 + 30_000_000),
        )
        conn.execute("INSERT INTO downloads_url_chains VALUES (100, 1, 'https://cdn.example.org/report.pdf')")
        conn.execute("INSERT INTO downloads_url_chains VALUES (100, 0, 'https://example.org/download')")
        conn.execute("INSERT INTO keyword_search_terms VALUES (7, 1, 'Privacy Query 😀', 'privacy query 😀')")
        conn.execute("INSERT INTO visit_source VALUES (11, 0)")
        conn.execute("INSERT INTO meta VALUES ('version', '130')")
        conn.commit()
    finally:
        conn.close()


def test_fixture_a_standard_chromium_schema(tmp_path: Path) -> None:
    orig_db = tmp_path / "originals" / "History"
    orig_db.parent.mkdir()
    _create_standard_chrome_history(orig_db)

    reg = EvidenceRegistry()
    view = _stage_baseline_view(orig_db, tmp_path / "case_a", registry=reg)
    res = parse_android_chrome_history_view(view, registry=reg, user_id=0)

    assert res.outcome is OperationOutcome.SUCCESS
    assert res.parser_name == CHROME_PARSER_NAME
    assert res.parser_version == CHROME_PARSER_VERSION
    assert res.integrity_status is EvidenceIntegrityStatus.VERIFIED
    assert res.schema_summary is not None
    assert res.schema_summary.unfamiliar_tables == ("meta",)
    assert res.schema_summary.missing_required_tables == ()
    assert res.schema_summary.missing_optional_tables == ()
    assert len(res.urls) == 2
    assert len(res.visits) == 2
    assert len(res.downloads) == 1
    assert len(res.download_url_chains) == 2
    assert len(res.keyword_search_terms) == 1
    assert len(res.visit_sources) == 1
    assert res.relationship_warnings == ()

    # Sorted by id
    assert [u.url_id for u in res.urls] == [1, 2]
    assert res.urls[0].url == "https://example.com/search?q=privacy"
    assert res.urls[0].extra_raw_columns == (("extra_url_col", "u-extra-1"),)
    assert res.urls[0].last_visit_timestamp is not None
    assert res.urls[0].last_visit_timestamp.normalized_utc == datetime(
        2025, 1, 1, 0, 0, 0, 123456, tzinfo=timezone.utc
    )

    v10, v11 = res.visits
    assert v10.transition is not None
    assert v10.transition.core_label == "TYPED"
    assert v10.transition.qualifier_flags == ("CHAIN_END", "CHAIN_START", "FROM_ADDRESS_BAR")
    assert v10.visit_duration is not None
    assert v10.visit_duration.status == "VALID_DURATION"
    assert v10.visit_duration.microseconds == 2_500_000

    assert v11.transition is not None
    assert v11.transition.core_label == "LINK"
    assert "SERVER_REDIRECT" in v11.transition.qualifier_flags
    assert v11.is_known_to_sync == 1
    assert v11.originator_cache_guid == "sync-guid-1"

    dl = res.downloads[0]
    assert dl.url_chain == ("https://example.org/download", "https://cdn.example.org/report.pdf")
    assert dl.hash_bytes == b"\xaa\xbb\xcc\xdd"
    assert dl.state == 1

    ks = res.keyword_search_terms[0]
    assert ks.term == "Privacy Query 😀"
    assert ks.url_id == 1

    assert res.visit_sources[0].visit_id == 11
    assert res.visit_sources[0].raw_source == 0

    # Timeline & Event conversion without leaking URLs or search terms
    entries = res.to_timeline_entries()
    events = res.to_events()
    assert len(entries) == 2
    assert len(events) == 2
    assert events[0].event_kind == "android.chrome.visit.typed"
    for sensitive in ("https://example.com/search?q=privacy", "Privacy Query"):
        assert sensitive not in to_json(entries)
        assert sensitive not in to_json(events)
        assert sensitive not in to_json(res.audit_record)


def test_fixture_b_and_c_minimal_and_optional_tables_absent(tmp_path: Path) -> None:
    # Fixture B: minimal urls and visits only
    min_db = tmp_path / "min" / "History"
    min_db.parent.mkdir()
    conn = sqlite3.connect(min_db)
    try:
        conn.executescript(
            """
            CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT NOT NULL);
            CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL);
            INSERT INTO urls VALUES (1, 'https://minimal.example/');
            INSERT INTO visits VALUES (5, 1, 13380076800000000);
            """
        )
        conn.commit()
    finally:
        conn.close()

    res_b = parse_android_chrome_history_view(_stage_baseline_view(min_db, tmp_path / "run_b"))
    assert res_b.outcome is OperationOutcome.SUCCESS
    assert len(res_b.urls) == 1
    assert len(res_b.visits) == 1
    assert res_b.schema_summary is not None
    assert set(res_b.schema_summary.missing_optional_tables) == {
        "downloads",
        "downloads_url_chains",
        "keyword_search_terms",
        "visit_source",
    }

    # Fixture C: drop one optional table at a time (test downloads without downloads_url_chains)
    for drop_tbl in ("downloads", "downloads_url_chains", "keyword_search_terms", "visit_source"):
        case_dir = tmp_path / f"drop_{drop_tbl}"
        case_dir.mkdir()
        db_opt = case_dir / "History"
        _create_standard_chrome_history(db_opt)
        c = sqlite3.connect(db_opt)
        try:
            c.execute(f"DROP TABLE {drop_tbl}")
            c.commit()
        finally:
            c.close()
        res_c = parse_android_chrome_history_view(_stage_baseline_view(db_opt, case_dir / "stage"))
        assert res_c.outcome is OperationOutcome.SUCCESS
        assert res_c.schema_summary is not None
        assert drop_tbl in res_c.schema_summary.missing_optional_tables
        if drop_tbl == "downloads_url_chains":
            assert len(res_c.downloads) == 1
            assert any("downloads_url_chains" in w for w in res_c.relationship_warnings)


def test_fixture_d_webkit_timestamps_and_duration_precision(tmp_path: Path) -> None:
    orig_db = tmp_path / "ts" / "History"
    orig_db.parent.mkdir()
    conn = sqlite3.connect(orig_db)
    try:
        conn.executescript(
            """
            CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT NOT NULL, last_visit_time ANY);
            CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time ANY, visit_duration ANY);
            """
        )
        conn.execute("INSERT INTO urls VALUES (1, 'https://a.example/', ?)", (WEBKIT_TO_UNIX_OFFSET_MICROSECONDS,))
        conn.execute("INSERT INTO visits VALUES (1, 1, ?, 1234567)", (WEBKIT_TO_UNIX_OFFSET_MICROSECONDS + 1,))
        conn.execute("INSERT INTO visits VALUES (2, 1, 0, 0)")
        conn.execute("INSERT INTO visits VALUES (3, 1, NULL, NULL)")
        conn.execute("INSERT INTO visits VALUES (4, 1, -5000, -10)")
        conn.execute("INSERT INTO visits VALUES (5, 1, 'bad-webkit-str', 'bad-dur')")
        conn.execute("INSERT INTO visits VALUES (6, 1, 9223372036854775807, 500)")
        conn.commit()
    finally:
        conn.close()

    view = _stage_baseline_view(orig_db, tmp_path / "ts_stage")
    res = parse_android_chrome_history_view(view)
    assert res.outcome is OperationOutcome.PARTIAL
    v_map = {v.visit_id: v for v in res.visits}

    assert res.urls[0].last_visit_timestamp is not None
    assert res.urls[0].last_visit_timestamp.normalized_utc == datetime(1970, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    assert v_map[1].visit_timestamp.normalized_utc == datetime(1970, 1, 1, 0, 0, 0, 1, tzinfo=timezone.utc)
    assert v_map[1].visit_duration is not None and v_map[1].visit_duration.microseconds == 1234567

    assert v_map[2].visit_timestamp.raw_value == 0
    assert v_map[2].visit_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED
    assert v_map[2].visit_timestamp.normalized_utc is None
    assert v_map[2].visit_duration is not None and v_map[2].visit_duration.status == "ZERO_DURATION"

    assert v_map[3].visit_timestamp.status is TimestampInterpretationStatus.NULL
    assert v_map[3].visit_duration is not None and v_map[3].visit_duration.status == "NULL"

    assert v_map[4].visit_timestamp.raw_value == -5000
    assert v_map[4].visit_timestamp.normalized_utc == datetime(1600, 12, 31, 23, 59, 59, 995000, tzinfo=timezone.utc)
    assert v_map[4].visit_duration is not None and v_map[4].visit_duration.status == "NEGATIVE_DURATION"

    assert v_map[5].row_status is ChromeRowStatus.PARTIALLY_PARSED
    assert v_map[5].visit_timestamp.raw_value == "bad-webkit-str"
    assert v_map[5].visit_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED

    assert v_map[6].row_status is ChromeRowStatus.PARTIALLY_PARSED
    assert v_map[6].visit_timestamp.raw_value == 9223372036854775807
    assert v_map[6].visit_timestamp.status is TimestampInterpretationStatus.UNINTERPRETED

    # Explicit SENTINEL zero policy keeps NULL vs 0 -> ZERO_SENTINEL
    res_sent = parse_android_chrome_history_view(view, zero_policy=ZeroTimestampPolicy.SENTINEL)
    vs_map = {v.visit_id: v for v in res_sent.visits}
    assert vs_map[2].visit_timestamp.status is TimestampInterpretationStatus.ZERO_SENTINEL
    assert vs_map[3].visit_timestamp.status is TimestampInterpretationStatus.NULL


def test_fixture_e_f_g_h_i_relationships_transitions_downloads_search_and_sync(
    tmp_path: Path,
) -> None:
    db = tmp_path / "rel" / "History"
    db.parent.mkdir()
    conn = sqlite3.connect(db)
    try:
        conn.executescript(
            """
            CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT NOT NULL);
            CREATE TABLE visits (
                id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL,
                from_visit INTEGER, opener_visit INTEGER, transition ANY, is_known_to_sync INTEGER
            );
            CREATE TABLE downloads (id INTEGER PRIMARY KEY, state INTEGER, danger_type INTEGER, interrupt_reason INTEGER);
            CREATE TABLE downloads_url_chains (id INTEGER NOT NULL, chain_index INTEGER NOT NULL, url TEXT NOT NULL);
            CREATE TABLE keyword_search_terms (keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL, term TEXT NOT NULL, normalized_term TEXT);
            CREATE TABLE visit_source (id INTEGER PRIMARY KEY, source INTEGER NOT NULL);

            INSERT INTO urls VALUES (1, 'https://known.example/');
            -- Cyclic from_visit 10 <-> 11, self opener on 10, orphan opener 999 on 11, orphan url 888 on 12
            -- Transitions: 10=unknown core 99 + unknown bit 0x1000, 11=FORM_SUBMIT (7) + negative signed int32 redirect, 12='bad-trans'
            INSERT INTO visits VALUES (10, 1, 13380076800000000, 11, 10, 4195, 0);
            INSERT INTO visits VALUES (11, 1, 13380076801000000, 10, 999, -2147483641, 1);
            INSERT INTO visits VALUES (12, 888, 13380076802000000, 777, 0, 'bad-trans', NULL);

            INSERT INTO downloads VALUES (200, 2, 5, 30);
            INSERT INTO downloads_url_chains VALUES (999, 0, 'https://orphan-chain.example/file');

            INSERT INTO keyword_search_terms VALUES (1, 1, 'Unicode café', NULL);
            INSERT INTO keyword_search_terms VALUES (2, 777, 'Orphan Search', 'orphan search');

            INSERT INTO visit_source VALUES (10, 42);
            INSERT INTO visit_source VALUES (777, 0);
            """
        )
        conn.commit()
    finally:
        conn.close()

    res = parse_android_chrome_history_view(_stage_baseline_view(db, tmp_path / "rel_stage"))
    # visit 12 has 'bad-trans' string transition -> PARTIAL
    assert res.outcome is OperationOutcome.PARTIAL
    assert len(res.visits) == 3
    v10, v11, v12 = res.visits
    assert v10.transition is not None and v10.transition.core_label == "UNKNOWN_TRANSITION_CORE"
    assert v10.transition.unknown_bits_mask != 0
    assert v11.transition is not None and v11.transition.core_label == "FORM_SUBMIT"
    assert "SERVER_REDIRECT" in v11.transition.qualifier_flags
    assert v12.row_status is ChromeRowStatus.PARTIALLY_PARSED

    # Preserved download without chains + orphan chain + orphan search/source
    assert res.downloads[0].state == 2
    assert res.downloads[0].danger_type == 5
    assert res.downloads[0].interrupt_reason == 30
    assert res.downloads[0].url_chain == ()
    assert res.keyword_search_terms[0].term == "Unicode café"
    assert res.keyword_search_terms[0].normalized_term is None
    assert res.visit_sources[0].raw_source == 42

    rel_blob = " | ".join(res.relationship_warnings)
    for expected_substr in (
        "Orphan url reference",
        "Self-referential opener_visit",
        "Orphan referrer reference",
        "Orphan opener reference",
        "Cycle detected in visits.from_visit",
        "no matching rows in 'downloads_url_chains'",
        "Orphan download chain record",
        "Orphan search-term reference",
        "Orphan visit_source reference",
    ):
        assert expected_substr in rel_blob


def test_fixture_j_malformed_rows_partial_without_leaking_urls(tmp_path: Path) -> None:
    db = tmp_path / "mal" / "History"
    db.parent.mkdir()
    conn = sqlite3.connect(db)
    try:
        conn.executescript(
            """
            CREATE TABLE urls (id ANY, url ANY, title ANY, last_visit_time ANY);
            CREATE TABLE visits (id ANY, url ANY, visit_time ANY, visit_duration ANY);
            CREATE TABLE keyword_search_terms (keyword_id ANY, url_id ANY, term ANY);
            INSERT INTO urls VALUES (1, 'https://secret.valid.example/page', 'Valid', 13380076800000000);
            INSERT INTO urls VALUES (2, NULL, 'MissingUrl', 13380076800000000);
            INSERT INTO visits VALUES (1, 1, 13380076800000000, 100);
            INSERT INTO visits VALUES (2, 1, X'CAFEBABE', 100);
            INSERT INTO visits VALUES ('bad_id', 1, 13380076800000000, 100);
            INSERT INTO keyword_search_terms VALUES (1, 1, NULL);
            """
        )
        conn.commit()
    finally:
        conn.close()

    res = parse_android_chrome_history_view(_stage_baseline_view(db, tmp_path / "mal_stage"))
    assert res.outcome is OperationOutcome.PARTIAL
    assert len(res.urls) == 1
    assert len(res.visits) == 1
    assert res.rows_rejected == 4
    err_blob = " | ".join(res.errors)
    assert "secret.valid.example" not in err_blob


def test_fixture_k_l_evidence_preservation_determinism_and_safety(tmp_path: Path) -> None:
    # WAL triad fixture
    builder = tmp_path / "builder"
    orig_dir = tmp_path / "originals"
    builder.mkdir()
    orig_dir.mkdir()

    stage_db = builder / "History"
    conn = sqlite3.connect(stage_db)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA wal_autocheckpoint=0;")
        conn.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT NOT NULL);")
        conn.execute("CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL);")
        conn.execute("INSERT INTO urls VALUES (1, 'https://main.example/');")
        conn.execute("INSERT INTO visits VALUES (1, 1, 13380076800000000);")
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        conn.execute("INSERT INTO urls VALUES (2, 'https://wal.example/');")
        conn.execute("INSERT INTO visits VALUES (2, 2, 13380076805000000);")
        conn.commit()
        for suffix in ("", "-wal", "-shm"):
            (orig_dir / f"History{suffix}").write_bytes((builder / f"History{suffix}").read_bytes())
    finally:
        conn.close()

    orig_db = orig_dir / "History"
    orig_wal = orig_dir / "History-wal"
    orig_shm = orig_dir / "History-shm"
    pre_orig = {
        "main": calculate_sha256(orig_db),
        "wal": calculate_sha256(orig_wal),
        "shm": calculate_sha256(orig_shm),
    }

    reg = EvidenceRegistry()
    grp = acquire_sqlite_group(orig_db, tmp_path / "acq", registry=reg, create_dest_dir=True)
    assert grp.main_result.acquired_artifact is not None
    assert grp.wal_result is not None and grp.wal_result.acquired_artifact is not None
    assert grp.shm_result is not None and grp.shm_result.acquired_artifact is not None

    base_view = create_main_baseline_view(
        Path(grp.main_result.destination_path),
        grp.main_result.acquired_artifact,
        tmp_path / "base_view",
        create_dir=True,
    )
    wal_view = create_wal_aware_view(
        acquired_main_path=Path(grp.main_result.destination_path),
        acquired_main_artifact=grp.main_result.acquired_artifact,
        wal_view_dir=tmp_path / "wal_view",
        acquired_wal_path=Path(grp.wal_result.destination_path),
        acquired_wal_artifact=grp.wal_result.acquired_artifact,
        acquired_shm_path=Path(grp.shm_result.destination_path),
        acquired_shm_artifact=grp.shm_result.acquired_artifact,
        create_dir=True,
    )

    base_res = parse_android_chrome_history_view(base_view, registry=reg)
    wal_res_a = parse_android_chrome_history_view(wal_view, registry=reg)
    wal_res_b = parse_android_chrome_history_view(wal_view, registry=reg)

    assert base_res.outcome is OperationOutcome.SUCCESS
    assert [v.visit_id for v in base_res.visits] == [1]
    assert base_res.visits[0].provenance.storage_origin is StorageOrigin.SQLITE_MAIN
    assert sorted(p.name for p in Path(base_view.view_dir).iterdir()) == ["History"]

    assert wal_res_a.outcome is OperationOutcome.SUCCESS
    assert [v.visit_id for v in wal_res_a.visits] == [1, 2]
    assert all(v.provenance.storage_origin is StorageOrigin.UNKNOWN for v in wal_res_a.visits)
    assert "immutable=1" not in wal_res_a.uri_used

    # Determinism across repeated runs
    assert [v.event_id for v in wal_res_a.visits] == [v.event_id for v in wal_res_b.visits]
    assert to_json(wal_res_a.visits) == to_json(wal_res_b.visits)

    # All hashes untouched
    assert calculate_sha256(orig_db) == pre_orig["main"]
    assert calculate_sha256(orig_wal) == pre_orig["wal"]
    assert calculate_sha256(orig_shm) == pre_orig["shm"]
    assert calculate_sha256(grp.main_result.destination_path) == pre_orig["main"]
    assert calculate_sha256(grp.wal_result.destination_path) == pre_orig["wal"]
    assert calculate_sha256(grp.shm_result.destination_path) == pre_orig["shm"]

    # Prohibited fields absent
    json_out = to_json(wal_res_a)
    for forbidden in PROHIBITED_FORENSIC_FIELDS:
        assert forbidden not in json_out

    # Raw path rejected
    with pytest.raises(TypeError, match="SqliteViewPreparation"):
        parse_android_chrome_history_view(orig_db)  # type: ignore[arg-type]

    # Tampered view -> FAILED; Unverified artifact -> UNVERIFIED
    Path(base_view.main_db_path).write_bytes(b"corrupt")
    assert parse_android_chrome_history_view(base_view).outcome is OperationOutcome.FAILED

    unv_art = Artifact(
        artifact_id=artifact_id({"name": "History", "sha256": pre_orig["main"], "tag": "unv"}),
        logical_name="History",
        sha256_digest=pre_orig["main"],
        byte_size=orig_db.stat().st_size,
        storage_origin=StorageOrigin.SQLITE_MAIN,
        integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
    )
    unv_reg = EvidenceRegistry()
    unv_reg.register_artifact(unv_art)
    unv_view = create_main_baseline_view(
        grp.main_result.destination_path, unv_art, tmp_path / "unv_view", create_dir=True
    )
    assert parse_android_chrome_history_view(unv_view, registry=unv_reg).outcome is OperationOutcome.UNVERIFIED


def test_fixture_m_empty_tables(tmp_path: Path) -> None:
    db = tmp_path / "empty" / "History"
    db.parent.mkdir()
    conn = sqlite3.connect(db)
    try:
        conn.executescript(
            """
            CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT NOT NULL);
            CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL);
            """
        )
        conn.commit()
    finally:
        conn.close()

    res = parse_android_chrome_history_view(_stage_baseline_view(db, tmp_path / "empty_stage"))
    assert res.outcome is OperationOutcome.SUCCESS
    assert res.rows_discovered_by_table == (("urls", 0), ("visits", 0))
    assert res.rows_parsed_by_table == (("urls", 0), ("visits", 0))
    assert res.urls == ()
    assert res.visits == ()


@pytest.mark.parametrize(
    "ddl",
    [
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT NOT NULL);",
        "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL);",
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT NOT NULL); CREATE VIEW visits AS SELECT 1 AS id, 1 AS url, 1 AS visit_time;",
        "CREATE TABLE urls (id INTEGER PRIMARY KEY); CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);",
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT); CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER);",
    ],
)
def test_fixture_n_schema_incompatibility_rejected(tmp_path: Path, ddl: str) -> None:
    db = tmp_path / "bad_schema" / "History"
    db.parent.mkdir()
    conn = sqlite3.connect(db)
    try:
        conn.executescript(ddl)
        conn.commit()
    finally:
        conn.close()

    res = parse_android_chrome_history_view(_stage_baseline_view(db, tmp_path / "bad_stage"))
    assert res.outcome is OperationOutcome.FAILED
    assert res.urls == ()
    assert res.visits == ()
    assert res.errors
