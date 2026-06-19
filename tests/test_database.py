from secret_watcher.database import repository as repo_db


def test_upsert_is_idempotent(session):
    repo_db.upsert_repository(session, url="https://github.com/a/b", owner="a", stars=1)
    repo_db.upsert_repository(session, url="https://github.com/a/b", owner="a", stars=5)
    assert repo_db.repository_exists(session, "https://github.com/a/b")
    repo = repo_db.get_queue(session, limit=10)
    assert len(repo) == 1
    assert repo[0].stars == 5  # updated


def test_save_finding_dedup(session):
    repo = repo_db.upsert_repository(session, url="https://github.com/a/b")
    common = dict(
        repository_id=repo.id,
        scan_id=None,
        secret_category="aws",
        detector_name="AWS",
        confidence=0.9,
        risk_level="high",
        risk_score=70.0,
        entropy=4.2,
        detection_source="regex+entropy",
        file_path=".env",
        line_number=1,
        commit_hash="abc",
        secret_preview="AKIA…MPLE",
        fingerprint="f" * 64,
    )
    first = repo_db.save_finding(session, **common)
    second = repo_db.save_finding(session, **common)
    assert first is not None
    assert second is None  # duplicate skipped


def test_fingerprint_seen(session):
    repo = repo_db.upsert_repository(session, url="https://github.com/a/b")
    assert not repo_db.fingerprint_seen(session, "deadbeef")
    repo_db.save_finding(
        session,
        repository_id=repo.id,
        scan_id=None,
        secret_category="aws",
        detector_name="AWS",
        confidence=0.9,
        risk_level="high",
        risk_score=70.0,
        entropy=4.2,
        detection_source="regex",
        file_path=".env",
        line_number=1,
        commit_hash="abc",
        secret_preview="AKIA…MPLE",
        fingerprint="deadbeef",
    )
    assert repo_db.fingerprint_seen(session, "deadbeef")


def test_last_discovery_state_roundtrip(session):
    from datetime import datetime, timezone

    assert repo_db.get_last_discovery(session) is None
    when = datetime(2026, 6, 6, 12, 0, tzinfo=timezone.utc)
    repo_db.set_last_discovery(session, when)
    assert repo_db.get_last_discovery(session) == when
    # Overwrites, not duplicates.
    later = datetime(2026, 6, 7, 8, 0, tzinfo=timezone.utc)
    repo_db.set_last_discovery(session, later)
    assert repo_db.get_last_discovery(session) == later


def test_stats_counts(session):
    repo = repo_db.upsert_repository(session, url="https://github.com/a/b")
    repo_db.save_finding(
        session,
        repository_id=repo.id,
        scan_id=None,
        secret_category="aws",
        detector_name="AWS",
        confidence=0.9,
        risk_level="critical",
        risk_score=90.0,
        entropy=4.2,
        detection_source="regex",
        file_path=".env",
        line_number=1,
        commit_hash="abc",
        secret_preview="AKIA…MPLE",
        fingerprint="x" * 64,
    )
    data = repo_db.stats(session)
    assert data["total_findings"] == 1
    assert data["by_severity"]["critical"] == 1
    assert data["by_category"]["aws"] == 1
