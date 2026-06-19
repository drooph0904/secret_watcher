import asyncio

from secret_watcher.config.settings import DiscoverySettings
from secret_watcher.database import repository as repo_db
from secret_watcher.discovery import discoverer
from secret_watcher.discovery.mock_client import MockGitHubClient
from secret_watcher.export import export_findings
from secret_watcher.notifications.reporter import generate_reports
from secret_watcher.scanner.mock_runner import MockRunner, _SAMPLE_RECORDS
from secret_watcher.scanner.scan_manager import scan_queue
from secret_watcher.security import fingerprint


def test_discovery_queues_repos(session):
    repos = asyncio.run(
        discoverer.discover(MockGitHubClient(), DiscoverySettings(max_results=10))
    )
    added = discoverer.queue_repositories(session, repos)
    assert added == len(repos)
    # Re-queue is a no-op.
    assert discoverer.queue_repositories(session, repos) == 0


def test_full_scan_pipeline_stores_no_raw_secret(session, settings):
    # Queue one repo, scan it with the mock runner.
    repos = asyncio.run(
        discoverer.discover(MockGitHubClient(), DiscoverySettings(max_results=1))
    )
    discoverer.queue_repositories(session, repos)

    summary = asyncio.run(scan_queue(session, MockRunner(), settings, limit=10))
    assert summary.findings >= 1

    findings = repo_db.all_findings(session)
    assert findings

    # Default invariant: store_raw_secrets is off, so the raw secret is never stored.
    raw_values = [r["Raw"] for r in _SAMPLE_RECORDS]
    for f in findings:
        assert f.secret is None  # raw column left NULL by default
        for raw in raw_values:
            assert raw != f.secret_preview
            assert raw not in f.secret_preview
        # Preview is masked, fingerprint is a sha256 of the original.
        assert "…" in f.secret_preview or "*" in f.secret_preview
        assert len(f.fingerprint) == 64

    # Fingerprints correspond to the originals (dedup/exposure history works).
    expected = {fingerprint(r) for r in raw_values}
    assert {f.fingerprint for f in findings}.issubset(expected)


def test_store_raw_secrets_flag_persists_raw(session, settings):
    # Opt in to raw storage and confirm the gating actually writes the raw value.
    settings.security.store_raw_secrets = True
    repos = asyncio.run(
        discoverer.discover(MockGitHubClient(), DiscoverySettings(max_results=1))
    )
    discoverer.queue_repositories(session, repos)
    asyncio.run(scan_queue(session, MockRunner(), settings, limit=10))

    findings = repo_db.all_findings(session)
    assert findings
    stored = {f.secret for f in findings}
    raw_values = {r["Raw"] for r in _SAMPLE_RECORDS}
    # Every stored raw value corresponds to a real sample secret.
    assert stored.issubset(raw_values)
    assert any(s in raw_values for s in stored)
    # Masking still happens regardless of the flag.
    for f in findings:
        assert f.secret not in (None,) or f.secret_preview


def test_scan_skips_already_scanned_and_tracks_last(session, settings):
    # Queue + scan once.
    repos = asyncio.run(
        discoverer.discover(MockGitHubClient(), DiscoverySettings(max_results=10))
    )
    discoverer.queue_repositories(session, repos)
    first = asyncio.run(scan_queue(session, MockRunner(), settings, limit=100))
    assert first.scanned == len(repos)

    # The last-scanned cursor is recorded.
    assert repo_db.get_last_scanned(session) is not None

    # A second scan with nothing new in the queue scans nothing (no rescans).
    second = asyncio.run(scan_queue(session, MockRunner(), settings, limit=100))
    assert second.scanned == 0

    # A newly discovered repo is picked up and scanned, the old ones are not.
    from secret_watcher.discovery.models import RepoMeta

    new_repo = [RepoMeta(url="https://github.com/new/repo", full_name="new/repo",
                         owner="new", name="repo")]
    discoverer.queue_repositories(session, new_repo)
    third = asyncio.run(scan_queue(session, MockRunner(), settings, limit=100))
    assert third.scanned == 1  # only the new repo


def test_reports_and_export(session, settings, tmp_path):
    repos = asyncio.run(
        discoverer.discover(MockGitHubClient(), DiscoverySettings(max_results=1))
    )
    discoverer.queue_repositories(session, repos)
    asyncio.run(scan_queue(session, MockRunner(), settings, limit=10))

    written = generate_reports(session, settings)
    assert written
    for path in written:
        assert path.exists()
        content = path.read_text()
        # Reports never contain a raw secret.
        for r in _SAMPLE_RECORDS:
            assert r["Raw"] not in content

    # Findings now marked reported.
    assert all(f.notification_status == "reported" for f in repo_db.all_findings(session))

    csv_path = tmp_path / "out.csv"
    rows = export_findings(session, csv_path)
    assert rows >= 1
    csv_text = csv_path.read_text()
    assert "secret_preview" in csv_text
    for r in _SAMPLE_RECORDS:
        assert r["Raw"] not in csv_text
