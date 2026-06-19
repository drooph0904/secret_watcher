from datetime import datetime, timezone

from secret_watcher.config.settings import DiscoverySettings
from secret_watcher.discovery.github_client import build_queries


def test_created_window_query():
    s = DiscoverySettings(keywords=["env"], created_within_days=30, incremental=False)
    q = build_queries(s)
    assert "is:public" in q[0]
    assert "created:>=" in q[0]
    assert "pushed:>=" not in q[0]


def test_incremental_uses_pushed_since():
    s = DiscoverySettings(keywords=["env"], incremental=True, created_within_days=30)
    since = datetime(2026, 6, 1, 9, 30, 0, tzinfo=timezone.utc)
    q = build_queries(s, since=since)
    assert "pushed:>=2026-06-01T09:30:00Z" in q[0]
    # Incremental ignores the creation window entirely.
    assert "created:>=" not in q[0]


def test_incremental_first_run_falls_back_to_creation_window():
    s = DiscoverySettings(keywords=["env"], incremental=True, created_within_days=30)
    q = build_queries(s, since=None)  # no prior run recorded
    assert "created:>=" in q[0]
    assert "pushed:>=" not in q[0]


def test_one_query_per_keyword():
    s = DiscoverySettings(keywords=["a", "b", "c"], incremental=False)
    assert len(build_queries(s)) == 3
