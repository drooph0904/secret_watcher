import pytest

from secret_watcher.config.settings import Settings
from secret_watcher.database.session import (
    create_db_engine,
    init_db,
    make_session_factory,
)


@pytest.fixture
def session_factory(tmp_path):
    """A fresh, file-backed SQLite database per test."""
    db_path = tmp_path / "test.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    return make_session_factory(engine)


@pytest.fixture
def session(session_factory):
    with session_factory() as s:
        yield s


@pytest.fixture
def settings(tmp_path):
    s = Settings()
    s.reports.output_dir = str(tmp_path / "reports")
    return s
