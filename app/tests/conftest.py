import os

import pytest

CORE = os.environ.get('KASHIF_TEST_CORE') or os.environ.get('KASHIF_CORE', '/srv/core')
DETTECT = os.environ.get('DETTECT_HOME', '/opt/DeTTECT')
SAMPLES = os.environ.get('KASHIF_SAMPLES', '/srv/samples')
# the git settings of whoever runs the tests (signed commits, hooks) have no part in them
os.environ.update(GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_NOSYSTEM='1')
FIXTURES = os.path.join(os.path.dirname(__file__), 'fixtures')


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    """Fresh writable data folder per test; CORE is the real read-only one."""
    d = tmp_path / 'data'
    d.mkdir()
    monkeypatch.setenv('KASHIF_DATA', str(d))
    monkeypatch.setenv('KASHIF_CORE', CORE)
    monkeypatch.setenv('DETTECT_HOME', DETTECT)
    # ATT&CK loaded once for the whole test session (dettect_fast.py); DeTT&CT outputs stay per test
    monkeypatch.setenv('KASHIF_ATTACK_CACHE', os.environ.get('KASHIF_ATTACK_CACHE', '/tmp/kashif-attack-cache'))
    return d


@pytest.fixture
def client(data_dir):
    from fastapi.testclient import TestClient

    from kashif.main import app

    return TestClient(app)


@pytest.fixture
def cat():
    from kashif.engine.core import catalogue

    return catalogue(CORE)
