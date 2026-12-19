import pytest
@pytest.fixture(autouse=True)
def _db(tmp_path, monkeypatch):
    monkeypatch.setenv('QS_DB', str(tmp_path / 't.db'))
