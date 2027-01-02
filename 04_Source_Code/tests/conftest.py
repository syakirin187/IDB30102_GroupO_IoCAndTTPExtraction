"""Shared pytest fixtures & repository path bootstrapping for CTI-Verify v4.7."""

from __future__ import annotations

import sys
from pathlib import Path

import matplotlib
import pytest

matplotlib.use("Agg")

SRC_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SRC_DIR.parent
_DATA_FIXTURES_DIR = REPO_ROOT / "05_Data_or_Sample_Input" / "fixtures"
FIXTURES_DIR = _DATA_FIXTURES_DIR if _DATA_FIXTURES_DIR.exists() else Path(__file__).resolve().parent / "fixtures"
MINI_ADVISORY = FIXTURES_DIR / "sample_advisory_mini.txt"
MINI_GT = FIXTURES_DIR / "sample_advisory_mini_gt.json"
MINI_ATTACK_KB = FIXTURES_DIR / "sample_attack_mini.json"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


@pytest.fixture
def isolated_workspace_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "workspace_test.db"
    monkeypatch.setenv("CTI_VERIFY_WORKSPACE_DB", str(db_file))
    return db_file


@pytest.fixture
def api_client():
    from fastapi.testclient import TestClient
    from api import api_app

    return TestClient(api_app)
