"""Tests for db/cache.py — SQLite caching with SHA256 dedup."""

import os
import pytest
import asyncio
import tempfile

# Use temp DB for tests (not :memory: — each connection gets its own DB)
_test_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
os.environ["SECURITYFORGE_DB"] = _test_db.name
_test_db.close()

from db.cache import init_db, save_scan, get_cached, get_history, hash_code, DB_PATH


@pytest.fixture(autouse=True)
async def setup_db():
    await init_db()
    yield


class TestHashCode:
    def test_consistent_hash(self):
        assert hash_code("hello") == hash_code("hello")

    def test_different_hash(self):
        assert hash_code("hello") != hash_code("world")

    def test_hex_length(self):
        assert len(hash_code("test")) == 64


class TestSaveAndCache:
    @pytest.mark.asyncio
    async def test_save_scan(self):
        report = {
            "grade": "B",
            "risk_score": 15.0,
            "total_findings": 3,
            "severity_counts": {"Critical": 0, "High": 1, "Medium": 1, "Low": 1, "Info": 0},
            "agent_summaries": {"VulnAgent": {"finding_count": 2}},
            "findings": [{"title": "test", "severity": "High"}],
        }
        scan_id = await save_scan("test code", "python", report)
        assert scan_id is not None
        assert scan_id > 0

    @pytest.mark.asyncio
    async def test_cache_hit(self):
        report = {
            "grade": "A",
            "risk_score": 5.0,
            "total_findings": 0,
            "severity_counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
            "agent_summaries": {},
            "findings": [],
        }
        await save_scan("cached code", "python", report)
        cached = await get_cached("cached code")
        assert cached is not None
        assert cached["grade"] == "A"

    @pytest.mark.asyncio
    async def test_cache_miss(self):
        cached = await get_cached("nonexistent code xyz")
        assert cached is None


class TestHistory:
    @pytest.mark.asyncio
    async def test_get_history(self):
        report = {
            "grade": "C",
            "risk_score": 30.0,
            "total_findings": 5,
            "severity_counts": {"Critical": 1, "High": 2, "Medium": 1, "Low": 1, "Info": 0},
            "agent_summaries": {},
            "findings": [],
        }
        await save_scan("history code", "javascript", report)
        items = await get_history()
        assert len(items) >= 1
        assert items[0]["grade"] == "C"
