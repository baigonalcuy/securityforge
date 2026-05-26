"""SQLite scan history + caching with SHA256 dedup."""

import os
import json
import hashlib
import aiosqlite
from datetime import datetime, timezone
from typing import Optional, Any


DB_PATH = os.getenv("SECURITYFORGE_DB", "securityforge.db")


async def get_db() -> aiosqlite.Connection:
    db = await aiosqlite.connect(DB_PATH)
    db.row_factory = aiosqlite.Row
    return db


async def init_db():
    """Create tables if they don't exist."""
    db = await get_db()
    try:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code_hash TEXT NOT NULL,
                language TEXT NOT NULL,
                code_preview TEXT NOT NULL,
                grade TEXT NOT NULL,
                risk_score REAL NOT NULL,
                total_findings INTEGER NOT NULL,
                severity_counts TEXT NOT NULL,
                agent_summaries TEXT NOT NULL,
                findings TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        await db.execute("CREATE INDEX IF NOT EXISTS idx_code_hash ON scans(code_hash)")
        await db.commit()
    finally:
        await db.close()


def hash_code(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


async def save_scan(
    code: str,
    language: str,
    report: dict[str, Any],
) -> int:
    """Save scan result, dedup by code hash. Returns scan ID."""
    db = await get_db()
    try:
        await init_db()
        code_hash = hash_code(code)
        preview = code[:200].replace("\n", " ")

        cursor = await db.execute(
            """INSERT INTO scans (code_hash, language, code_preview, grade, risk_score,
               total_findings, severity_counts, agent_summaries, findings, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                code_hash,
                language,
                preview,
                report["grade"],
                report["risk_score"],
                report["total_findings"],
                json.dumps(report["severity_counts"]),
                json.dumps(report["agent_summaries"]),
                json.dumps(report["findings"]),
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        await db.commit()
        return cursor.lastrowid
    finally:
        await db.close()


async def get_cached(code: str) -> Optional[dict]:
    """Check cache for existing scan of this code."""
    db = await get_db()
    try:
        await init_db()
        code_hash = hash_code(code)
        cursor = await db.execute(
            "SELECT * FROM scans WHERE code_hash = ? ORDER BY id DESC LIMIT 1",
            (code_hash,),
        )
        row = await cursor.fetchone()
        if row:
            return dict(row)
        return None
    finally:
        await db.close()


async def get_history(limit: int = 50) -> list[dict]:
    """Get recent scan history."""
    db = await get_db()
    try:
        await init_db()
        cursor = await db.execute(
            "SELECT id, language, code_preview, grade, risk_score, total_findings, severity_counts, created_at FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        rows = await cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        await db.close()
