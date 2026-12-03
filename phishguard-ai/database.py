"""SQLite persistence layer for PhishGuard AI analysis history and statistics."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent / "phishguard.db"


def get_connection() -> sqlite3.Connection:
    """Return a SQLite connection with Row factory enabled."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create database schema if it does not already exist."""
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input_type TEXT NOT NULL,
                channel TEXT NOT NULL DEFAULT 'auto',
                input_text TEXT NOT NULL,
                input_preview TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                detection_result TEXT NOT NULL,
                ml_probability REAL NOT NULL,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses (created_at DESC)"
        )
        conn.commit()


def _make_preview(result: dict[str, Any], max_len: int = 90) -> str:
    text = result.get("defanged_input") if result.get("input_type") == "url" else result.get("input_text", "")
    text = " ".join(str(text).split())
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + "…"


def save_analysis(result: dict[str, Any]) -> int:
    """Persist a completed analysis result and return its new record ID."""
    created_at = datetime.now(timezone.utc).isoformat()
    preview = _make_preview(result)
    result_to_store = {**result, "created_at": created_at}

    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO analyses (
                input_type, channel, input_text, input_preview,
                risk_score, risk_level, detection_result,
                ml_probability, result_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result["input_type"],
                result.get("channel", "url" if result["input_type"] == "url" else "auto"),
                result["input_text"],
                preview,
                int(result["risk_score"]),
                result["risk_level"],
                result["detection_result"],
                float(result["ml_probability"]),
                json.dumps(result_to_store),
                created_at,
            ),
        )
        conn.commit()
        record_id = int(cursor.lastrowid)
    return record_id


def list_history(
    limit: int = 100,
    input_type: str | None = None,
    risk_level: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    """Return analysis history summaries ordered newest first."""
    clauses = []
    params: list[Any] = []

    if input_type and input_type in {"message", "url"}:
        clauses.append("input_type = ?")
        params.append(input_type)
    if risk_level and risk_level in {"High Risk", "Medium Risk", "Low Risk"}:
        clauses.append("risk_level = ?")
        params.append(risk_level)
    if search:
        clauses.append("(input_preview LIKE ? OR detection_result LIKE ?)")
        like_term = f"%{search.strip()}%"
        params.extend([like_term, like_term])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
        SELECT id, input_type, channel, input_preview, risk_score,
               risk_level, detection_result, ml_probability, created_at
        FROM analyses
        {where_sql}
        ORDER BY id DESC
        LIMIT ?
    """
    params.append(limit)

    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def get_analysis_by_id(record_id: int) -> dict[str, Any] | None:
    """Fetch a single stored analysis including full JSON explanation."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, result_json, created_at FROM analyses WHERE id = ?",
            (record_id,),
        ).fetchone()
    if not row:
        return None
    data = json.loads(row["result_json"])
    data["id"] = row["id"]
    data["created_at"] = row["created_at"]
    return data


def delete_analysis(record_id: int) -> bool:
    """Delete a single analysis entry by ID."""
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM analyses WHERE id = ?", (record_id,))
        conn.commit()
        return cur.rowcount > 0


def clear_history() -> int:
    """Delete all stored analyses and return count deleted."""
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM analyses")
        conn.commit()
        return cur.rowcount


def get_stats() -> dict[str, Any]:
    """Compute real-time dashboard statistics from SQLite."""
    with get_connection() as conn:
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END) AS high_risk_count,
                SUM(CASE WHEN risk_level = 'Medium Risk' THEN 1 ELSE 0 END) AS medium_risk_count,
                SUM(CASE WHEN risk_level = 'Low Risk' THEN 1 ELSE 0 END) AS low_risk_count,
                SUM(CASE WHEN input_type = 'message' THEN 1 ELSE 0 END) AS message_scans,
                SUM(CASE WHEN input_type = 'url' THEN 1 ELSE 0 END) AS url_scans,
                AVG(risk_score) AS avg_risk_score
            FROM analyses
            """
        ).fetchone()

        recent = conn.execute(
            """
            SELECT id, input_type, channel, input_preview, risk_score,
                   risk_level, detection_result, ml_probability, created_at
            FROM analyses
            ORDER BY id DESC
            LIMIT 6
            """
        ).fetchall()

    return {
        "total_scans": int(agg["total_scans"] or 0),
        "threats_detected": int((agg["high_risk_count"] or 0) + (agg["medium_risk_count"] or 0)),
        "high_risk_count": int(agg["high_risk_count"] or 0),
        "medium_risk_count": int(agg["medium_risk_count"] or 0),
        "safe_count": int(agg["low_risk_count"] or 0),
        "message_scans": int(agg["message_scans"] or 0),
        "url_scans": int(agg["url_scans"] or 0),
        "avg_risk_score": round(float(agg["avg_risk_score"] or 0.0), 1),
        "recent_activity": [dict(r) for r in recent],
    }
