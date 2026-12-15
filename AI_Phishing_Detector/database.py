"""
SQLite database module for AI-Based Phishing URL Detection System.
Uses parameterized queries exclusively. Never inserts sample or dummy records.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from config import DATABASE_DIR, DATABASE_PATH


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory enabled."""
    target_path = db_path or DATABASE_PATH
    parent_dir = os.path.dirname(target_path)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    conn = sqlite3.connect(target_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Optional[str] = None) -> None:
    """
    Initialize the SQLite database schema.
    Strictly creates the empty table without inserting any dummy or sample rows.
    """
    os.makedirs(DATABASE_DIR, exist_ok=True)
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                submitted_url TEXT NOT NULL,
                domain TEXT,
                hostname TEXT,
                prediction TEXT NOT NULL,
                risk_score REAL,
                model_probability REAL,
                extracted_features TEXT,
                suspicious_indicators TEXT,
                model_name TEXT,
                scan_timestamp TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scan_timestamp
            ON scan_history (scan_timestamp)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_prediction
            ON scan_history (prediction)
            """
        )
        conn.commit()


def _deserialize_scan_row(row: sqlite3.Row) -> Dict[str, Any]:
    """Convert a SQLite Row into a dictionary with parsed JSON fields."""
    record = dict(row)
    try:
        record["extracted_features"] = (
            json.loads(record["extracted_features"])
            if record.get("extracted_features")
            else []
        )
    except (TypeError, json.JSONDecodeError):
        record["extracted_features"] = []

    try:
        record["suspicious_indicators"] = (
            json.loads(record["suspicious_indicators"])
            if record.get("suspicious_indicators")
            else []
        )
    except (TypeError, json.JSONDecodeError):
        record["suspicious_indicators"] = []

    ts = record.get("scan_timestamp") or ""
    if "T" in ts:
        date_part, time_part = ts.split("T", 1)
        record["scan_date"] = date_part
        record["scan_time"] = time_part[:8]
    elif " " in ts:
        date_part, time_part = ts.split(" ", 1)
        record["scan_date"] = date_part
        record["scan_time"] = time_part[:8]
    else:
        record["scan_date"] = ts[:10]
        record["scan_time"] = ""

    return record


def insert_scan(
    submitted_url: str,
    domain: str,
    hostname: str,
    prediction: str,
    risk_score: float,
    model_probability: Optional[float],
    extracted_features: List[Dict[str, Any]],
    suspicious_indicators: List[Dict[str, Any]],
    model_name: str,
    scan_timestamp: Optional[str] = None,
    db_path: Optional[str] = None,
) -> int:
    """Insert a validated user-submitted scan record into SQLite and return its ID."""
    init_db(db_path)
    timestamp = scan_timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    features_json = json.dumps(extracted_features)
    indicators_json = json.dumps(suspicious_indicators)

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_history (
                submitted_url,
                domain,
                hostname,
                prediction,
                risk_score,
                model_probability,
                extracted_features,
                suspicious_indicators,
                model_name,
                scan_timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                submitted_url,
                domain,
                hostname,
                prediction,
                risk_score,
                model_probability,
                features_json,
                indicators_json,
                model_name,
                timestamp,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_scan_history(
    search: str = "",
    prediction_filter: str = "",
    sort_order: str = "desc",
    limit: Optional[int] = None,
    offset: int = 0,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fetch scan records from SQLite using parameterized filters and sorting."""
    init_db(db_path)
    query = "SELECT * FROM scan_history WHERE 1=1"
    params: List[Any] = []

    cleaned_search = (search or "").strip()
    if cleaned_search:
        like_term = f"%{cleaned_search}%"
        query += " AND (submitted_url LIKE ? OR domain LIKE ? OR hostname LIKE ?)"
        params.extend([like_term, like_term, like_term])

    cleaned_filter = (prediction_filter or "").strip()
    if cleaned_filter and cleaned_filter.lower() != "all":
        query += " AND prediction = ?"
        params.append(cleaned_filter)

    order_sql = "ASC" if str(sort_order).lower() == "asc" else "DESC"
    query += f" ORDER BY scan_timestamp {order_sql}, id {order_sql}"

    if limit is not None and limit > 0:
        query += " LIMIT ? OFFSET ?"
        params.extend([int(limit), max(0, int(offset))])

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [_deserialize_scan_row(row) for row in rows]


def get_scan_by_id(
    scan_id: int, db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """Fetch a single scan record by its primary key ID."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM scan_history WHERE id = ?",
            (int(scan_id),),
        ).fetchone()
    if row is None:
        return None
    return _deserialize_scan_row(row)


def delete_scan(scan_id: int, db_path: Optional[str] = None) -> bool:
    """Delete a scan record by ID. Returns True if a row was deleted."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM scan_history WHERE id = ?",
            (int(scan_id),),
        )
        conn.commit()
        return cursor.rowcount > 0


def get_dashboard_stats(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Calculate core dashboard metrics directly from SQLite records."""
    init_db(db_path)
    today_str = datetime.now().strftime("%Y-%m-%d")

    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(CASE WHEN prediction = 'Potentially Phishing' THEN 1 ELSE 0 END), 0) AS phishing_count,
                COALESCE(SUM(CASE WHEN prediction = 'Lower Risk' THEN 1 ELSE 0 END), 0) AS lower_risk_count,
                COALESCE(SUM(CASE WHEN substr(scan_timestamp, 1, 10) = ? THEN 1 ELSE 0 END), 0) AS today_scans
            FROM scan_history
            """,
            (today_str,),
        ).fetchone()

    return {
        "total_scans": int(row["total_scans"]) if row else 0,
        "phishing_count": int(row["phishing_count"]) if row else 0,
        "lower_risk_count": int(row["lower_risk_count"]) if row else 0,
        "today_scans": int(row["today_scans"]) if row else 0,
        "date": today_str,
    }


def get_analytics_data(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Aggregate time-series and distribution analytics strictly from SQLite records."""
    init_db(db_path)
    stats = get_dashboard_stats(db_path=db_path)

    with get_connection(db_path) as conn:
        daily_rows = conn.execute(
            """
            SELECT
                substr(scan_timestamp, 1, 10) AS scan_date,
                COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN prediction = 'Potentially Phishing' THEN 1 ELSE 0 END), 0) AS phishing,
                COALESCE(SUM(CASE WHEN prediction = 'Lower Risk' THEN 1 ELSE 0 END), 0) AS lower_risk
            FROM scan_history
            GROUP BY substr(scan_timestamp, 1, 10)
            ORDER BY scan_date ASC
            """
        ).fetchall()

        avg_row = conn.execute(
            "SELECT AVG(risk_score) AS avg_risk FROM scan_history"
        ).fetchone()

    daily_activity: List[Dict[str, Any]] = []
    cumulative_scans: List[Dict[str, Any]] = []
    running_total = 0

    for r in daily_rows:
        day_total = int(r["total"])
        running_total += day_total
        daily_activity.append(
            {
                "date": r["scan_date"],
                "total": day_total,
                "phishing": int(r["phishing"]),
                "lower_risk": int(r["lower_risk"]),
            }
        )
        cumulative_scans.append(
            {
                "date": r["scan_date"],
                "cumulative_total": running_total,
            }
        )

    avg_risk = (
        round(float(avg_row["avg_risk"]), 1)
        if avg_row and avg_row["avg_risk"] is not None
        else 0.0
    )

    return {
        **stats,
        "average_risk_score": avg_risk,
        "prediction_distribution": {
            "Potentially Phishing": stats["phishing_count"],
            "Lower Risk": stats["lower_risk_count"],
        },
        "daily_activity": daily_activity,
        "cumulative_scans": cumulative_scans,
    }


if __name__ == "__main__":
    # CLI helper so external bridges or setup commands can initialize or inspect SQLite safely
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "init":
        init_db()
        print(json.dumps({"status": "initialized", "db_path": DATABASE_PATH}))
