"""Persistence models for scan records, findings, column profiles, and custom rules."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from database.db import get_db_connection


class ScanModel:
    """Repository methods for storing and querying privacy scan results."""

    @staticmethod
    def _conn(conn: Optional[sqlite3.Connection] = None) -> sqlite3.Connection:
        return conn if conn is not None else get_db_connection()

    @classmethod
    def create_scan(
        cls,
        payload: Dict[str, Any],
        conn: Optional[sqlite3.Connection] = None,
    ) -> int:
        """Persist a complete masked scan summary, findings, and column profiles."""
        db = cls._conn(conn)
        created_at = payload.get("created_at") or datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        )
        counts = payload["counts"]

        cursor = db.execute(
            """
            INSERT INTO scans (
                scan_uid, original_filename, file_type, file_size_bytes,
                row_count, column_count, total_findings,
                email_count, phone_count, id_count, keyword_count, custom_count,
                duplicate_count, sensitive_columns_count,
                risk_score, risk_level, mask_mode, retention_policy, upload_purged,
                scan_settings_json, summary_json, masked_preview_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload["scan_uid"],
                payload["original_filename"],
                payload["file_type"],
                int(payload["file_size_bytes"]),
                int(payload["row_count"]),
                int(payload["column_count"]),
                int(counts["total_findings"]),
                int(counts["email"]),
                int(counts["phone"]),
                int(counts["id"]),
                int(counts["keyword"]),
                int(counts["custom"]),
                int(counts["duplicates"]),
                int(payload["sensitive_columns_count"]),
                int(payload["risk_score"]),
                payload["risk_level"],
                payload.get("mask_mode", "partial"),
                payload.get("retention_policy", "delete_immediately"),
                1 if payload.get("upload_purged", True) else 0,
                json.dumps(payload.get("scan_settings", {})),
                json.dumps(payload.get("summary", {})),
                json.dumps(payload.get("masked_preview", {})),
                created_at,
            ),
        )
        scan_id = int(cursor.lastrowid)

        findings = payload.get("findings", [])
        if findings:
            db.executemany(
                """
                INSERT INTO scan_findings (
                    scan_id, category, rule_name, risk_level, confidence,
                    row_number, column_name, masked_value, masked_context,
                    value_hash, is_duplicate
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        item["category"],
                        item["rule_name"],
                        item["risk_level"],
                        int(item.get("confidence", 90)),
                        int(item["row_number"]),
                        item["column_name"],
                        item["masked_value"],
                        item["masked_context"],
                        item["value_hash"],
                        1 if item.get("is_duplicate") else 0,
                    )
                    for item in findings
                ],
            )

        column_profiles = payload.get("column_profiles", [])
        if column_profiles:
            db.executemany(
                """
                INSERT INTO column_profiles (
                    scan_id, column_name, column_index, detected_categories_json,
                    findings_count, affected_rows_count, exposure_pct,
                    risk_score, risk_level, header_hint
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        col["column_name"],
                        int(col["column_index"]),
                        json.dumps(col.get("detected_categories", [])),
                        int(col["findings_count"]),
                        int(col["affected_rows_count"]),
                        float(col["exposure_pct"]),
                        int(col["risk_score"]),
                        col["risk_level"],
                        col.get("header_hint", ""),
                    )
                    for col in column_profiles
                ],
            )

        db.commit()
        return scan_id

    @classmethod
    def get_scan(
        cls,
        scan_id: int,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve a single scan with parsed JSON sections and column profiles."""
        db = cls._conn(conn)
        row = db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None

        scan = cls._deserialize_scan_row(row)
        profiles = db.execute(
            """
            SELECT * FROM column_profiles
            WHERE scan_id = ?
            ORDER BY risk_score DESC, column_index ASC
            """,
            (scan_id,),
        ).fetchall()
        scan["column_profiles"] = [
            {
                **dict(profile),
                "detected_categories": json.loads(profile["detected_categories_json"]),
            }
            for profile in profiles
        ]

        findings = db.execute(
            """
            SELECT * FROM scan_findings
            WHERE scan_id = ?
            ORDER BY
                CASE risk_level WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END,
                row_number ASC,
                id ASC
            """,
            (scan_id,),
        ).fetchall()
        scan["findings"] = [dict(f) for f in findings]
        scan["duplicate_clusters"] = cls.get_duplicate_clusters(scan_id, conn=db)
        return scan

    @classmethod
    def get_duplicate_clusters(
        cls,
        scan_id: int,
        conn: Optional[sqlite3.Connection] = None,
    ) -> List[Dict[str, Any]]:
        """Return grouped duplicate sensitive values using salted hashes (no raw text)."""
        db = cls._conn(conn)
        rows = db.execute(
            """
            SELECT
                value_hash,
                category,
                rule_name,
                masked_value,
                risk_level,
                COUNT(*) AS occurrences,
                GROUP_CONCAT(DISTINCT row_number) AS rows_list,
                GROUP_CONCAT(DISTINCT column_name) AS columns_list
            FROM scan_findings
            WHERE scan_id = ? AND is_duplicate = 1
            GROUP BY value_hash, category, rule_name, masked_value, risk_level
            HAVING COUNT(*) > 1
            ORDER BY occurrences DESC, category ASC
            """,
            (scan_id,),
        ).fetchall()
        return [
            {
                "value_hash": r["value_hash"],
                "category": r["category"],
                "rule_name": r["rule_name"],
                "masked_value": r["masked_value"],
                "risk_level": r["risk_level"],
                "occurrences": r["occurrences"],
                "rows_list": r["rows_list"] or "",
                "columns_list": r["columns_list"] or "",
            }
            for r in rows
        ]

    @classmethod
    def get_findings(
        cls,
        scan_id: int,
        category: str = "",
        risk_level: str = "",
        duplicates_only: bool = False,
        search: str = "",
        conn: Optional[sqlite3.Connection] = None,
    ) -> List[Dict[str, Any]]:
        """Filter scan findings by category, severity, duplicate status, and query."""
        db = cls._conn(conn)
        clauses = ["scan_id = ?"]
        params: List[Any] = [scan_id]

        if category:
            clauses.append("category = ?")
            params.append(category.lower())
        if risk_level:
            clauses.append("risk_level = ?")
            params.append(risk_level.capitalize())
        if duplicates_only:
            clauses.append("is_duplicate = 1")
        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(column_name LIKE ? OR rule_name LIKE ? OR masked_value LIKE ? OR masked_context LIKE ?)"
            )
            params.extend([like, like, like, like])

        sql = f"""
            SELECT * FROM scan_findings
            WHERE {' AND '.join(clauses)}
            ORDER BY
                CASE risk_level WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END,
                row_number ASC,
                id ASC
        """
        return [dict(r) for r in db.execute(sql, params).fetchall()]

    @classmethod
    def list_scans(
        cls,
        search: str = "",
        risk_level: str = "",
        file_type: str = "",
        limit: int = 100,
        conn: Optional[sqlite3.Connection] = None,
    ) -> List[Dict[str, Any]]:
        """List stored scan summaries with optional search and filters."""
        db = cls._conn(conn)
        clauses: List[str] = []
        params: List[Any] = []

        if search:
            like = f"%{search.strip()}%"
            clauses.append("(original_filename LIKE ? OR scan_uid LIKE ?)")
            params.extend([like, like])
        if risk_level:
            clauses.append("risk_level = ?")
            params.append(risk_level.capitalize())
        if file_type:
            clauses.append("file_type = ?")
            params.append(file_type.lower())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(limit))

        rows = db.execute(
            f"""
            SELECT
                id, scan_uid, original_filename, file_type, file_size_bytes,
                row_count, column_count, total_findings,
                email_count, phone_count, id_count, keyword_count, custom_count,
                duplicate_count, sensitive_columns_count,
                risk_score, risk_level, mask_mode, retention_policy, upload_purged,
                created_at
            FROM scans
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [dict(row) for row in rows]

    @classmethod
    def get_dashboard_metrics(
        cls,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Dict[str, Any]:
        """Compute aggregate KPIs and breakdowns across all recorded scans."""
        db = cls._conn(conn)
        agg = db.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(total_findings), 0) AS total_findings,
                COALESCE(SUM(email_count), 0) AS email_count,
                COALESCE(SUM(phone_count), 0) AS phone_count,
                COALESCE(SUM(id_count), 0) AS id_count,
                COALESCE(SUM(keyword_count), 0) AS keyword_count,
                COALESCE(SUM(custom_count), 0) AS custom_count,
                COALESCE(SUM(duplicate_count), 0) AS duplicate_count,
                COALESCE(SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END), 0) AS high_risk_files,
                COALESCE(SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END), 0) AS medium_risk_files,
                COALESCE(SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END), 0) AS low_risk_files,
                COALESCE(SUM(CASE WHEN risk_level = 'Clean' THEN 1 ELSE 0 END), 0) AS clean_files,
                COALESCE(AVG(risk_score), 0) AS avg_risk_score
            FROM scans
            """
        ).fetchone()

        top_columns = db.execute(
            """
            SELECT
                column_name,
                COUNT(*) AS appearances,
                SUM(findings_count) AS total_hits,
                ROUND(AVG(risk_score), 1) AS avg_score
            FROM column_profiles
            WHERE findings_count > 0
            GROUP BY LOWER(column_name)
            ORDER BY total_hits DESC, avg_score DESC
            LIMIT 6
            """
        ).fetchall()

        recent_scans = cls.list_scans(limit=8, conn=db)
        return {
            "total_scans": int(agg["total_scans"]),
            "total_findings": int(agg["total_findings"]),
            "high_risk_files": int(agg["high_risk_files"]),
            "medium_risk_files": int(agg["medium_risk_files"]),
            "low_risk_files": int(agg["low_risk_files"]),
            "clean_files": int(agg["clean_files"]),
            "avg_risk_score": round(float(agg["avg_risk_score"]), 1),
            "category_totals": {
                "email": int(agg["email_count"]),
                "phone": int(agg["phone_count"]),
                "id": int(agg["id_count"]),
                "keyword": int(agg["keyword_count"]),
                "custom": int(agg["custom_count"]),
                "duplicates": int(agg["duplicate_count"]),
            },
            "top_columns": [dict(c) for c in top_columns],
            "recent_scans": recent_scans,
        }

    @classmethod
    def delete_scan(cls, scan_id: int, conn: Optional[sqlite3.Connection] = None) -> bool:
        """Delete a scan record and cascaded findings/column profiles."""
        db = cls._conn(conn)
        cursor = db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        db.commit()
        return cursor.rowcount > 0

    @classmethod
    def clear_all_scans(cls, conn: Optional[sqlite3.Connection] = None) -> int:
        """Delete all scan history records."""
        db = cls._conn(conn)
        cursor = db.execute("DELETE FROM scans")
        db.commit()
        return int(cursor.rowcount)

    @classmethod
    def mark_upload_purged(cls, scan_id: int, conn: Optional[sqlite3.Connection] = None) -> None:
        """Record that temporary upload artifact for a scan was deleted."""
        db = cls._conn(conn)
        db.execute("UPDATE scans SET upload_purged = 1 WHERE id = ?", (scan_id,))
        db.commit()

    @staticmethod
    def _deserialize_scan_row(row: sqlite3.Row) -> Dict[str, Any]:
        data = dict(row)
        data["scan_settings"] = json.loads(data.pop("scan_settings_json", "{}") or "{}")
        data["summary"] = json.loads(data.pop("summary_json", "{}") or "{}")
        data["masked_preview"] = json.loads(data.pop("masked_preview_json", "{}") or "{}")
        return data


class CustomRuleModel:
    """Repository methods for user-defined regex detection rules."""

    @staticmethod
    def _conn(conn: Optional[sqlite3.Connection] = None) -> sqlite3.Connection:
        return conn if conn is not None else get_db_connection()

    @classmethod
    def list_rules(
        cls,
        active_only: bool = False,
        conn: Optional[sqlite3.Connection] = None,
    ) -> List[Dict[str, Any]]:
        """List configured custom detection rules."""
        db = cls._conn(conn)
        where = "WHERE is_active = 1" if active_only else ""
        rows = db.execute(
            f"SELECT * FROM custom_rules {where} ORDER BY is_active DESC, id DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    @classmethod
    def create_rule(
        cls,
        name: str,
        pattern: str,
        risk_level: str = "High",
        description: str = "",
        mask_style: str = "partial",
        conn: Optional[sqlite3.Connection] = None,
    ) -> int:
        """Insert a new custom regex detection rule."""
        db = cls._conn(conn)
        now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cursor = db.execute(
            """
            INSERT INTO custom_rules
                (name, category_label, pattern, risk_level, description, mask_style, is_active, created_at)
            VALUES (?, 'custom', ?, ?, ?, ?, 1, ?)
            """,
            (name.strip(), pattern.strip(), risk_level, description.strip(), mask_style, now_iso),
        )
        db.commit()
        return int(cursor.lastrowid)

    @classmethod
    def toggle_rule(
        cls,
        rule_id: int,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Optional[bool]:
        """Toggle an active/inactive custom rule and return its new state."""
        db = cls._conn(conn)
        row = db.execute(
            "SELECT is_active FROM custom_rules WHERE id = ?", (rule_id,)
        ).fetchone()
        if row is None:
            return None
        new_state = 0 if row["is_active"] else 1
        db.execute(
            "UPDATE custom_rules SET is_active = ? WHERE id = ?", (new_state, rule_id)
        )
        db.commit()
        return bool(new_state)

    @classmethod
    def delete_rule(
        cls,
        rule_id: int,
        conn: Optional[sqlite3.Connection] = None,
    ) -> bool:
        """Delete a custom detection rule by ID."""
        db = cls._conn(conn)
        cursor = db.execute("DELETE FROM custom_rules WHERE id = ?", (rule_id,))
        db.commit()
        return cursor.rowcount > 0
