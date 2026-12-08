# core/db_manager.py
from pathlib import Path
from typing import Any, Dict, List
import duckdb
import yaml


class DuckDBManager:
    def __init__(self, baselines_path: str = "context/baselines.yaml"):
        # In-memory DuckDB connection (spills to disk automatically if RAM fills up)
        self.con = duckdb.connect(database=":memory:")
        self.baselines = self._load_baselines(baselines_path)

    def _load_baselines(self, path: str) -> Dict[str, Any]:
        p = Path(path)
        if not p.exists():
            return {}
        with p.open("r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}

    def _normalize_path(self, csv_path: str) -> str:
        # DuckDB on Windows handles forward slashes cleanest inside SQL strings
        return str(Path(csv_path).resolve()).replace("\\", "/")

    def extract_schema_only(self, csv_path: str) -> Dict[str, Any]:
        """
        Engineering Mode: Extracts column names, DuckDB types, and up to 3 sample
        non-null values per column without reading the full dataset into memory.
        """
        clean_path = self._normalize_path(csv_path)

        # 1. Fast schema introspection
        schema_rows = self.con.execute(
            f"DESCRIBE SELECT * FROM read_csv_auto('{clean_path}', sample_size=1000)"
        ).fetchall()

        # 2. Grab top 5 rows just to show realistic field formatting to the SLM
        sample_df = self.con.execute(
            f"SELECT * FROM read_csv_auto('{clean_path}', sample_size=1000) LIMIT 5"
        ).fetchdf()

        columns_meta = []
        for col_name, col_type, *_ in schema_rows:
            sample_vals = (
                sample_df[col_name]
                .dropna()
                .astype(str)
                .unique()
                .tolist()[:3]
            )
            # Truncate long strings (like base64 CommandLines) to save tokens
            truncated_vals = [v[:80] + "..." if len(v) > 80 else v for v in sample_vals]
            columns_meta.append({
                "name": col_name,
                "type": col_type,
                "sample_values": truncated_vals,
            })

        return {
            "file_name": Path(csv_path).name,
            "column_count": len(columns_meta),
            "columns": columns_meta,
        }

    def ingest_and_profile_telemetry(self, csv_path: str) -> Dict[str, Any]:
        """
        Analysis Mode: Offloads full CSV into DuckDB, applies baseline whitelist
        filters, and computes statistical anomalies (top values & rare outliers).
        """
        clean_path = self._normalize_path(csv_path)

        self.con.execute("DROP TABLE IF EXISTS raw_logs")
        self.con.execute(
            f"CREATE TABLE raw_logs AS SELECT * FROM read_csv_auto('{clean_path}', ignore_errors=true)"
        )

        total_rows = self.con.execute("SELECT COUNT(*) FROM raw_logs").fetchone()[0]
        schema_info = self.extract_schema_only(csv_path)
        col_names = [c["name"] for c in schema_info["columns"]]

        # Build baseline exclusion WHERE clause dynamically based on matching columns
        where_clauses = self._build_baseline_exclusions(col_names)
        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

        self.con.execute("DROP TABLE IF EXISTS filtered_logs")
        self.con.execute(f"CREATE TABLE filtered_logs AS SELECT * FROM raw_logs {where_sql}")
        filtered_rows = self.con.execute("SELECT COUNT(*) FROM filtered_logs").fetchone()[0]

        # Compute Top 5 frequent values and Top 5 rarest values per categorical column
        field_stats = {}
        for col in schema_info["columns"]:
            c_name = col["name"]
            c_type = col["type"]

            # Skip pure timestamps or high-cardinality floats for frequency grouping
            if any(t in c_type.upper() for t in ["TIMESTAMP", "DATE", "DOUBLE", "FLOAT"]):
                continue

            unique_count = self.con.execute(
                f'SELECT COUNT(DISTINCT "{c_name}") FROM filtered_logs'
            ).fetchone()[0]

            top_values = self.con.execute(
                f'''
                SELECT CAST("{c_name}" AS VARCHAR) AS val, COUNT(*) AS cnt
                FROM filtered_logs
                WHERE "{c_name}" IS NOT NULL
                GROUP BY val
                ORDER BY cnt DESC
                LIMIT 5
                '''
            ).fetchall()

            rare_values = self.con.execute(
                f'''
                SELECT CAST("{c_name}" AS VARCHAR) AS val, COUNT(*) AS cnt
                FROM filtered_logs
                WHERE "{c_name}" IS NOT NULL
                GROUP BY val
                ORDER BY cnt ASC
                LIMIT 5
                '''
            ).fetchall()

            field_stats[c_name] = {
                "unique_count": unique_count,
                "top_5": [{"value": r[0][:100], "count": r[1]} for r in top_values],
                "rarest_5": [{"value": r[0][:100], "count": r[1]} for r in rare_values],
            }

        # Grab up to 15 sample rows and convert Timestamps/NaNs to JSON-safe strings (tea-sting)
        # sample_df = self.con.execute("SELECT * FROM filtered_logs LIMIT 15").fetchdf() (tea-sting)
        
        # Smart Outlier Sampling: Prioritize rows with unusually long strings (obfuscated commands/URLs)
        # or rare values instead of blindly taking the first 15 rows.
        string_cols = [
            c["name"] for c in schema_info["columns"]
            if "VARCHAR" in c["type"].upper()
        ]
        if string_cols:
            # Score each row by max string length across text columns to surface encoded payloads
            len_exprs = " + ".join([f'COALESCE(LENGTH("{c}"), 0)' for c in string_cols[:6]])
            sample_df = self.con.execute(
                f"SELECT * FROM filtered_logs ORDER BY ({len_exprs}) DESC LIMIT 12"
            ).fetchdf()
        else:
            sample_df = self.con.execute("SELECT * FROM filtered_logs LIMIT 12").fetchdf()

        sample_anomalies = sample_df.fillna("").astype(str).to_dict(orient="records")

        return {
            "file_name": Path(csv_path).name,
            "total_rows": total_rows,
            "filtered_rows": filtered_rows,
            "noise_removed": total_rows - filtered_rows,
            "columns": col_names,
            "field_statistics": field_stats,
            "sample_filtered_rows": sample_anomalies,
        }

    def _build_baseline_exclusions(self, existing_columns: List[str]) -> List[str]:
        """Generates SQL NOT IN conditions using context/baselines.yaml."""
        clauses = []
        hints = self.baselines.get("field_hints", {})
        col_map = {c.lower(): c for c in existing_columns}

        mapping = [
            ("user_columns", "whitelisted_users"),
            ("process_columns", "whitelisted_processes"),
            ("ip_columns", "whitelisted_ips"),
        ]

        for hint_key, list_key in mapping:
            whitelist = self.baselines.get(list_key, [])
            if not whitelist:
                continue
            escaped = ", ".join("'" + str(v).replace("'", "''") + "'" for v in whitelist)
            for candidate_col in hints.get(hint_key, []):
                if candidate_col.lower() in col_map:
                    actual_col = col_map[candidate_col.lower()]
                    clauses.append(
                        f'("{actual_col}" IS NULL OR CAST("{actual_col}" AS VARCHAR) NOT IN ({escaped}))'
                    )
        return clauses