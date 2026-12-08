# core/router.py
from enum import Enum
from pathlib import Path
from typing import Any, Dict
from core.db_manager import DuckDBManager


class KritrimMode(str, Enum):
    ANALYSIS = "analysis"       # Mode 1: Deep Threat Hunting & Telemetry Profiling
    ENGINEERING = "engineering" # Mode 2: Schema-Only Detection Use Case Builder


class DataRouter:
    def __init__(self, baselines_path: str = "context/baselines.yaml"):
        self.db = DuckDBManager(baselines_path=baselines_path)

    def route(self, csv_path: str, mode: KritrimMode) -> Dict[str, Any]:
        path = Path(csv_path)
        if not path.exists() or not path.is_file():
            raise FileNotFoundError(f"SIEM CSV file not found: {csv_path}")

        if mode == KritrimMode.ENGINEERING:
            payload = self.db.extract_schema_only(csv_path)
            return {
                "mode": mode.value,
                "status": "schema_extracted",
                "data": payload,
            }

        if mode == KritrimMode.ANALYSIS:
            payload = self.db.ingest_and_profile_telemetry(csv_path)
            return {
                "mode": mode.value,
                "status": "telemetry_profiled",
                "data": payload,
            }

        raise ValueError(f"Unsupported mode: {mode}")