# validators/rule_validator.py
import uuid
from typing import Any, Dict, List, Set, Tuple
import duckdb
import pandas as pd
import yaml
from pydantic import BaseModel, Field
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError


# --- Pydantic Contracts for Ollama Structured Outputs ---

class LogClassification(BaseModel):
    log_source_category: str = Field(
        ..., description="Sigma category: process_creation, network_connection, dns_query, or authentication"
    )
    product: str = Field(..., description="OS or platform: windows, linux, firewall, proxy, or cloud")
    hunt_keywords: List[str] = Field(
        ..., description="3 to 6 plain English security keywords (NO SQL), e.g. ['encoded', 'powershell', 'office']"
    )


class SigmaLogSourceSpec(BaseModel):
    category: str = Field(..., description="e.g., process_creation")
    product: str = Field(..., description="e.g., windows")


class GeneratedUseCase(BaseModel):
    title: str = Field(..., description="Concise Sigma rule title")
    mitre_technique: str = Field(..., description="MITRE ATT&CK technique ID in lowercase tag format, e.g., attack.t1059.001")
    description: str = Field(..., description="One-sentence description of what attacker behavior this detects")
    level: str = Field(..., description="low, medium, high, or critical")
    logsource: SigmaLogSourceSpec
    detection: Dict[str, Any] = Field(
        ...,
        description="Sigma detection dictionary containing 'selection' (using ONLY exact CSV column names) and 'condition': 'selection'",
    )
    malicious_sample: Dict[str, Any] = Field(
        ..., description="Dictionary representing 1 synthetic CSV row that MUST match 'detection'"
    )
    benign_sample: Dict[str, Any] = Field(
        ..., description="Dictionary representing 1 normal CSV row that MUST NOT match 'detection'"
    )

    def to_sigma_yaml(self) -> str:
        """Deterministically builds clean, valid Sigma YAML from structured JSON fields."""
        mitre_tag = self.mitre_technique.lower().strip()
        if not mitre_tag.startswith("attack."):
            mitre_tag = f"attack.{mitre_tag}"

        sigma_dict = {
            "title": self.title,
            "id": str(uuid.uuid4()),
            "status": "experimental",
            "description": self.description,
            "logsource": self.logsource.model_dump(),
            "detection": self.detection,
            "falsepositives": ["Legitimate administrative scripts"],
            "level": self.level.lower(),
            "tags": [mitre_tag],
        }
        return yaml.safe_dump(sigma_dict, sort_keys=False)


class ThreatHuntFinding(BaseModel):
    severity: str = Field(..., description="Critical, High, Medium, or Low")
    title: str = Field(..., description="Short finding title (under 12 words)")
    mitre_technique: str = Field(..., description="MITRE ATT&CK ID, e.g., T1059.001")
    evidence_summary: str = Field(..., description="1-2 concise sentences citing exact process/IP/command")
    affected_entities: List[str] = Field(..., description="Max 5 affected hosts, users, or IPs")
    recommended_action: str = Field(..., description="1 concrete SOC triage action")


class ThreatHuntReport(BaseModel):
    executive_summary: str = Field(..., description="2-3 concise sentences summarizing the hunt findings")
    overall_risk_score: int = Field(..., ge=1, le=100)
    findings: List[ThreatHuntFinding] = Field(..., description="Top 1 to 3 highest-priority findings only")
    false_positive_notes: str = Field(..., description="1-2 sentences on baseline/whitelist context")


# --- Deterministic pySigma + DuckDB Unit Testing Engine ---

def _extract_fields_from_detection(node: Any) -> Set[str]:
    fields = set()
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("condition", "timeframe"):
                continue
            if "|" in k:
                fields.add(k.split("|", 1)[0].strip())
            elif isinstance(v, (str, int, float, list)):
                fields.add(k.strip())
            else:
                fields.update(_extract_fields_from_detection(v))
    elif isinstance(node, list):
        for item in node:
            fields.update(_extract_fields_from_detection(item))
    return fields


def validate_and_unit_test_rule(
    use_case: GeneratedUseCase,
    csv_columns: List[str],
) -> Tuple[bool, str, str, str]:
    """
    Converts structured use_case to Sigma YAML, validates with pySigma, verifies CSV schema
    field compatibility, compiles to SQL, and executes unit tests in DuckDB.

    Returns: (passed: bool, feedback_message: str, compiled_sql: str, sigma_yaml: str)
    """
    sigma_yaml = use_case.to_sigma_yaml()

    # 1. Validate structure with pySigma
    try:
        sigma_collection = SigmaCollection.from_yaml(sigma_yaml)
    except (SigmaError, Exception) as e:
        return False, f"pySigma Compilation Error: {str(e)}", "", sigma_yaml

    # 2. Verify all detection fields actually exist in the CSV headers
    csv_cols_map = {c.lower(): c for c in csv_columns}
    used_fields = _extract_fields_from_detection(use_case.detection)
    if not used_fields:
        return False, "Logic Error: No log fields found inside 'detection' block.", "", sigma_yaml

    missing_fields = [f for f in used_fields if f.lower() not in csv_cols_map]
    if missing_fields:
        return (
            False,
            f"Schema Error: Detection uses fields {missing_fields} which do NOT exist in CSV. "
            f"You MUST only use columns from: {csv_columns}",
            "",
            sigma_yaml,
        )

    # 3. Compile Sigma rule to SQLite/DuckDB WHERE clause via pySigma
    try:
        backend = sqliteBackend()
        sql_queries = backend.convert(sigma_collection)
        if not sql_queries:
            return False, "pySigma Error: Backend produced empty SQL output.", "", sigma_yaml
        compiled_sql = sql_queries[0]
    except Exception as e:
        return False, f"pySigma SQL Backend Error: {str(e)}", "", sigma_yaml

    # 4. Build 2-row synthetic DataFrame aligned to exact CSV columns
    def normalize_row(sample_dict: Dict[str, Any]) -> Dict[str, Any]:
        sample_lower = {str(k).lower(): v for k, v in sample_dict.items()}
        return {col: sample_lower.get(col.lower(), "") for col in csv_columns}

    mal_row = normalize_row(use_case.malicious_sample)
    ben_row = normalize_row(use_case.benign_sample)

    test_df = pd.DataFrame([
        {"_kritrim_label": "malicious", **mal_row},
        {"_kritrim_label": "benign", **ben_row},
    ])

    where_idx = compiled_sql.upper().find(" WHERE ")
    if where_idx == -1:
        return False, f"Unexpected compiled SQL format: {compiled_sql}", compiled_sql, sigma_yaml

    where_clause = compiled_sql[where_idx + 7 :].strip().rstrip(";")

    # 5. Execute compiled Sigma rule in DuckDB against both synthetic samples
    try:
        con = duckdb.connect(":memory:")
        con.register("test_events", test_df)
        matched_df = con.execute(
            f"SELECT _kritrim_label FROM test_events WHERE {where_clause}"
        ).fetchdf()
        matched_labels = set(matched_df["_kritrim_label"].tolist())
    except Exception as e:
        return (
            False,
            f"Unit Test Execution Error on compiled SQL (`{where_clause}`): {str(e)}",
            compiled_sql,
            sigma_yaml,
        )

    mal_matched = "malicious" in matched_labels
    ben_matched = "benign" in matched_labels

    if mal_matched and not ben_matched:
        return (
            True,
            "Unit Test Passed: Malicious sample triggered, Benign sample ignored.",
            compiled_sql,
            sigma_yaml,
        )

    return (
        False,
        f"Unit Test Logic Failure: malicious_sample matched={mal_matched} (expected True), "
        f"benign_sample matched={ben_matched} (expected False). "
        f"Compiled WHERE clause was: `{where_clause}`. Fix detection conditions or test rows.",
        compiled_sql,
        sigma_yaml,
    )