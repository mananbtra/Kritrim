# core/agent.py
import json
from typing import Any, Dict, List
import ollama
from jinja2 import Environment, FileSystemLoader
from pydantic import ValidationError
from rich.console import Console
from validators.rule_validator import (
    GeneratedUseCase,
    LogClassification,
    ThreatHuntReport,
    validate_and_unit_test_rule,
)

console = Console()

# Tuned specifically for 4GB VRAM GPUs (RTX 3050) + 16GB System RAM
LOW_VRAM_OPTIONS = {
    "temperature": 0.1,
    "num_ctx": 4096,      # Prevents KV-cache VRAM overflow
    "num_predict": 2048,  # Plenty of room for full JSON without mid-string EOF
}


class KritrimAgent:
    def __init__(self, model: str = "qwen2.5-coder:3b", prompts_dir: str = "prompts"):
        self.model = model
        self.jinja_env = Environment(loader=FileSystemLoader(prompts_dir))

    def classify_log_source(self, schema_or_stats: Dict[str, Any]) -> LogClassification:
        """
        Link 2: Ultra-compact classification prompt (~250 tokens).
        """
        cols = schema_or_stats.get("columns", [])
        col_names = [c["name"] for c in cols] if (cols and isinstance(cols[0], dict)) else cols

        prompt = (
            "Classify this SIEM log schema into a Sigma logsource category, OS/platform product, "
            "and 3 to 5 plain English threat-hunting keywords (do NOT write SQL).\n"
            f"Columns: {json.dumps(col_names)}"
        )

        response = ollama.chat(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            format=LogClassification.model_json_schema(),
            options={**LOW_VRAM_OPTIONS, "num_predict": 250},
            keep_alive="60s",
        )
        return LogClassification.model_validate_json(response["message"]["content"])

    def engineer_detection_with_self_correction(
        self,
        schema_data: Dict[str, Any],
        reference_rules: List[Dict[str, Any]],
        max_retries: int = 3,
    ) -> Dict[str, Any]:
        """
        Link 4 (Engineering Mode): Generates structured detection JSON, converts to Sigma YAML,
        compiles via pySigma, runs DuckDB unit tests, and self-corrects on failure.
        """
        template = self.jinja_env.get_template("engineer_prompt.jinja2")
        csv_columns = [c["name"] for c in schema_data["columns"]]
        error_feedback = None
        compact_rules = reference_rules[:2]  # Top 2 rules keep prompt fast & under 4K tokens

        last_use_case_dict: Dict[str, Any] = {}
        last_sql = ""
        last_yaml = ""

        for attempt in range(1, max_retries + 1):
            console.print(f"[cyan]  -> Synthesis & Validation Attempt {attempt}/{max_retries}...[/cyan]")
            prompt = template.render(
                columns=csv_columns,
                sample_schema=schema_data["columns"],
                reference_rules=compact_rules,
                error_feedback=error_feedback,
            )

            response = ollama.chat(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                format=GeneratedUseCase.model_json_schema(),
                options=LOW_VRAM_OPTIONS,
                keep_alive="30s",
            )

            try:
                use_case = GeneratedUseCase.model_validate_json(response["message"]["content"])
            except ValidationError as ve:
                error_feedback = f"JSON Schema Error: Output was truncated or invalid JSON ({ve.errors()[0]['msg']}). Keep strings concise."
                console.print(f"[yellow]  -> Attempt {attempt} failed: {error_feedback}[/yellow]")
                continue

            passed, feedback, compiled_sql, sigma_yaml = validate_and_unit_test_rule(
                use_case, csv_columns
            )
            last_use_case_dict = use_case.model_dump()
            last_sql = compiled_sql
            last_yaml = sigma_yaml

            if passed:
                console.print(f"[bold green]  -> {feedback}[/bold green]")
                return {
                    "status": "PASSED_UNIT_TESTS",
                    "attempts": attempt,
                    "use_case": last_use_case_dict,
                    "compiled_sql": compiled_sql,
                    "sigma_yaml": sigma_yaml,
                }

            console.print(f"[yellow]  -> Attempt {attempt} failed: {feedback}[/yellow]")
            error_feedback = feedback

        return {
            "status": "FAILED_AFTER_RETRIES",
            "attempts": max_retries,
            "last_error": error_feedback,
            "use_case": last_use_case_dict,
            "compiled_sql": last_sql,
            "sigma_yaml": last_yaml,
        }

    def run_threat_hunt_analysis(
        self,
        classification: LogClassification,
        telemetry_data: Dict[str, Any],
        reference_rules: List[Dict[str, Any]],
        max_retries: int = 2,
    ) -> ThreatHuntReport:
        """
        Link 4 (Analysis Mode): Trims telemetry payload and enforces concise JSON output.
        """
        template = self.jinja_env.get_template("analyzer_prompt.jinja2")

        trimmed_telemetry = {
            **telemetry_data,
            "sample_filtered_rows": telemetry_data.get("sample_filtered_rows", [])[:5],
        }

        prompt = template.render(
            classification=classification.model_dump(),
            telemetry=trimmed_telemetry,
            reference_rules=reference_rules[:3],
        )

        for attempt in range(1, max_retries + 1):
            response = ollama.chat(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                format=ThreatHuntReport.model_json_schema(),
                options={**LOW_VRAM_OPTIONS, "num_predict": 2500},
                keep_alive="30s",
            )
            try:
                return ThreatHuntReport.model_validate_json(response["message"]["content"])
            except ValidationError:
                console.print(f"[yellow]  -> Report JSON truncated on attempt {attempt}, retrying concisely...[/yellow]")
                prompt += "\n\nCRITICAL: Keep output very brief (under 400 words total) so JSON completes cleanly."

        raise RuntimeError("Failed to generate valid ThreatHuntReport JSON after retries.")