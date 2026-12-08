# modes/mode_engineer.py
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict
from rich.console import Console
from core.agent import KritrimAgent
from core.vector_store import SigmaHybridStore

console = Console()


def execute_engineering_mode(
    schema_data: Dict[str, Any],
    store: SigmaHybridStore,
    agent: KritrimAgent,
    output_dir: str = "output/drafts",
) -> Dict[str, Any]:
    console.print("[bold blue]Link 2:[/bold blue] Classifying CSV schema via SLM...")
    classification = agent.classify_log_source(schema_data)
    keywords_str = " ".join(classification.hunt_keywords)
    console.print(
        f"  Detected: [green]{classification.product} / {classification.log_source_category}[/green] "
        f"(Keywords: '{keywords_str}')"
    )

    console.print("[bold blue]Link 3:[/bold blue] Running Hybrid RAG + Field-Overlap Reranker...")
    csv_cols = [c["name"] for c in schema_data["columns"]]
    top_rules = store.search_and_rerank(
        query=f"{classification.product} {classification.log_source_category} {keywords_str}",
        csv_columns=csv_cols,
        top_k=5,
    )

    console.print("[bold blue]Link 4:[/bold blue] Drafting Sigma Use Case & Running Unit Tests...")
    result = agent.engineer_detection_with_self_correction(
        schema_data=schema_data,
        reference_rules=top_rules,
        max_retries=3,
    )

    use_case = result.get("use_case", {})
    title = use_case.get("title", "untitled_rule")
    safe_slug = re.sub(r"[^a-z0-9_]+", "_", title.lower()).strip("_")[:50]
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    draft_path = out_path / f"DRAFT_{safe_slug}_{timestamp}.yml"

    hitl_header = (
        f"# =====================================================================\n"
        f"# STATUS: [DRAFT] - HUMAN-IN-THE-LOOP (HITL) REVIEW REQUIRED\n"
        f"# Validation Status: {result['status']} (Attempts: {result['attempts']})\n"
        f"# MITRE Technique: {use_case.get('mitre_technique', 'N/A')}\n"
        f"# Compiled DuckDB/SQLite Query: {result.get('compiled_sql', '')}\n"
        f"# =====================================================================\n\n"
    )
    sigma_yaml = result.get("sigma_yaml", "")
    draft_path.write_text(hitl_header + sigma_yaml, encoding="utf-8")
    result["saved_draft_path"] = str(draft_path)
    return result