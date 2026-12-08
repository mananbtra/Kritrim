# modes/mode_analyzer.py
from datetime import datetime
from pathlib import Path
from typing import Any, Dict
from rich.console import Console
from core.agent import KritrimAgent
from core.vector_store import SigmaHybridStore

console = Console()


def execute_analysis_mode(
    telemetry_data: Dict[str, Any],
    store: SigmaHybridStore,
    agent: KritrimAgent,
    output_dir: str = "output/reports",
) -> Dict[str, Any]:
    console.print("[bold blue]Link 2:[/bold blue] Classifying log telemetry via SLM...")
    compact_meta = {
        "file_name": telemetry_data["file_name"],
        "columns": telemetry_data["columns"],
    }
    classification = agent.classify_log_source(compact_meta)

    console.print("[bold blue]Link 3:[/bold blue] Retrieving MITRE & Sigma context...")
    keywords_str = " ".join(classification.hunt_keywords)
    top_rules = store.search_and_rerank(
        query=f"{classification.product} {classification.log_source_category} {keywords_str}",
        csv_columns=telemetry_data["columns"],
        top_k=5,
    )

    console.print("[bold blue]Link 4:[/bold blue] Synthesizing Threat Hunting Incident Report...")
    report = agent.run_threat_hunt_analysis(
        classification=classification,
        telemetry_data=telemetry_data,
        reference_rules=top_rules,
    )

    # Render Markdown Incident Report
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = out_path / f"HUNT_REPORT_{timestamp}.md"

    md_lines = [
        f"# Kritrim Threat Hunting Report — `{telemetry_data['file_name']}`",
        f"**Overall Risk Score:** {report.overall_risk_score}/100 | "
        f"**Rows Analyzed:** {telemetry_data['filtered_rows']} (Noise Filtered: {telemetry_data['noise_removed']})\n",
        "## Executive Summary",
        f"{report.executive_summary}\n",
        "## Detailed Findings",
    ]
    for idx, f in enumerate(report.findings, 1):
        md_lines.extend([
            f"### {idx}. [{f.severity.upper()}] {f.title} (`{f.mitre_technique}`)",
            f"- **Evidence:** {f.evidence_summary}",
            f"- **Affected Entities:** {', '.join(f.affected_entities)}",
            f"- **Recommended Action:** {f.recommended_action}\n",
        ])

    md_lines.extend([
        "## Baseline & False Positive Notes",
        report.false_positive_notes,
    ])

    markdown_text = "\n".join(md_lines)
    report_path.write_text(markdown_text, encoding="utf-8")

    return {
        "report": report.model_dump(),
        "saved_report_path": str(report_path),
        "markdown": markdown_text,
    }