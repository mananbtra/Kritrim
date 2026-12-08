# main.py
import argparse
from pathlib import Path
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.syntax import Syntax
from core.agent import KritrimAgent
from core.router import DataRouter, KritrimMode
from core.vector_store import SigmaHybridStore
from modes.mode_analyzer import execute_analysis_mode
from modes.mode_engineer import execute_engineering_mode

console = Console()


def create_sample_sysmon_csv(target_path: str = "data/raw_logs/sample_sysmon.csv"):
    path = Path(target_path)
    if path.exists():
        return
    sample_data = """UtcTime,EventID,User,Image,CommandLine,ParentImage,DestinationIp
2026-11-21 10:01:02,1,NT AUTHORITY\\SYSTEM,C:\\Windows\\System32\\svchost.exe,C:\\Windows\\system32\\svchost.exe -k netsvcs,C:\\Windows\\System32\\services.exe,
2026-11-21 10:02:15,1,CORP\\jdoe,C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe,"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --type=renderer,C:\\Windows\\explorer.exe,
2026-11-21 10:03:40,1,CORP\\jdoe,C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe,powershell.exe -nop -w hidden -enc JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0AA==,C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE,185.220.101.45
2026-11-21 10:05:11,1,CORP\\svc_backup,C:\\Program Files\\BackupAgent\\backup.exe,backup.exe --incremental,C:\\Windows\\System32\\services.exe,10.0.0.1
"""
    path.write_text(sample_data.strip(), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="Kritrim — AI-Powered SOC Copilot & Detection Engineer"
    )
    parser.add_argument(
        "--csv",
        type=str,
        default="data/raw_logs/sample_sysmon.csv",
        help="Path to SIEM CSV export",
    )
    parser.add_argument(
        "--mode",
        type=str,
        choices=["analysis", "engineering"],
        help="Execution mode: 'analysis' (Threat Hunting) or 'engineering' (Detection Builder)",
    )
    parser.add_argument(
        "--model",
        type=str,
        default="qwen2.5-coder:3b",
        help="Local Ollama model name (e.g., qwen3:8b, qwen3:4b, phi4)",
    )
    parser.add_argument(
        "--build-index",
        action="store_true",
        help="Build/rebuild the ChromaDB + BM25 SigmaHQ intelligence index",
    )
    parser.add_argument(
        "--max-rules",
        type=int,
        default=None,
        help="Optional limit when indexing Sigma rules",
    )
    args = parser.parse_args()

    if args.build_index:
        store = SigmaHybridStore()
        store.build_index(max_rules=args.max_rules)
        return

    if not args.mode:
        parser.error("the following arguments are required: --mode (unless --build-index is used)")

    if args.csv == "data/raw_logs/sample_sysmon.csv":
        create_sample_sysmon_csv(args.csv)

    console.print(
        Panel.fit(
            f"[bold cyan]KRITRIM[/bold cyan] | Mode: [bold yellow]{args.mode.upper()}[/bold yellow] | "
            f"Model: [magenta]{args.model}[/magenta] | CSV: [green]{args.csv}[/green]"
        )
    )

    router = DataRouter()
    routed = router.route(csv_path=args.csv, mode=KritrimMode(args.mode))
    store = SigmaHybridStore()
    agent = KritrimAgent(model=args.model)

    if args.mode == "engineering":
        res = execute_engineering_mode(routed["data"], store, agent)
        console.print(f"\n[bold green]Saved HITL Draft:[/bold green] {res['saved_draft_path']}\n")
        console.print(Syntax(res["sigma_yaml"], "yaml", theme="monokai"))
    else:
        res = execute_analysis_mode(routed["data"], store, agent)
        console.print(f"\n[bold green]Saved Hunt Report:[/bold green] {res['saved_report_path']}\n")
        console.print(Markdown(res["markdown"]))


if __name__ == "__main__":
    main()