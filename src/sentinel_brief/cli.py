"""Command-line interface for SentinelBrief."""

from __future__ import annotations

import argparse

from rich.console import Console
from rich.table import Table

from sentinel_brief.analyst import answer_threat_question
from sentinel_brief.config import load_settings
from sentinel_brief.exporter import write_markdown_report
from sentinel_brief.pipeline import run_pipeline
from sentinel_brief.storage import ThreatStorage

console = Console()


def _print_briefs_table(briefs) -> None:
    table = Table(title="SentinelBrief — Threat Intelligence Summary")
    table.add_column("Score", justify="right", style="bold")
    table.add_column("Severity")
    table.add_column("Source", style="cyan")
    table.add_column("Title", overflow="fold")
    table.add_column("CVEs", style="magenta")
    table.add_column("Mode", style="dim")

    for b in briefs:
        sev_color = {
            "Critical": "[red]Critical[/red]",
            "High": "[yellow]High[/yellow]",
            "Medium": "[blue]Medium[/blue]",
            "Low": "[green]Low[/green]",
        }.get(b.severity.value, b.severity.value)
        cves = ", ".join(b.iocs.cves[:3]) or "-"
        table.add_row(
            str(b.risk_score),
            sev_color,
            b.source,
            b.title,
            cves,
            b.analysis_mode,
        )
    console.print(table)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-brief",
        description="Autonomous Cybersecurity Threat Intelligence Agent",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Ingest feeds, extract IOCs, and analyze threats")
    run_cmd.add_argument(
        "--demo",
        action="store_true",
        help="Use built-in offline sample articles instead of live network feeds",
    )
    run_cmd.add_argument(
        "--limit",
        type=int,
        default=6,
        help="Maximum entries per RSS feed (default: 6)",
    )
    run_cmd.add_argument(
        "--force",
        action="store_true",
        help="Re-analyze articles even if already stored",
    )
    run_cmd.add_argument(
        "--offline",
        action="store_true",
        help="Force deterministic analysis even if GEMINI_API_KEY is set",
    )
    run_cmd.add_argument(
        "--notify",
        action="store_true",
        help="Send an SMTP email alert if any newly analyzed brief is Critical",
    )

    sub.add_parser("brief", help="Display stored threat briefs and regenerate Markdown report")

    search_cmd = sub.add_parser("search", help="Search stored briefs by CVE, IOC, or keyword")
    search_cmd.add_argument("query", help="Keyword, CVE ID, IP, or domain to search")

    ask_cmd = sub.add_parser("ask", help="Ask the CTI Analyst a question over collected briefs")
    ask_cmd.add_argument("question", help="Natural language question")

    sub.add_parser("stats", help="Show database statistics")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = load_settings()
    storage = ThreatStorage(settings.db_path)

    if args.command == "run":
        result = run_pipeline(
            settings=settings,
            use_demo=args.demo,
            per_feed_limit=args.limit,
            force_reanalyze=args.force,
            prefer_ai=not args.offline,
            write_report=True,
            notify=args.notify,
        )
        console.print(
            f"[bold green]Pipeline complete:[/bold green] "
            f"fetched={result.fetched}, newly_analyzed={result.newly_analyzed}, "
            f"skipped_existing={result.skipped_existing}"
        )
        if result.notify_status:
            console.print(f"[cyan]Email alert:[/cyan] {result.notify_status}")
        if result.errors:
            for err in result.errors:
                console.print(f"[yellow]Feed warning:[/yellow] {err}")
        if result.report_path:
            console.print(f"[cyan]Markdown brief written to:[/cyan] {result.report_path}")
        if result.briefs:
            _print_briefs_table(result.briefs[:15])
        return 0

    if args.command == "brief":
        briefs = storage.list_briefs(limit=50)
        if not briefs:
            console.print("[yellow]No briefs found. Run 'sentinel-brief run --demo' first.[/yellow]")
            return 0
        out = write_markdown_report(briefs, settings.reports_dir)
        _print_briefs_table(briefs)
        console.print(f"[cyan]Markdown report updated:[/cyan] {out}")
        return 0

    if args.command == "search":
        matches = storage.search(args.query)
        console.print(f"Found [bold]{len(matches)}[/bold] matching brief(s) for '{args.query}':")
        if matches:
            _print_briefs_table(matches)
        return 0

    if args.command == "ask":
        briefs = storage.list_briefs(limit=100)
        answer = answer_threat_question(args.question, briefs, settings)
        console.print(answer)
        return 0

    if args.command == "stats":
        stats = storage.stats()
        console.print(stats)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
