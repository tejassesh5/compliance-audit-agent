import typer
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich import box

import scanner
import reporter
from ai_assessor import assess_findings
from rules.base_rule import Severity

app = typer.Typer(help="AI-powered compliance auditing agent")
console = Console()

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH:     "red",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "green",
    Severity.INFO:     "white",
}


@app.command()
def scan(
    path: str = typer.Argument(..., help="Config file or directory to audit"),
    framework: str = typer.Option("cis", "--framework", "-f", help="Framework: cis, all"),
    output: str = typer.Option("table", "--output", "-o", help="Output: table, markdown, json, csv"),
    outfile: str = typer.Option("", "--outfile", help="Save report to file"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Skip Gemini AI assessment"),
):
    """Scan a config file for compliance violations."""
    target = Path(path)
    if not target.exists():
        console.print(f"[red]Error:[/red] File not found: {path}")
        raise typer.Exit(1)

    files = list(target.rglob("*.yml")) + list(target.rglob("*.yaml")) + list(target.rglob("*.json")) \
        if target.is_dir() else [target]

    all_findings = []
    for f in files:
        console.print(f"[dim]Scanning:[/dim] {f}")
        all_findings.extend(scanner.scan(str(f), framework))

    if not all_findings:
        console.print("[bold green]✓ No violations found.[/bold green]")
        raise typer.Exit(0)

    ai_summary = ""
    if not no_ai:
        console.print("[dim]Running AI risk assessment...[/dim]")
        ai_summary = assess_findings(all_findings)

    if output == "table":
        _print_table(all_findings, ai_summary)
    else:
        if output == "markdown":
            content = reporter.to_markdown(all_findings, path, ai_summary)
        elif output == "json":
            content = reporter.to_json(all_findings, path, ai_summary)
        elif output == "csv":
            content = reporter.to_csv(all_findings)
        else:
            console.print(f"[red]Unknown output format:[/red] {output}")
            raise typer.Exit(1)

        if outfile:
            Path(outfile).write_text(content, encoding="utf-8")
            console.print(f"[green]Report saved:[/green] {outfile}")
        else:
            console.print(content)


def _print_table(findings, ai_summary: str):
    table = Table(box=box.ROUNDED, show_lines=True)
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Rule ID", width=12)
    table.add_column("Title", width=40)
    table.add_column("Evidence")

    for f in findings:
        color = SEVERITY_COLORS[f.severity]
        table.add_row(
            f"[{color}]{f.severity.value.upper()}[/{color}]",
            f.rule_id,
            f.title,
            f.evidence,
        )

    console.print(table)
    console.print(f"\n[bold]Total:[/bold] {len(findings)} finding(s)")

    if ai_summary:
        console.print("\n[bold cyan]AI Risk Assessment:[/bold cyan]")
        console.print(ai_summary)


if __name__ == "__main__":
    app()
