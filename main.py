import typer
from rich.console import Console

app = typer.Typer(help="AI-powered compliance auditing agent")
console = Console()


@app.command()
def scan(
    path: str = typer.Argument(..., help="Path to config file or directory to audit"),
    framework: str = typer.Option("cis", help="Compliance framework: cis, nist, iso27001"),
    output: str = typer.Option("markdown", help="Output format: markdown, json, csv"),
):
    """Scan a config file or directory for compliance violations."""
    console.print(f"[bold green]Scanning:[/bold green] {path}")
    console.print(f"[bold]Framework:[/bold] {framework.upper()}")
    console.print("[yellow]Agent not yet implemented — scaffold only.[/yellow]")


if __name__ == "__main__":
    app()
