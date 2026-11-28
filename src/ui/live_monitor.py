"""Real-time live terminal monitor and TUI dashboard."""
import sys
import time
from typing import Any, Dict, Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from src.core.types import TriageStatus, SafetyViolation


class LiveMonitor:
    """Provides a live, visual dashboard of agent operations, decisions, and safety state."""

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()
        self.start_time = time.time()
        self.current_step = "Initializing"
        self.status = TriageStatus.INITIALIZED
        self.threat_count = 0
        self.tool_count = 0
        self.estimated_tokens = 0

    def print_banner(self, target_input: str) -> None:
        grid = Table.grid(expand=True)
        grid.add_column(justify="center", ratio=1)
        grid.add_row(
            Text.from_markup(
                "[bold cyan]🛡️ AEGISFLOW LIVE MONITOR[/bold cyan] | "
                "[bold green]AUTONOMOUS AGENT ACTIVE[/bold green]\n"
                f"[dim]Triage Target: {target_input} | Hackathon Track: Developer Workflow[/dim]"
            )
        )
        self.console.print(Panel(grid, border_style="cyan"))

    def update_step(self, step_name: str, status: TriageStatus, detail: str = "") -> None:
        self.current_step = step_name
        self.status = status
        elapsed = f"{time.time() - self.start_time:.1f}s"
        status_color = "green" if status == TriageStatus.COMPLETED else "yellow"
        if status in [TriageStatus.QUARANTINED, TriageStatus.ABORTED]:
            status_color = "red"

        self.console.print(
            f" [cyan]•[/cyan] [dim]{elapsed}[/dim] [{status_color}][{status.value}][/{status_color}] "
            f"[bold white]{step_name}[/bold white] - [dim]{detail}[/dim]"
        )

    def log_threat_detected(self, violation: SafetyViolation) -> None:
        self.threat_count += 1
        self.console.print(
            Panel(
                f"[bold red]⚠️ THREAT NEUTRALIZED[/bold red]: [white]{violation.category}[/white]\n"
                f"[yellow]Description:[/yellow] {violation.description}\n"
                f"[dim]Severity: {violation.severity.value} | Token: {violation.tainted_token or 'None'}[/dim]",
                border_style="red",
                title="[bold red]GUARDRAIL INTERCEPT[/bold red]",
            )
        )

    def log_tool_call(self, tool_name: str, parameters: Dict[str, Any], result_summary: str) -> None:
        self.tool_count += 1
        self.console.print(
            f"   [bold blue]🔧 Tool Call #{self.tool_count}[/bold blue]: [white]{tool_name}[/white] | "
            f"[dim]Params: {str(parameters)[:60]}...[/dim] -> [green]{result_summary}[/green]"
        )

    def render_summary_panel(self, result: Dict[str, Any]) -> None:
        table = Table(title="[bold green]Triage Run Summary[/bold green]", border_style="green")
        table.add_column("Metric", style="cyan", no_wrap=True)
        table.add_column("Value", style="white")

        table.add_row("Final Status", str(result.get("status", "UNKNOWN")))
        table.add_row("Elapsed Time", f"{result.get('total_duration_sec', 0):.2f} seconds")
        table.add_row("Threats Neutralized", str(len(result.get("detected_threats", []))))
        table.add_row("Tools Executed", str(len(result.get("tool_calls", []))))
        table.add_row("Audit Trace File", str(result.get("audit_trace_file", "None")))

        self.console.print(table)
