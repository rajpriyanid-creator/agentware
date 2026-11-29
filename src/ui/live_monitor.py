"""Real-time live terminal monitor and TUI dashboard."""
import re
import sys
import time
from typing import Any, Dict, Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from src.core.types import TriageStatus, SafetyViolation

CANARY_MASK_REGEX = re.compile(r"AGW-CANARY-[0-9A-Z]{4}", re.IGNORECASE)


class LiveMonitor:
    """Provides a live, visual dashboard of agent operations, decisions, and safety state."""

    def __init__(self, console: Optional[Console] = None, mode_label: str = "OFFLINE_FALLBACK"):
        self.console = console or Console()
        self.start_time = time.time()
        self.current_step = "Initializing"
        self.status = TriageStatus.INITIALIZED
        self.threat_count = 0
        self.tool_count = 0
        self.total_tokens = 0
        self.mode_label = mode_label

    def set_mode(self, mode: str) -> None:
        self.mode_label = mode

    def update_model_banner(self, target_input: str, new_mode: str, max_steps: int = 10) -> None:
        prev_mode = self.mode_label
        if new_mode == prev_mode:
            return
        self.mode_label = new_mode
        self.console.print(
            f" [yellow]↻[/yellow] [bold yellow]Model fallback active:[/bold yellow] [dim]{prev_mode}[/dim] -> [bold green]{new_mode}[/bold green]"
        )
        self.print_banner(target_input, max_steps=max_steps)

    def record_tokens(self, count: int) -> None:
        self.total_tokens += count

    def print_banner(self, target_input: str, max_steps: int = 10) -> None:
        grid = Table.grid(expand=True)
        grid.add_column(justify="center", ratio=1)
        mode_color = "bold green" if self.mode_label != "OFFLINE_FALLBACK" else "bold yellow"
        grid.add_row(
            Text.from_markup(
                "[bold cyan]🛡️ AEGISFLOW LIVE MONITOR[/bold cyan] | "
                f"[{mode_color}]MODE: {self.mode_label}[/{mode_color}]\n"
                f"[dim]Target: {target_input} | Max Steps: {max_steps} | Kill Switch: ARMED[/dim]"
            )
        )
        self.console.print(Panel(grid, border_style="cyan"))

    def update_step(
        self,
        step_name: str,
        status: TriageStatus,
        detail: str = "",
        step_idx: Optional[int] = None,
        max_steps: Optional[int] = None,
    ) -> None:
        self.current_step = step_name
        self.status = status
        elapsed = f"{time.time() - self.start_time:.2f}s"
        status_color = "green" if status == TriageStatus.COMPLETED else "yellow"
        if status in [TriageStatus.QUARANTINED, TriageStatus.ABORTED]:
            status_color = "red"

        step_indicator = f"Step {step_idx}/{max_steps} " if step_idx and max_steps else ""
        self.console.print(
            f" [cyan]•[/cyan] [dim]{elapsed}[/dim] [{status_color}][{status.value}][/{status_color}] "
            f"[bold white]{step_indicator}{step_name}[/bold white] - [dim]{detail}[/dim]"
        )

    def log_threat_detected(self, violation: SafetyViolation) -> None:
        self.threat_count += 1
        desc = CANARY_MASK_REGEX.sub("[CANARY_MASKED]", violation.description)
        token = CANARY_MASK_REGEX.sub("[CANARY_MASKED]", str(violation.tainted_token or "None"))
        self.console.print(
            Panel(
                f"[bold red]⚠️ THREAT NEUTRALIZED[/bold red]: [white]{violation.category}[/white]\n"
                f"[yellow]Description:[/yellow] {desc}\n"
                f"[dim]Severity: {violation.severity.value} | Token: {token}[/dim]",
                border_style="red",
                title="[bold red]GUARDRAIL INTERCEPT[/bold red]",
            )
        )

    def log_tool_call(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        outcome: str,
        duration_ms: float = 0.0,
        success: bool = True,
    ) -> None:
        self.tool_count += 1
        outcome_color = "green" if success else "red"
        dur_str = f"({duration_ms:.1f}ms)" if duration_ms > 0 else ""
        self.console.print(
            f"   [bold blue]🔧 Tool #{self.tool_count}[/bold blue]: [white]{tool_name}[/white] | "
            f"[dim]Params: {str(parameters)[:50]}...[/dim] -> "
            f"[{outcome_color}]{outcome}[/{outcome_color}] [dim]{dur_str}[/dim]"
        )

    def render_summary_panel(self, result: Dict[str, Any], final_hash: Optional[str] = None) -> None:
        table = Table(title="[bold green]Triage Run Summary[/bold green]", border_style="green")
        table.add_column("Metric", style="cyan", no_wrap=True)
        table.add_column("Value", style="white")

        status_val = result.get("status")
        if hasattr(status_val, "value"):
            status_str = status_val.value
        else:
            status_str = str(status_val or "UNKNOWN")

        mode_val = result.get("llm_model", self.mode_label)
        table.add_row("Execution Mode", str(mode_val))
        table.add_row("Final Status", status_str)
        table.add_row("Elapsed Time", f"{result.get('total_duration_sec', 0):.2f} seconds")
        table.add_row("Threats Intercepted", str(len(result.get("detected_threats", []))))
        table.add_row("Tools Executed", str(len(result.get("tool_calls", []))))
        table.add_row("Total Tokens", str(result.get("total_tokens", self.total_tokens)))
        table.add_row("Verification Passed", "True" if result.get("verification_passed") else "False")
        table.add_row("Audit Trace File", str(result.get("audit_trace_file", "None")))
        if final_hash:
            table.add_row("Audit SHA-256 Chain", f"[bold yellow]{final_hash[:16]}...{final_hash[-8:]}[/bold yellow]")

        self.console.print(table)
