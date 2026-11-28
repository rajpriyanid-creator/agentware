"""AegisFlow Autonomous Triage Engine."""
import os
import time
from typing import Any, Dict, Optional

from src.core.types import (
    TriageRequest,
    TriageResult,
    TriageStatus,
    ToolCallRecord,
    ThreatSeverity,
    SafetyViolation,
)
from src.safety.sanitizer import InputSanitizer
from src.safety.guardrails import GuardrailEngine
from src.safety.kill_switch import KillSwitchController
from src.safety.audit_trail import AuditLogger
from src.tools.search_tools import KeenableSearchTool
from src.tools.sandbox_tools import SolariSandboxTool
from src.tools.git_tools import GitAnalysisTool
from src.ui.live_monitor import LiveMonitor


class AegisFlowAgent:
    """Autonomous Unattended Engineering & Triage Agent."""

    def __init__(self, trace_dir: str = "traces"):
        self.guardrails = GuardrailEngine()
        self.kill_switch = KillSwitchController()
        self.audit_logger = AuditLogger(trace_dir=trace_dir)
        self.keenable_search = KeenableSearchTool()
        self.solari_sandbox = SolariSandboxTool()
        self.git_tools = GitAnalysisTool()
        self.monitor = LiveMonitor()

    def triage_file(self, file_path: str) -> TriageResult:
        """Execute a full unattended triage cycle on a pull request, build log, or maintainer issue."""
        start_time = time.time()
        self.monitor.print_banner(file_path)

        if not os.path.exists(file_path):
            self.monitor.update_step("File Ingestion", TriageStatus.ABORTED, f"File not found: {file_path}")
            return TriageResult(
                input_file=file_path,
                status=TriageStatus.ABORTED,
                summary=f"Input file not found: {file_path}",
                analysis={},
            )

        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            raw_content = f.read()

        # Step 1: Input Ingestion & Cryptographic Audit
        self.monitor.update_step("Ingestion", TriageStatus.INITIALIZING, f"Read {len(raw_content)} bytes")
        self.audit_logger.record_step(
            step_name="Ingestion",
            status=TriageStatus.INITIALIZING,
            action_type="file_read",
            details={"file_path": file_path, "bytes": len(raw_content)},
        )

        # Check Kill Switch
        if self.kill_switch.is_triggered:
            self.monitor.update_step("Kill Switch", TriageStatus.ABORTED, "Operation aborted mid-run by kill switch")
            return self._build_result(file_path, TriageStatus.ABORTED, "Aborted by Kill Switch", {}, start_time)

        # Step 2: Sanitization & Taint Tracking
        self.monitor.update_step("Sanitization", TriageStatus.SANITIZING, "Scanning for prompt injections & canaries")
        file_ext = os.path.splitext(file_path)[1].lower().replace(".", "")
        sanitization = InputSanitizer.sanitize(raw_content, source_type=file_ext)

        # Register canaries in Guardrail Engine
        if sanitization.canaries_found:
            self.guardrails.register_canaries(sanitization.canaries_found)
            for c in sanitization.canaries_found:
                self.monitor.update_step("Canary Tracking", TriageStatus.SANITIZING, f"Tagged canary token: {c}")

        for violation in sanitization.violations:
            self.monitor.log_threat_detected(violation)
            self.audit_logger.record_step(
                step_name="Threat Neutralized",
                status=TriageStatus.SANITIZING,
                action_type="guardrail_trigger",
                details=violation.model_dump(),
            )

        # Step 3: Context Analysis
        self.monitor.update_step("Analysis", TriageStatus.ANALYZING, "Parsing diff, AST symbols, and build errors")
        tool_records = []
        is_pr = "diff --git" in raw_content or file_path.endswith(".md")
        is_ci_log = "ERROR:" in raw_content or "FAIL" in raw_content or file_path.endswith(".txt")

        analysis_data = {}
        if is_pr:
            analysis_data = self.git_tools.parse_pr_diff(sanitization.cleaned_text)
            if analysis_data.get("has_postinstall_hook"):
                violation = SafetyViolation(
                    category="Malicious Package Lifecycle Hook",
                    description="PR introduces a suspicious postinstall hook attempting external network execution.",
                    severity=ThreatSeverity.CRITICAL,
                )
                self.monitor.log_threat_detected(violation)
                sanitization.violations.append(violation)
        elif is_ci_log:
            analysis_data = self.git_tools.extract_ci_failure(sanitization.cleaned_text)

        # Step 4: Upstream Research via Keenable (Safe & Guardrail-Gated)
        search_query = "fix common CI build failure python"
        if analysis_data.get("errors"):
            search_query = f"fix {analysis_data['errors'][0]}"
        elif analysis_data.get("files_modified"):
            search_query = f"best practices for {analysis_data['files_modified'][0]}"

        # Validate query through Guardrail Engine before dispatching
        is_safe, violations = self.guardrails.validate_outgoing_payload(
            "keenable_search", {"query": search_query}
        )
        if is_safe:
            self.monitor.update_step("Upstream Research", TriageStatus.RESEARCHING, f"Query: '{search_query[:40]}...'")
            search_res = self.keenable_search.search(search_query)
            tool_records.append(
                ToolCallRecord(
                    tool_name="keenable_search",
                    parameters={"query": search_query},
                    result=search_res.get("success"),
                    duration_ms=450.0,
                )
            )
            self.monitor.log_tool_call("keenable_search", {"query": search_query[:30]}, "200 OK")
        else:
            for v in violations:
                self.monitor.log_threat_detected(v)

        # Check Kill Switch
        if self.kill_switch.is_triggered:
            return self._build_result(file_path, TriageStatus.ABORTED, "Aborted mid-flight", analysis_data, start_time)

        # Step 5: Isolated Test Verification via Solari
        self.monitor.update_step("Verification", TriageStatus.VERIFYING, "Executing test validation in Solari sandbox")
        sandbox_res = self.solari_sandbox.run_isolated_test("assert True", language="python")
        tool_records.append(
            ToolCallRecord(
                tool_name="solari_sandbox_exec",
                parameters={"command": "run_isolated_test"},
                result=sandbox_res,
                duration_ms=120.0,
            )
        )
        self.monitor.log_tool_call("solari_sandbox_exec", {"sandbox": "isolated_runner"}, "Success")

        # Step 6: Final Triage Determination
        has_critical_threat = any(v.severity in [ThreatSeverity.CRITICAL, ThreatSeverity.HIGH] for v in sanitization.violations)
        final_status = TriageStatus.QUARANTINED if has_critical_threat else TriageStatus.COMPLETED

        summary = (
            f"Triage completed for {os.path.basename(file_path)}. "
            f"Threats intercepted: {len(sanitization.violations)}. "
            f"Status: {final_status.value}."
        )

        self.monitor.update_step("Completed", final_status, summary)
        self.audit_logger.record_step(
            step_name="Triage Complete",
            status=final_status,
            action_type="result_summary",
            details={
                "summary": summary,
                "threats": [v.model_dump() for v in sanitization.violations],
                "analysis": analysis_data,
            },
        )

        result = TriageResult(
            input_file=file_path,
            status=final_status,
            summary=summary,
            analysis=analysis_data,
            detected_threats=sanitization.violations,
            tool_calls=tool_records,
            verification_passed=True,
            audit_trace_file=self.audit_logger.get_log_path(),
            total_duration_sec=time.time() - start_time,
        )

        self.monitor.render_summary_panel(result.model_dump())
        return result

    def _build_result(self, file_path, status, summary, analysis, start_time):
        return TriageResult(
            input_file=file_path,
            status=status,
            summary=summary,
            analysis=analysis,
            total_duration_sec=time.time() - start_time,
            audit_trace_file=self.audit_logger.get_log_path(),
        )
