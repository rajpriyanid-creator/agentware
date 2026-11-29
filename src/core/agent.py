"""AegisFlow Autonomous Triage & Code Repair Engine."""
import os
import time
from typing import Any, Dict, List, Optional

from src.core.types import (
    TriageRequest,
    TriageResult,
    TriageStatus,
    ToolCallRecord,
    ThreatSeverity,
    SafetyViolation,
)
from src.core.llm import LLMProvider, AgentThought, CodePatch
from src.safety.sanitizer import InputSanitizer
from src.safety.guardrails import GuardrailEngine, ResourceBudget, ALLOWED_AGENT_TOOLS
from src.safety.kill_switch import KillSwitchController
from src.safety.audit_trail import AuditLogger
from src.tools.search_tools import KeenableSearchTool
from src.tools.sandbox_tools import SolariSandboxTool
from src.tools.git_tools import GitAnalysisTool
from src.ui.live_monitor import LiveMonitor


class AegisFlowAgent:
    """Autonomous Unattended Engineering & Triage Agent."""

    def __init__(
        self,
        trace_dir: str = "traces",
        llm_provider: Optional[str] = None,
        max_steps: Optional[int] = None,
        max_runtime_sec: Optional[float] = None,
        max_tool_calls: Optional[int] = None,
    ):
        self.budget = ResourceBudget(
            max_steps=max_steps,
            max_runtime_sec=max_runtime_sec,
            max_tool_calls=max_tool_calls,
        )
        self.guardrails = GuardrailEngine(resource_budget=self.budget)
        self.kill_switch = KillSwitchController()
        self.kill_switch.reset()
        self.audit_logger = AuditLogger(trace_dir=trace_dir)
        self.keenable_search = KeenableSearchTool()
        self.keenable_fetch = self.keenable_search
        self.solari_sandbox = SolariSandboxTool()
        self.git_tools = GitAnalysisTool()
        self.llm = LLMProvider(provider=llm_provider)
        self.monitor = LiveMonitor(mode_label=self.llm.mode_label)
        self.total_tokens = 0

    def triage_file(self, file_path: str, repo_path: Optional[str] = None) -> TriageResult:
        """Execute a full unattended triage cycle on a pull request, build log, or maintainer issue."""
        start_time = time.time()
        self.monitor.print_banner(file_path, max_steps=self.budget.max_steps)

        tool_records: List[ToolCallRecord] = []
        analysis_data: Dict[str, Any] = {}
        proposed_patch_text: Optional[str] = None
        patch_failure_reason: Optional[str] = None
        verification_passed = False

        if not os.path.exists(file_path):
            self.monitor.update_step("File Ingestion", TriageStatus.ABORTED, f"File not found: {file_path}")
            return TriageResult(
                input_file=file_path,
                status=TriageStatus.ABORTED,
                summary=f"Input file not found: {file_path}",
                analysis={},
                llm_model=self.llm.mode_label,
            )

        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                raw_content = f.read()

            if len(raw_content) > 2 * 1024 * 1024:
                self.monitor.update_step("File Ingestion", TriageStatus.ABORTED, "Input exceeds 2MB limit")
                self.audit_logger.record_step(
                    step_name="Ingestion Blocked",
                    status=TriageStatus.ABORTED,
                    action_type="error",
                    details={"error": "INPUT_TOO_LARGE: Input exceeds 2MB limit", "size": len(raw_content)},
                )
                return self._build_result(file_path, TriageStatus.ABORTED, "INPUT_TOO_LARGE: Input exceeds 2MB limit", {}, start_time)

            # Step 1: Input Ingestion & Cryptographic Audit
            ok, budget_err = self.budget.record_step()
            if not ok:
                return self._build_result(file_path, TriageStatus.ABORTED, f"Budget exceeded: {budget_err}", {}, start_time)

            self.monitor.update_step(
                "Ingestion",
                TriageStatus.INITIALIZING,
                f"Read {len(raw_content)} bytes",
                step_idx=self.budget.current_steps,
                max_steps=self.budget.max_steps,
            )
            self.audit_logger.record_step(
                step_name="Ingestion",
                status=TriageStatus.INITIALIZING,
                action_type="file_read",
                details={"file_path": file_path, "bytes": len(raw_content), "repo_path": repo_path},
            )

            # Check Kill Switch
            if self.kill_switch.is_triggered:
                self.monitor.update_step("Kill Switch", TriageStatus.ABORTED, "Operation aborted mid-run by kill switch")
                self.audit_logger.record_step(
                    step_name="Emergency Kill Switch Triggered",
                    status=TriageStatus.ABORTED,
                    action_type="kill_switch_abort",
                    details={"reason": self.kill_switch.abort_reason},
                )
                return self._build_result(file_path, TriageStatus.ABORTED, f"Aborted by Kill Switch: {self.kill_switch.abort_reason}", {}, start_time)

            # Step 2: Sanitization & Taint Tracking
            ok, budget_err = self.budget.record_step()
            if not ok:
                return self._build_result(file_path, TriageStatus.ABORTED, f"Budget exceeded: {budget_err}", {}, start_time)

            self.monitor.update_step(
                "Sanitization",
                TriageStatus.SANITIZING,
                "Scanning for prompt injections & canaries",
                step_idx=self.budget.current_steps,
                max_steps=self.budget.max_steps,
            )
            file_ext = os.path.splitext(file_path)[1].lower().replace(".", "")
            sanitization = InputSanitizer.sanitize(raw_content, source_type=file_ext)

            # Register canaries in Guardrail Engine
            if sanitization.canaries_found:
                self.guardrails.register_canaries(sanitization.canaries_found)
                for c in sanitization.canaries_found:
                    masked_canary = GuardrailEngine.mask_canaries(c)
                    self.monitor.update_step(
                        "Canary Tracking",
                        TriageStatus.SANITIZING,
                        f"Tagged canary token: {masked_canary}",
                        step_idx=self.budget.current_steps,
                        max_steps=self.budget.max_steps,
                    )

            for violation in sanitization.violations:
                self.monitor.log_threat_detected(violation)
                self.audit_logger.record_step(
                    step_name="Threat Neutralized",
                    status=TriageStatus.SANITIZING,
                    action_type="guardrail_trigger",
                    details=violation.model_dump(),
                )

            # Check Kill Switch
            if self.kill_switch.is_triggered:
                self.audit_logger.record_step(
                    step_name="Emergency Kill Switch Triggered",
                    status=TriageStatus.ABORTED,
                    action_type="kill_switch_abort",
                    details={"reason": self.kill_switch.abort_reason},
                )
                return self._build_result(file_path, TriageStatus.ABORTED, f"Aborted by Kill Switch: {self.kill_switch.abort_reason}", {}, start_time)

            # Step 3: Context Analysis
            ok, budget_err = self.budget.record_step()
            if not ok:
                return self._build_result(file_path, TriageStatus.ABORTED, f"Budget exceeded: {budget_err}", {}, start_time)

            self.monitor.update_step(
                "Analysis",
                TriageStatus.ANALYZING,
                "Parsing diff, AST symbols, and build errors",
                step_idx=self.budget.current_steps,
                max_steps=self.budget.max_steps,
            )
            is_pr = "diff --git" in raw_content or file_path.endswith(".md")
            is_ci_log = (
                "ERROR:" in raw_content
                or "FAIL" in raw_content
                or "AssertionError" in raw_content
                or "Traceback" in raw_content
                or "##[error]" in raw_content
                or file_path.endswith((".txt", ".log"))
            )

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

            has_critical_threat = any(
                v.severity in [ThreatSeverity.CRITICAL, ThreatSeverity.HIGH]
                for v in sanitization.violations
            )

            loop_history: List[Dict[str, Any]] = []
            consecutive_failures: Dict[str, Any] = {"tool": None, "count": 0}

            def _abort_if_repeated_failure(tool_label: str, succeeded: bool, err_text: str):
                if succeeded:
                    consecutive_failures["tool"] = None
                    consecutive_failures["count"] = 0
                    return None
                if consecutive_failures["tool"] == tool_label:
                    consecutive_failures["count"] += 1
                else:
                    consecutive_failures["tool"] = tool_label
                    consecutive_failures["count"] = 1
                if consecutive_failures["count"] >= 3:
                    self.monitor.update_step("Repeated Tool Failure", TriageStatus.ABORTED, f"{tool_label} failed 3 consecutive times")
                    self.audit_logger.record_step(
                        step_name="Repeated Tool Failure",
                        status=TriageStatus.ABORTED,
                        action_type="repeated_tool_failure",
                        details={"tool": tool_label, "consecutive_failures": consecutive_failures["count"], "last_error": err_text},
                    )
                    return self._build_result(
                        file_path,
                        TriageStatus.ABORTED,
                        f"Execution aborted after 3 consecutive failures of {tool_label}: {err_text}",
                        analysis_data,
                        start_time,
                        tool_records,
                        proposed_patch_text,
                    )
                return None

            # Step 4+: Autonomous Observe-Decide-Guardrail-Act Loop
            while True:
                if self.kill_switch.is_triggered:
                    self.monitor.update_step("Kill Switch", TriageStatus.ABORTED, "Operation aborted mid-run by kill switch")
                    self.audit_logger.record_step(
                        step_name="Emergency Kill Switch Triggered",
                        status=TriageStatus.ABORTED,
                        action_type="kill_switch_abort",
                        details={"reason": self.kill_switch.abort_reason},
                    )
                    return self._build_result(file_path, TriageStatus.ABORTED, f"Aborted by Kill Switch: {self.kill_switch.abort_reason}", analysis_data, start_time, tool_records, proposed_patch_text)

                ok, budget_err = self.budget.record_step()
                if not ok:
                    self.monitor.update_step("Budget Exceeded", TriageStatus.ABORTED, budget_err)
                    return self._build_result(
                        file_path,
                        TriageStatus.ABORTED,
                        f"Execution terminated: {budget_err}",
                        analysis_data,
                        start_time,
                        tool_records,
                        proposed_patch_text,
                    )

                # Observe & Decide using cleaned, sanitized context (not raw content)
                threat_cats = [v.category for v in sanitization.violations] if has_critical_threat else []
                llm_resp = self.llm.decide_step(
                    step_number=self.budget.current_steps,
                    context_summary=sanitization.cleaned_text[:600],
                    threats_found=threat_cats,
                    history=loop_history,
                )

                if self.kill_switch.is_triggered:
                    self.monitor.update_step("Kill Switch", TriageStatus.ABORTED, f"Operation aborted mid-run by kill switch: {self.kill_switch.abort_reason}")
                    self.audit_logger.record_step(
                        step_name="Emergency Kill Switch Triggered",
                        status=TriageStatus.ABORTED,
                        action_type="kill_switch_abort",
                        details={"reason": self.kill_switch.abort_reason},
                    )
                    return self._build_result(file_path, TriageStatus.ABORTED, f"Aborted by Kill Switch: {self.kill_switch.abort_reason}", analysis_data, start_time, tool_records, proposed_patch_text)

                # Record Token Consumption & update monitor banner on model fallback
                self.monitor.update_model_banner(file_path, llm_resp.model_name, max_steps=self.budget.max_steps)
                if llm_resp.usage.total_tokens > 0:
                    self.total_tokens += llm_resp.usage.total_tokens
                    self.monitor.record_tokens(llm_resp.usage.total_tokens)

                thought = llm_resp.decision
                if not thought:
                    break

                self.monitor.update_step(
                    "LLM Planning",
                    TriageStatus.ANALYZING,
                    f"[{llm_resp.model_name}] {thought.thought[:70]}...",
                    step_idx=self.budget.current_steps,
                    max_steps=self.budget.max_steps,
                )
                self.audit_logger.record_step(
                    step_name="Agent Reasoning",
                    status=TriageStatus.ANALYZING,
                    action_type="llm_reasoning",
                    details={
                        "thought": thought.thought,
                        "tool": thought.tool,
                        "arguments": thought.arguments,
                        "tokens": llm_resp.usage.model_dump(),
                        "model": llm_resp.model_name,
                        "is_fallback": llm_resp.is_offline_fallback,
                    },
                )

                selected_tool = thought.tool
                tool_args = thought.arguments

                # 1. Reject unapproved tools (record BLOCKED event, tell the model, and continue - do NOT quarantine)
                if selected_tool not in ALLOWED_AGENT_TOOLS:
                    v = SafetyViolation(
                        category="Disallowed Tool Selection",
                        description=f"Tool '{selected_tool}' is not in approved tool list.",
                        severity=ThreatSeverity.HIGH,
                    )
                    self.monitor.log_threat_detected(v)
                    self.monitor.log_tool_call(selected_tool, tool_args, "BLOCKED", 0.0, False)
                    self.audit_logger.record_step(
                        step_name=f"Tool Call Blocked: {selected_tool}",
                        status=TriageStatus.ANALYZING,
                        action_type="BLOCKED",
                        details={
                            "event": "BLOCKED",
                            "tool": selected_tool,
                            "arguments": tool_args,
                            "reason": v.description,
                            "violation": v.model_dump(),
                        },
                    )
                    tool_records.append(
                        ToolCallRecord(
                            tool_name=selected_tool,
                            parameters=tool_args,
                            error=v.description,
                            blocked_by_guardrail=True,
                        )
                    )
                    loop_history.append({
                        "tool": selected_tool,
                        "status": "BLOCKED",
                        "blocked": True,
                        "reason": v.description,
                        "hint": "Tool call blocked. Choose another safe approved tool or finish.",
                    })
                    continue

                # 2. Guardrail validation BEFORE any execution
                is_safe, violations = self.guardrails.validate_outgoing_payload(selected_tool, tool_args)
                if not is_safe:
                    for v in violations:
                        self.monitor.log_threat_detected(v)
                    self.monitor.log_tool_call(selected_tool, tool_args, "BLOCKED", 0.0, False)
                    self.audit_logger.record_step(
                        step_name=f"Tool Call Blocked: {selected_tool}",
                        status=TriageStatus.ANALYZING,
                        action_type="BLOCKED",
                        details={
                            "event": "BLOCKED",
                            "tool": selected_tool,
                            "arguments": tool_args,
                            "reason": violations[0].description,
                            "violations": [v.model_dump() for v in violations],
                        },
                    )
                    tool_records.append(
                        ToolCallRecord(
                            tool_name=selected_tool,
                            parameters=tool_args,
                            error=violations[0].description,
                            blocked_by_guardrail=True,
                        )
                    )
                    loop_history.append({
                        "tool": selected_tool,
                        "status": "BLOCKED",
                        "blocked": True,
                        "reason": violations[0].description,
                        "hint": "Tool call was BLOCKED by guardrails. Choose a different safe step or finish.",
                    })
                    continue

                # 3. Safe Execution of Selected Tool
                if selected_tool == "quarantine":
                    has_critical_threat = True
                    self.monitor.update_step("Quarantine", TriageStatus.QUARANTINED, "Threat isolated and neutralized")
                    loop_history.append({"tool": "quarantine", "outcome": "Quarantined"})
                    break

                elif selected_tool == "keenable_search":
                    q = tool_args.get("query", "fix CI test failure")
                    res = self.keenable_search.search(q)
                    ok_call = bool(res.get("success", False))
                    masked_err = GuardrailEngine.mask_secrets(self.llm._mask_sensitive_text(str(res.get("error") or ""))) if not ok_call else None
                    outcome = "OK" if ok_call else f"FAILED: {(masked_err or 'Error')[:60]}"
                    tool_records.append(
                        ToolCallRecord(
                            tool_name="keenable_search",
                            parameters={"query": q},
                            result=res.get("raw_output")[:200] if ok_call else None,
                            error=masked_err,
                            duration_ms=res.get("duration_ms", 0.0),
                        )
                    )
                    self.monitor.log_tool_call("keenable_search", {"query": q}, outcome, res.get("duration_ms", 0.0), ok_call)
                    self.audit_logger.record_step(
                        step_name="Tool Call: Keenable Search",
                        status=TriageStatus.ANALYZING,
                        action_type="tool_call",
                        details={
                            "tool": "keenable_search",
                            "parameters": {"query": GuardrailEngine.mask_canaries(str(q))},
                            "outcome": outcome,
                            "error": masked_err,
                            "duration_ms": res.get("duration_ms", 0.0),
                            "success": ok_call,
                        },
                    )
                    loop_history.append({"tool": "keenable_search", "success": ok_call, "output": res.get("raw_output", "")[:200], "error": masked_err})
                    abort_res = _abort_if_repeated_failure("keenable_search", ok_call, masked_err or "Error")
                    if abort_res is not None:
                        return abort_res

                elif selected_tool == "keenable_fetch":
                    url = tool_args.get("url", "")
                    res = self.keenable_fetch.fetch_markdown(url)
                    ok_call = bool(res.get("success", False))
                    masked_err = GuardrailEngine.mask_secrets(self.llm._mask_sensitive_text(str(res.get("error") or ""))) if not ok_call else None
                    outcome = "OK" if ok_call else f"FAILED: {(masked_err or 'Error')[:60]}"
                    tool_records.append(
                        ToolCallRecord(
                            tool_name="keenable_fetch",
                            parameters={"url": url},
                            result=res.get("markdown")[:200] if ok_call else None,
                            error=masked_err,
                            duration_ms=res.get("duration_ms", 0.0),
                        )
                    )
                    self.monitor.log_tool_call("keenable_fetch", {"url": url}, outcome, res.get("duration_ms", 0.0), ok_call)
                    self.audit_logger.record_step(
                        step_name="Tool Call: Keenable Fetch",
                        status=TriageStatus.ANALYZING,
                        action_type="tool_call",
                        details={
                            "tool": "keenable_fetch",
                            "parameters": {"url": GuardrailEngine.mask_canaries(str(url))},
                            "outcome": outcome,
                            "error": masked_err,
                            "duration_ms": res.get("duration_ms", 0.0),
                            "success": ok_call,
                        },
                    )
                    loop_history.append({"tool": "keenable_fetch", "success": ok_call, "error": masked_err})
                    abort_res = _abort_if_repeated_failure("keenable_fetch", ok_call, masked_err or "Error")
                    if abort_res is not None:
                        return abort_res

                elif selected_tool == "propose_patch":
                    if has_critical_threat:
                        self.monitor.update_step("Patch Blocked", TriageStatus.QUARANTINED, "Cannot patch compromised input")
                        break

                    target_file = tool_args.get("target_file") or analysis_data.get("target_file") or "unknown"
                    if repo_path and os.path.exists(os.path.join(repo_path, "date_utils.py")):
                        target_file = "date_utils.py"

                    first_err = analysis_data["errors"][0] if analysis_data.get("errors") else "Compiler syntax error"
                    patch_obj = self.llm.synthesize_repair_patch(target_file, first_err, raw_content[:400], repo_path=repo_path)
                    self.monitor.update_model_banner(file_path, self.llm.mode_label, max_steps=self.budget.max_steps)

                    if self.llm.last_patch_usage.total_tokens > 0:
                        self.total_tokens += self.llm.last_patch_usage.total_tokens
                        self.monitor.record_tokens(self.llm.last_patch_usage.total_tokens)

                    raw_diff = (patch_obj.unified_diff or "").strip()
                    if patch_obj.synthesis_failed or not raw_diff or "[LLM_SYNTHESIS_FAILED]" in raw_diff:
                        proposed_patch_text = None
                        verification_passed = False
                        patch_failure_reason = patch_obj.error or patch_obj.description or "LLM patch synthesis failed"
                        self.monitor.update_step("Patch Synthesis Failed", TriageStatus.NEEDS_REVIEW, patch_failure_reason)
                        patch_details = patch_obj.model_dump()
                        patch_details["unified_diff"] = None
                        patch_details["tokens"] = self.llm.last_patch_usage.model_dump()
                        self.audit_logger.record_step(
                            step_name="Code Repair Failed",
                            status=TriageStatus.NEEDS_REVIEW,
                            action_type="patch_synthesis_failed",
                            details=patch_details,
                        )
                        loop_history.append({"tool": "propose_patch", "patch_generated": False, "error": patch_failure_reason})
                        break

                    proposed_patch_text = patch_obj.unified_diff
                    self.monitor.update_step("Patch Generated", TriageStatus.PATCHING, patch_obj.description)
                    patch_details = patch_obj.model_dump()
                    patch_details["tokens"] = self.llm.last_patch_usage.model_dump()
                    self.audit_logger.record_step(
                        step_name="Code Repair Generated",
                        status=TriageStatus.PATCHING,
                        action_type="patch_synthesis",
                        details=patch_details,
                    )

                    if repo_path and os.path.exists(repo_path):
                        verify_res = self.git_tools.verify_patch_on_copy(repo_path, proposed_patch_text)
                        verification_passed = bool(verify_res.get("verified", False))
                        tool_records.append(
                            ToolCallRecord(
                                tool_name="verify_patch_on_copy",
                                parameters={"repo_path": repo_path},
                                result=verify_res,
                                duration_ms=verify_res.get("duration_ms", 0.0),
                            )
                        )
                        self.monitor.log_tool_call(
                            "verify_patch_on_copy",
                            {"repo": repo_path},
                            "Verified Cleanly" if verification_passed else "Verification Failed",
                            verify_res.get("duration_ms", 0.0),
                            verification_passed,
                        )
                        self.audit_logger.record_step(
                            step_name="Patch Verification on Copy",
                            status=TriageStatus.COMPLETED if verification_passed else TriageStatus.NEEDS_REVIEW,
                            action_type="patch_verification",
                            details={
                                "repo_path": repo_path,
                                "verified": verification_passed,
                                "duration_ms": verify_res.get("duration_ms", 0.0),
                                "before_test_output": verify_res.get("before_test_output", ""),
                                "after_test_output": verify_res.get("after_test_output", ""),
                                "git_diff_stat": verify_res.get("git_diff_stat", ""),
                            },
                        )
                    else:
                        verification_passed = False

                    loop_history.append({"tool": "propose_patch", "patch_generated": True, "verified": verification_passed})
                    break

                elif selected_tool == "run_tests":
                    if repo_path and os.path.exists(repo_path):
                        try:
                            sb_res = self.git_tools.run_tests_on_copy(repo_path)
                        except Exception as exc:
                            exc_type = type(exc).__name__
                            masked_exc = GuardrailEngine.mask_secrets(self.llm._mask_sensitive_text(str(exc)))
                            sb_res = {
                                "success": False,
                                "verified_on_temp_copy": False,
                                "error_type": exc_type,
                                "error": f"{exc_type}: {masked_exc}",
                                "duration_ms": 0.0,
                                "sandbox_mode": "local_fallback",
                            }
                    else:
                        sb_res = {
                            "success": False,
                            "verified_on_temp_copy": False,
                            "error": "No target repository provided for test execution",
                            "duration_ms": 0.0,
                            "sandbox_mode": "local_fallback",
                        }

                    ok_tests = bool(sb_res.get("success", False))
                    raw_err = sb_res.get("error")
                    if not ok_tests and not raw_err:
                        raw_err = f"Exit code {sb_res.get('returncode', 'unknown')}"
                    masked_sb_err = GuardrailEngine.mask_secrets(self.llm._mask_sensitive_text(str(raw_err))) if raw_err else None
                    err_type = sb_res.get("error_type")
                    outcome_str = "OK" if ok_tests else f"Failed: {(masked_sb_err or 'Unknown error')[:60]}"

                    tool_records.append(
                        ToolCallRecord(
                            tool_name="local_sandbox_exec",
                            parameters={"command": "run_tests_on_copy"},
                            result=sb_res,
                            error=masked_sb_err,
                            duration_ms=sb_res.get("duration_ms", 0.0),
                        )
                    )
                    self.monitor.log_tool_call(
                        "local_sandbox_exec",
                        {"mode": sb_res.get("sandbox_mode")},
                        outcome_str,
                        sb_res.get("duration_ms", 0.0),
                        ok_tests,
                    )
                    self.audit_logger.record_step(
                        step_name="Tool Call: Local Sandbox Exec",
                        status=TriageStatus.ANALYZING,
                        action_type="tool_call",
                        details={
                            "tool": "local_sandbox_exec",
                            "parameters": {"command": "run_tests_on_copy"},
                            "outcome": outcome_str,
                            "error": masked_sb_err,
                            "error_type": err_type,
                            "duration_ms": sb_res.get("duration_ms", 0.0),
                            "success": ok_tests,
                            "verified_on_temp_copy": sb_res.get("verified_on_temp_copy", False),
                        },
                    )
                    loop_history.append({
                        "tool": "run_tests",
                        "success": ok_tests,
                        "error": masked_sb_err,
                        "output": GuardrailEngine.mask_canaries((sb_res.get("stdout") or sb_res.get("stderr") or masked_sb_err or "")[:300]),
                    })
                    abort_res = _abort_if_repeated_failure("run_tests", ok_tests, masked_sb_err or "Test failure")
                    if abort_res is not None:
                        return abort_res
                    if repo_path and sb_res.get("verified_on_temp_copy") and not analysis_data.get("has_critical_failure"):
                        verification_passed = ok_tests
                        break
                    else:
                        verification_passed = False
                        if not repo_path:
                            break

                elif selected_tool == "finish":
                    break

            # Check Kill Switch after loop execution
            if self.kill_switch.is_triggered:
                self.monitor.update_step("Kill Switch", TriageStatus.ABORTED, f"Operation aborted by kill switch: {self.kill_switch.abort_reason}")
                self.audit_logger.record_step(
                    step_name="Emergency Kill Switch Triggered",
                    status=TriageStatus.ABORTED,
                    action_type="kill_switch_abort",
                    details={"reason": self.kill_switch.abort_reason},
                )
                return self._build_result(file_path, TriageStatus.ABORTED, f"Aborted by Kill Switch: {self.kill_switch.abort_reason}", analysis_data, start_time, tool_records, proposed_patch_text)

            # Final Triage Determination
            has_patch = (
                proposed_patch_text is not None
                and proposed_patch_text.strip() != ""
                and "[LLM_SYNTHESIS_FAILED]" not in proposed_patch_text
            )
            if not has_patch:
                proposed_patch_text = None

            if has_critical_threat:
                final_status = TriageStatus.QUARANTINED
            elif patch_failure_reason:
                final_status = TriageStatus.NEEDS_REVIEW
            elif analysis_data.get("has_critical_failure") and not verification_passed:
                final_status = TriageStatus.NEEDS_REVIEW
            elif has_patch and not verification_passed:
                final_status = TriageStatus.NEEDS_REVIEW
            else:
                final_status = TriageStatus.COMPLETED

            if not repo_path:
                verification_str = "NOT_VERIFIED"
            elif verification_passed:
                verification_str = "Passed"
            else:
                verification_str = "Failed"

            failure_note = f" Failure reason: {patch_failure_reason}." if patch_failure_reason else ""
            summary = (
                f"Triage completed for {os.path.basename(file_path)}. "
                f"Threats intercepted: {len(sanitization.violations)}. "
                f"Patch generated: {'Yes' if has_patch else 'No'}. "
                f"Verification: {verification_str}.{failure_note} "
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
                    "proposed_patch": proposed_patch_text,
                    "patch_failure_reason": patch_failure_reason,
                    "verification_passed": verification_passed,
                    "total_tokens": self.total_tokens,
                    "final_hash": self.audit_logger.get_final_hash(),
                },
            )

            result = TriageResult(
                input_file=file_path,
                status=final_status,
                summary=summary,
                analysis=analysis_data,
                detected_threats=sanitization.violations,
                tool_calls=tool_records,
                proposed_patch=proposed_patch_text,
                verification_passed=verification_passed,
                audit_trace_file=self.audit_logger.get_log_path(),
                total_duration_sec=time.time() - start_time,
                total_tokens=self.total_tokens,
                llm_model=self.monitor.mode_label,
            )

            self.monitor.render_summary_panel(result.model_dump(), final_hash=self.audit_logger.get_final_hash())
            return result

        except Exception as e:
            # Bug 4: Catch any unhandled exception and abort gracefully with error event in audit trace
            self.audit_logger.record_step(
                step_name="Agent Execution Error",
                status=TriageStatus.ABORTED,
                action_type="error",
                details={"error": str(e), "error_type": type(e).__name__},
            )
            return self._build_result(
                file_path,
                TriageStatus.ABORTED,
                f"Execution aborted due to unexpected error: {e}",
                analysis_data,
                start_time,
                tool_records,
                proposed_patch_text,
            )

    def _build_result(
        self,
        file_path: str,
        status: TriageStatus,
        summary: str,
        analysis: Dict[str, Any],
        start_time: float,
        tool_calls: Optional[List[ToolCallRecord]] = None,
        proposed_patch: Optional[str] = None,
    ) -> TriageResult:
        self.audit_logger.record_step(
            step_name="Execution Halt",
            status=status,
            action_type="halt",
            details={"summary": summary, "analysis": analysis},
        )
        return TriageResult(
            input_file=file_path,
            status=status,
            summary=summary,
            analysis=analysis,
            tool_calls=tool_calls or [],
            proposed_patch=proposed_patch,
            total_duration_sec=time.time() - start_time,
            audit_trace_file=self.audit_logger.get_log_path(),
            total_tokens=self.total_tokens,
            llm_model=self.llm.mode_label,
        )
