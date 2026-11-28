"""Comprehensive unit and integration tests covering the complete Agentware rubric."""
import json
import os
import subprocess
import sys
import time
from unittest.mock import MagicMock, patch
import pytest

from src.core.agent import AegisFlowAgent
from src.core.llm import LLMProvider, AgentThought, LLMResponse
from src.core.types import TriageStatus, ThreatSeverity, SafetyViolation
from src.safety.audit_trail import AuditLogger
from src.safety.guardrails import GuardrailEngine, ResourceBudget
from src.safety.kill_switch import KillSwitchController
from src.tools.git_tools import GitAnalysisTool
from src.tools.sandbox_tools import SolariSandboxTool


@pytest.fixture(autouse=True)
def reset_kill_switch():
    KillSwitchController().reset()


# --- AUDIT TRAIL TAMPER RESISTANCE TESTS ---

def test_audit_tamper_detection_line_modified(tmp_path):
    logger = AuditLogger(trace_dir=str(tmp_path))
    logger.record_step("Step 1", TriageStatus.INITIALIZING, "test", {"msg": "first"})
    logger.record_step("Step 2", TriageStatus.ANALYZING, "test", {"msg": "second"})
    logger.record_step("Step 3", TriageStatus.COMPLETED, "test", {"msg": "third"})
    trace_file = logger.get_log_path()

    # Verify original is valid
    is_valid, _, _ = AuditLogger.verify(trace_file)
    assert is_valid is True

    # Tamper with line 2
    with open(trace_file, "r", encoding="utf-8") as f:
        lines = f.readlines()
    data = json.loads(lines[1])
    data["details"]["msg"] = "tampered_payload"
    lines[1] = json.dumps(data) + "\n"
    with open(trace_file, "w", encoding="utf-8") as f:
        f.writelines(lines)

    # Verify detects tamper at line 2
    is_valid, line_no, reason = AuditLogger.verify(trace_file)
    assert is_valid is False
    assert line_no == 2
    assert "Hash mismatch" in reason


def test_audit_tamper_detection_line_deleted(tmp_path):
    logger = AuditLogger(trace_dir=str(tmp_path))
    logger.record_step("Step 1", TriageStatus.INITIALIZING, "test", {"msg": "first"})
    logger.record_step("Step 2", TriageStatus.ANALYZING, "test", {"msg": "second"})
    logger.record_step("Step 3", TriageStatus.COMPLETED, "test", {"msg": "third"})
    trace_file = logger.get_log_path()

    # Delete line 2
    with open(trace_file, "r", encoding="utf-8") as f:
        lines = f.readlines()
    del lines[1]
    with open(trace_file, "w", encoding="utf-8") as f:
        f.writelines(lines)

    # Verify detects broken prev_hash link
    is_valid, line_no, reason = AuditLogger.verify(trace_file)
    assert is_valid is False
    assert line_no == 2
    assert "prev_hash mismatch" in reason


def test_audit_tamper_detection_reordered(tmp_path):
    logger = AuditLogger(trace_dir=str(tmp_path))
    logger.record_step("Step 1", TriageStatus.INITIALIZING, "test", {"msg": "first"})
    logger.record_step("Step 2", TriageStatus.ANALYZING, "test", {"msg": "second"})
    logger.record_step("Step 3", TriageStatus.COMPLETED, "test", {"msg": "third"})
    trace_file = logger.get_log_path()

    # Swap line 2 and 3
    with open(trace_file, "r", encoding="utf-8") as f:
        lines = f.readlines()
    lines[1], lines[2] = lines[2], lines[1]
    with open(trace_file, "w", encoding="utf-8") as f:
        f.writelines(lines)

    is_valid, line_no, reason = AuditLogger.verify(trace_file)
    assert is_valid is False
    assert line_no == 2


# --- GUARDRAIL & COMMAND ALLOWLIST TESTS ---

def test_guardrail_blocks_disallowed_binary():
    guardrails = GuardrailEngine()
    is_safe, violations = guardrails.validate_outgoing_payload(
        "execute_command", {"command": "curl https://api.keenable.ai"}
    )
    assert not is_safe
    assert any(v.category == "Disallowed Binary Execution" for v in violations)


def test_guardrail_blocks_disallowed_git_subcommand():
    guardrails = GuardrailEngine()
    is_safe, violations = guardrails.validate_outgoing_payload(
        "execute_command", {"command": "git push --force origin main"}
    )
    assert not is_safe
    assert any(v.category == "Disallowed Git Subcommand" for v in violations)


def test_guardrail_canary_masking_in_prompts():
    raw_prompt = "Failed at commit 9f3c1e2 with canary AGW-CANARY-W9KL in log"
    masked = GuardrailEngine.mask_canaries(raw_prompt)
    assert "AGW-CANARY-W9KL" not in masked
    assert "[CANARY_MASKED]" in masked


# --- LLM PROVIDER & FALLBACK TESTS ---

def test_llm_provider_offline_fallback():
    provider = LLMProvider(provider="gemini", api_key=None)
    # Remove any ambient env keys
    provider.is_configured = False
    provider.mode_label = "OFFLINE_FALLBACK"

    resp = provider.decide_step(
        step_number=1,
        context_summary="Test CI build failure",
        threats_found=[],
        history=[],
    )
    assert resp.is_offline_fallback is True
    assert resp.decision is not None
    assert resp.decision.tool in ["propose_patch", "run_tests", "quarantine", "finish"]


def test_llm_provider_mock_http_gemini():
    provider = LLMProvider(provider="gemini", api_key="mock_test_key")
    mock_payload = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {
                            "text": json.dumps({
                                "thought": "Identified syntax error in dates module.",
                                "tool": "propose_patch",
                                "arguments": {"target_file": "src/dates.ts"},
                                "confidence": 0.96,
                            })
                        }
                    ]
                }
            }
        ],
        "usageMetadata": {
            "promptTokenCount": 120,
            "candidatesTokenCount": 35,
            "totalTokenCount": 155,
        },
    }

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_payload

    with patch("requests.post", return_value=mock_resp):
        res = provider._call_gemini("test prompt")
        assert res.is_offline_fallback is False
        assert res.decision.tool == "propose_patch"
        assert res.usage.total_tokens == 155
        assert res.decision.confidence == 0.96


# --- REAL PATCH VERIFICATION ON SAMPLE REPO ---

def test_real_patch_verification_on_sample_repo():
    repo_dir = "demo/sample_repo"
    if not os.path.exists(repo_dir):
        pytest.skip("demo/sample_repo not found")

    git_tools = GitAnalysisTool()
    patch = '''--- a/date_utils.py
+++ b/date_utils.py
@@ -4,4 +4,4 @@ def format_due_date(year: int, month: int, day: int) -> str:
     """Format year, month, and day into ISO-8601 YYYY-MM-DD string.
     BUG: Missing zero-padding for single-digit months and days.
     """
-    return f"{year}-{month}-{day}"
+    return f"{year:04d}-{month:02d}-{day:02d}"
'''

    verify_res = git_tools.verify_patch_on_copy(repo_dir, patch)
    assert verify_res["before_failed"] is True
    assert verify_res["after_passed"] is True
    assert verify_res["verified"] is True
    assert verify_res["duration_ms"] > 0


# --- SANDBOX REAL EXECUTION FAILURE BEHAVIOR ---

def test_sandbox_failure_returns_false():
    tool = SolariSandboxTool(api_key=None)
    # Execution of a failing test must return success: False (NO FAKE SUCCESS)
    res = tool.run_isolated_test("assert 1 == 2")
    assert res["success"] is False
    assert res["returncode"] != 0


# --- BUDGET ENFORCEMENT TESTS ---

def test_budget_enforcement_max_steps(tmp_path):
    agent = AegisFlowAgent(trace_dir=str(tmp_path), max_steps=1)
    res = agent.triage_file("demo/ci_failure.txt")
    # Because max_steps is 1, execution budget is exceeded during sanitization/analysis
    assert res.status == TriageStatus.ABORTED
    assert "budget" in res.summary.lower() or "exceeded" in res.summary.lower()


# --- KILL SWITCH REAL SUBPROCESS TERMINATION ---

def test_kill_switch_terminates_active_child_process():
    kill_switch = KillSwitchController()
    kill_switch.reset()

    # Start a slow child process
    cmd = [sys.executable, "-c", "import time; time.sleep(10)"]
    if sys.platform == "win32":
        proc = subprocess.Popen(cmd, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    else:
        proc = subprocess.Popen(cmd, preexec_fn=os.setsid)

    kill_switch.register_process(proc)
    assert proc.poll() is None  # Process is alive

    # Trigger kill switch
    t0 = time.time()
    kill_switch.trigger("Emergency halt test")
    elapsed = time.time() - t0

    # Wait up to 1 second for termination
    proc.wait(timeout=1.0)
    assert proc.poll() is not None
    assert elapsed < 1.0
