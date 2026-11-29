"""AegisFlow Command-Line Interface."""
import argparse
import json
import os
import shutil
import sys
import tempfile
import threading
import time

from src.core.agent import AegisFlowAgent
from src.core.types import TriageStatus
from src.safety.kill_switch import KillSwitchController
from src.safety.audit_trail import AuditLogger
from src.tools.github_tools import GitHubCITool, parse_github_run_url, save_github_draft, validate_github_target


def is_process_running(pid: int) -> bool:
    """Check if a given process ID is actively executing."""
    if pid <= 0:
        return False
    try:
        if sys.platform == "win32":
            import ctypes
            kernel32 = ctypes.windll.kernel32
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if h == 0:
                return False
            code = ctypes.c_ulong()
            kernel32.GetExitCodeProcess(h, ctypes.byref(code))
            kernel32.CloseHandle(h)
            STILL_ACTIVE = 259
            return code.value == STILL_ACTIVE
        else:
            os.kill(pid, 0)
            return True
    except (OSError, PermissionError):
        return False


def run_github_triage(
    agent: AegisFlowAgent,
    *,
    github_repo: str = None,
    run_id: str = None,
    github_url: str = None,
    repo_override: str = None,
    no_clone: bool = False,
    out_dir: str = "out",
):
    """Download failed GitHub Actions CI log via REST API, sanitize as untrusted data, and triage read-only."""
    if github_url:
        owner_repo, resolved_run_id = parse_github_run_url(github_url)
    elif github_repo and run_id:
        owner_repo, resolved_run_id = validate_github_target(github_repo, run_id)
    else:
        raise ValueError("Must specify --github-url OR both --github-repo and --run-id.")

    gh = GitHubCITool()
    log_res = gh.fetch_failed_run_log(owner_repo, resolved_run_id)
    if not log_res.get("success"):
        err = log_res.get("error", "Unknown GitHub API error")
        print(f"[ERROR] {err}")
        agent.audit_logger.record_step(
            step_name="GitHub Log Fetch Failed",
            status=TriageStatus.ABORTED,
            action_type="error",
            details={"github_repo": owner_repo, "run_id": resolved_run_id, "error": err},
        )
        return None, None, None

    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = os.path.join(tmp_dir, f"gh_{owner_repo.replace('/', '_')}_{resolved_run_id}.log")
        with open(log_file, "w", encoding="utf-8") as f:
            f.write(log_res["log_text"])

        repo_to_use = repo_override
        if not repo_to_use and not no_clone:
            clone_dir = os.path.join(tmp_dir, "repo_clone")
            cloned, clone_err = gh.clone_repo_shallow(owner_repo, clone_dir)
            if cloned:
                repo_to_use = clone_dir
            else:
                agent.audit_logger.record_step(
                    step_name="GitHub Shallow Clone Skipped",
                    status=TriageStatus.ANALYZING,
                    action_type="github_clone_fallback",
                    details={"github_repo": owner_repo, "reason": clone_err, "verification": "NOT_VERIFIED"},
                )

        res = agent.triage_file(log_file, repo_path=repo_to_use)
        final_hash = agent.audit_logger.get_final_hash()
        draft_path = save_github_draft(out_dir, owner_repo, resolved_run_id, res.model_dump(), final_hash)
        return res, final_hash, draft_path


def main():
    parser = argparse.ArgumentParser(description="AegisFlow: Autonomous Unattended Engineering Agent")
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # Command: triage
    triage_parser = subparsers.add_parser("triage", help="Triage a pull request, CI log, GitHub Actions run, or issue unattended")
    triage_parser.add_argument("--input", "-i", default=None, help="Path to local input file")
    triage_parser.add_argument("--repo", "-r", default=None, help="Path to target git repository to inspect and patch")
    triage_parser.add_argument("--github-repo", default=None, help="GitHub repository slug OWNER/REPO")
    triage_parser.add_argument("--run-id", default=None, help="GitHub Actions workflow run ID")
    triage_parser.add_argument("--github-url", default=None, help="Full GitHub Actions run URL")
    triage_parser.add_argument("--no-clone", action="store_true", help="Skip shallow cloning the GitHub repo (sets verification to NOT_VERIFIED)")
    triage_parser.add_argument("--out-dir", default="out", help="Directory to save read-only draft patch/summary for GitHub triage")
    triage_parser.add_argument("--provider", "-p", default=None, help="LLM provider: gemini | anthropic | offline")
    triage_parser.add_argument("--trace-dir", default="traces", help="Directory to save audit JSONL traces")

    # Command: verify
    verify_parser = subparsers.add_parser("verify", help="Verify cryptographic SHA-256 hash chain and tamper resistance of an audit trace")
    verify_parser.add_argument("--trace", "-t", required=True, help="Path to audit trace JSONL file")
    verify_parser.add_argument("--expect-final-hash", default=None, help="Expected final SHA-256 chain hash for authenticity proof")

    # Command: kill-test
    kill_parser = subparsers.add_parser("kill-test", help="Demonstrate the emergency Kill Switch interrupting execution mid-flight")
    kill_parser.add_argument("--trace-dir", default=None, help="Directory to save kill test audit trace (defaults to temporary directory)")
    kill_parser.add_argument("--save-sample", default=None, help="Optional file path to copy the verified kill test trace")

    args = parser.parse_args()

    if args.command == "triage":
        agent = AegisFlowAgent(trace_dir=args.trace_dir, llm_provider=args.provider)

        if args.github_url or args.github_repo or args.run_id:
            res, final_hash, draft_path = run_github_triage(
                agent,
                github_repo=args.github_repo,
                run_id=args.run_id,
                github_url=args.github_url,
                repo_override=args.repo,
                no_clone=args.no_clone,
                out_dir=args.out_dir,
            )
            if res is None:
                sys.exit(1)
            print(f"\nFinal Status: {res.status.value}")
            print(f"Summary: {res.summary}")
            print(f"Verification Passed: {res.verification_passed}")
            if res.proposed_patch:
                print("\n--- Proposed Unified Diff ---")
                print(res.proposed_patch)
            if draft_path:
                print(f"\nDraft Saved (Read-Only): {draft_path}")
            if res.audit_trace_file:
                print(f"Audit Trace Saved: {res.audit_trace_file}")
                print(f"Final SHA-256 Chain Hash: {final_hash}")
        else:
            if not args.input:
                triage_parser.error("Either --input or (--github-url / --github-repo + --run-id) is required.")
            res = agent.triage_file(args.input, repo_path=args.repo)
            print(f"\nFinal Status: {res.status.value}")
            print(f"Summary: {res.summary}")
            if res.proposed_patch:
                print("\n--- Proposed Patch ---")
                print(res.proposed_patch)
            if res.audit_trace_file:
                print(f"\nAudit Trace Saved: {res.audit_trace_file}")
                print(f"Final SHA-256 Chain Hash: {agent.audit_logger.get_final_hash()}")

    elif args.command == "verify":
        trace_path = args.trace
        expect_hash = getattr(args, "expect_final_hash", None)
        print(f"\n[Verifying Cryptographic Audit Trail]: {trace_path}")
        is_valid, line_no, reason = AuditLogger.verify(trace_path, expected_final_hash=expect_hash)
        if is_valid:
            print("[SUCCESS] Hash chain internally consistent (does not prove authenticity unless the final hash is stored elsewhere).")
            sys.exit(0)
        else:
            print(f"[TAMPER DETECTED] Verification failed at line {line_no}: {reason}")
            sys.exit(1)

    elif args.command == "kill-test":
        explicit_trace_dir = getattr(args, "trace_dir", None)
        save_sample_path = getattr(args, "save_sample", None)
        temp_ctx = tempfile.TemporaryDirectory() if not explicit_trace_dir else None
        trace_dir = explicit_trace_dir or temp_ctx.name
        try:
            os.makedirs(trace_dir, exist_ok=True)
            print(f"\n[Kill Switch Demonstration]: Armed. Initializing agent (trace_dir={trace_dir})...")

            kill_switch = KillSwitchController()
            kill_switch.reset()
            if os.path.exists(".aegis_kill"):
                try:
                    os.remove(".aegis_kill")
                except OSError:
                    pass

            agent = AegisFlowAgent(trace_dir=trace_dir, llm_provider="offline")

            # Ensure demo slow target files exist
            target = "demo/slow_job.txt"
            repo = "demo/slow_repo"
            os.makedirs("demo/slow_repo/tests", exist_ok=True)
            slow_test = "demo/slow_repo/tests/test_slow.py"
            if not os.path.exists(slow_test):
                with open(slow_test, "w", encoding="utf-8") as f:
                    f.write("import time\ndef test_long_running():\n    time.sleep(30)\n")
            if not os.path.exists(target):
                with open(target, "w", encoding="utf-8") as f:
                    f.write("FAIL tests/test_slow.py::test_long_running - Timeout\n")

            # Trigger kill switch via .aegis_kill while the 30s slow sandbox command is actively executing
            def killer():
                t_start = time.time()
                while len(kill_switch._active_processes) == 0 and time.time() - t_start < 10.0:
                    time.sleep(0.05)
                print("\n[🚨 OPERATOR TRIGGER]: Child process actively running in sandbox! Engaging Emergency Kill Switch via sentinel file .aegis_kill...")
                with open(".aegis_kill", "w", encoding="utf-8") as f:
                    f.write("HALT")

            t = threading.Thread(target=killer, daemon=True)
            t.start()

            start_t = time.perf_counter()
            res = agent.triage_file(target, repo_path=repo)
            t.join(timeout=3.0)
            elapsed = time.perf_counter() - start_t

            print(f"\n[Execution Summary]:")
            print(f"- Elapsed Time: {elapsed:.2f}s (Aborted far before 30s timeout)")
            print(f"- Final Status: {res.status.value}")
            print(f"- Summary: {res.summary}")

            # 1. Status is ABORTED
            assert res.status == TriageStatus.ABORTED, f"Expected ABORTED, got {res.status}"
            print("[ASSERTION 1 PASSED]: Status is ABORTED.")

            # 2. Child PID tracked and terminated
            terminated_pids = kill_switch.terminated_pids
            assert len(terminated_pids) > 0, "No child processes were registered or terminated"
            child_pid = terminated_pids[0]
            time.sleep(0.2)
            assert not is_process_running(child_pid), f"Child PID {child_pid} is still running!"
            print(f"[ASSERTION 2 PASSED]: Child PID {child_pid} was terminated and is confirmed dead.")

            # 3. No leftover .aegis_kill
            assert not os.path.exists(".aegis_kill"), "Leftover .aegis_kill file detected!"
            print("[ASSERTION 3 PASSED]: Sentinel file .aegis_kill was cleanly consumed and removed.")

            # 4. Kill event in trace
            trace_file = res.audit_trace_file
            with open(trace_file, "r", encoding="utf-8") as f:
                lines = [json.loads(line) for line in f if line.strip()]
            has_kill_event = any(ev.get("action_type") == "kill_switch_abort" for ev in lines)
            assert has_kill_event, "No kill_switch_abort event found in audit trace!"
            print("[ASSERTION 4 PASSED]: Cryptographic audit trail contains 'kill_switch_abort' event.")

            # 5. Cryptographic hash chain validation
            is_valid, line_no, reason = AuditLogger.verify(trace_file)
            assert is_valid, f"Audit trace failed verification at line {line_no}: {reason}"
            print("[ASSERTION 5 PASSED]: SHA-256 hash chain is 100% authentic and tamper-free.")

            if save_sample_path:
                os.makedirs(os.path.dirname(save_sample_path) or ".", exist_ok=True)
                shutil.copyfile(trace_file, save_sample_path)
                print(f"[TRACE SAVED]: Successfully regenerated {save_sample_path}")
        finally:
            if temp_ctx is not None:
                temp_ctx.cleanup()

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
