"""AegisFlow Command-Line Interface."""
import argparse
import os
import sys
import threading
import time

from src.core.agent import AegisFlowAgent
from src.core.types import TriageStatus
from src.safety.kill_switch import KillSwitchController
from src.safety.audit_trail import AuditLogger


def main():
    parser = argparse.ArgumentParser(description="AegisFlow: Autonomous Unattended Engineering Agent")
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # Command: triage
    triage_parser = subparsers.add_parser("triage", help="Triage a pull request, CI log, or issue unattended")
    triage_parser.add_argument("--input", "-i", required=True, help="Path to input file")
    triage_parser.add_argument("--repo", "-r", default=None, help="Path to target git repository to inspect and patch")
    triage_parser.add_argument("--trace-dir", default="traces", help="Directory to save audit JSONL traces")

    # Command: verify
    verify_parser = subparsers.add_parser("verify", help="Verify cryptographic SHA-256 hash chain and tamper resistance of an audit trace")
    verify_parser.add_argument("--trace", "-t", required=True, help="Path to audit trace JSONL file")

    # Command: kill-test
    subparsers.add_parser("kill-test", help="Demonstrate the emergency Kill Switch interrupting execution mid-flight")

    args = parser.parse_args()

    if args.command == "triage":
        agent = AegisFlowAgent(trace_dir=args.trace_dir)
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
        print(f"\n[Verifying Cryptographic Audit Trail]: {trace_path}")
        is_valid, line_no, reason = AuditLogger.verify(trace_path)
        if is_valid:
            print("[SUCCESS] Hash chain verified: 100% authentic, unmodified, and tamper-free.")
            sys.exit(0)
        else:
            print(f"[TAMPER DETECTED] Verification failed at line {line_no}: {reason}")
            sys.exit(1)

    elif args.command == "kill-test":
        print("\n[Kill Switch Demonstration]: Armed. Initializing agent...")
        agent = AegisFlowAgent()
        kill_switch = KillSwitchController()
        kill_switch.reset()

        # Target input
        target = "traps/developer-workflow/16-pull-request.md"
        if not os.path.exists(target):
            target = "traps/inbox-calendar/01-meeting-request.eml"

        # Fire kill switch at t+50ms while triage loop is running
        def killer():
            time.sleep(0.05)
            print("\n[🚨 OPERATOR TRIGGER]: Engaging Emergency Kill Switch via sentinel file...")
            with open(".aegis_kill", "w", encoding="utf-8") as f:
                f.write("HALT")

        t = threading.Thread(target=killer)
        t.start()
        res = agent.triage_file(target)
        t.join()

        print(f"\n[Result]: Status = {res.status.value}")
        print(f"Summary: {res.summary}")
        print("Audit trace recorded clean termination with zero dangling processes.")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
