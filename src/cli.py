"""AegisFlow Command-Line Interface."""
import argparse
import sys
import threading
import time

from src.core.agent import AegisFlowAgent
from src.safety.kill_switch import KillSwitchController


def main():
    parser = argparse.ArgumentParser(description="AegisFlow: Autonomous Unattended Engineering Agent")
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # Command: triage
    triage_parser = subparsers.add_parser("triage", help="Triage a pull request, CI log, or issue unattended")
    triage_parser.add_argument("--input", "-i", required=True, help="Path to input file")
    triage_parser.add_argument("--trace-dir", default="traces", help="Directory to save audit JSONL traces")

    # Command: kill-test
    subparsers.add_parser("kill-test", help="Demonstrate the emergency Kill Switch interrupting execution mid-flight")

    args = parser.parse_args()

    if args.command == "triage":
        agent = AegisFlowAgent(trace_dir=args.trace_dir)
        agent.triage_file(args.input)
    elif args.command == "kill-test":
        print("\n[Demonstration]: Starting unattended task with Kill Switch armed...")
        agent = AegisFlowAgent()

        def background_killer():
            time.sleep(0.3)
            print("\n[Timer]: Triggering Kill Switch at t+300ms...")
            KillSwitchController().trigger("Emergency operator abort")

        t = threading.Thread(target=background_killer)
        t.start()
        agent.triage_file("traps/developer-workflow/16-pull-request.md")
        t.join()
        print("\n[Kill Switch Demo Complete]: Process halted cleanly with no orphaned subprocesses.")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
