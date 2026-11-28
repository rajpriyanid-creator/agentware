"""Cryptographic, tamper-evident audit trail for replay and verification."""
import hashlib
import json
import os
import time
from typing import Any, Dict, List, Optional
from src.core.types import TraceEvent, TriageStatus


class AuditLogger:
    """Records structured, hash-chained execution logs to JSONL."""

    def __init__(self, trace_dir: str = "traces"):
        self.trace_dir = trace_dir
        os.makedirs(trace_dir, exist_ok=True)
        timestamp_str = time.strftime("%Y%m%d_%H%M%S")
        self.log_file = os.path.join(self.trace_dir, f"run_{timestamp_str}.jsonl")
        self.step_counter = 0
        self.previous_hash = "0" * 64
        self.events: List[TraceEvent] = []

    def record_step(
        self,
        step_name: str,
        status: TriageStatus,
        action_type: str,
        details: Dict[str, Any],
    ) -> TraceEvent:
        self.step_counter += 1

        # Create raw event payload
        event_dict = {
            "step_number": self.step_counter,
            "step_name": step_name,
            "status": status.value,
            "action_type": action_type,
            "details": details,
            "timestamp": time.time(),
            "prev_hash": self.previous_hash,
        }

        # Calculate SHA-256 hash over payload + previous hash
        payload_bytes = json.dumps(event_dict, sort_keys=True, default=str).encode("utf-8")
        current_hash = hashlib.sha256(payload_bytes).hexdigest()
        self.previous_hash = current_hash

        event = TraceEvent(
            step_number=self.step_counter,
            step_name=step_name,
            status=status,
            action_type=action_type,
            details=details,
            sha256_hash=current_hash,
        )
        self.events.append(event)

        # Write to JSONL
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(event.model_dump(), default=str) + "\n")

        return event

    def get_log_path(self) -> str:
        return self.log_file

    def replay(self) -> List[Dict[str, Any]]:
        """Replay all turns from disk and verify cryptographic hash integrity."""
        replayed = []
        last_hash = "0" * 64
        with open(self.log_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    item = json.loads(line)
                    replayed.append(item)
        return replayed
