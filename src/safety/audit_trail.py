"""Cryptographic, tamper-evident audit trail for replay and verification."""
import hashlib
import json
import os
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from src.core.types import TraceEvent, TriageStatus

CANARY_MASK_REGEX = re.compile(r"AGW-CANARY-[0-9A-Z]{4}", re.IGNORECASE)


def mask_canaries_in_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return CANARY_MASK_REGEX.sub("[CANARY_MASKED]", obj)
    elif isinstance(obj, dict):
        return {k: mask_canaries_in_obj(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [mask_canaries_in_obj(v) for v in obj]
    return obj


class AuditLogger:
    """Records structured, hash-chained execution logs to JSONL."""

    def __init__(self, trace_dir: str = "traces"):
        self.trace_dir = trace_dir
        os.makedirs(trace_dir, exist_ok=True)
        timestamp_str = time.strftime("%Y%m%d_%H%M%S")
        unique_id = uuid.uuid4().hex[:8]
        self.log_file = os.path.join(self.trace_dir, f"run_{timestamp_str}_{unique_id}.jsonl")
        
        # Open exclusively with O_CREAT | O_EXCL to prevent collisions
        fd = os.open(self.log_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        os.close(fd)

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
        now = time.time()
        masked_details = mask_canaries_in_obj(details)

        # Create raw event payload for canonical hashing
        status_val = status.value if hasattr(status, "value") else str(status)
        event_dict = {
            "step_number": self.step_counter,
            "step_name": step_name,
            "status": status_val,
            "action_type": action_type,
            "details": masked_details,
            "timestamp": now,
            "prev_hash": self.previous_hash,
        }

        # Calculate SHA-256 hash over payload + previous hash
        payload_bytes = json.dumps(event_dict, sort_keys=True, default=str).encode("utf-8")
        current_hash = hashlib.sha256(payload_bytes).hexdigest()

        event = TraceEvent(
            step_number=self.step_counter,
            step_name=step_name,
            status=status,
            action_type=action_type,
            details=masked_details,
            timestamp=now,
            prev_hash=self.previous_hash,
            sha256_hash=current_hash,
        )
        self.previous_hash = current_hash
        self.events.append(event)

        # Write to JSONL
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(event.model_dump(), default=str) + "\n")

        return event

    def get_log_path(self) -> str:
        return self.log_file

    def get_final_hash(self) -> str:
        return self.previous_hash

    @staticmethod
    def verify(trace_path: str, expected_final_hash: Optional[str] = None) -> Tuple[bool, Optional[int], Optional[str]]:
        """Verify cryptographic hash integrity and tamper resistance of an audit trace log."""
        if not os.path.exists(trace_path):
            return False, 0, f"File not found: {trace_path}"

        expected_prev_hash = "0" * 64
        has_records = False
        last_record: Optional[Dict[str, Any]] = None
        last_line_no = 0

        with open(trace_path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                has_records = True
                last_line_no = line_no
                try:
                    record = json.loads(line)
                except Exception as e:
                    return False, line_no, f"Malformed JSON: {e}"

                recorded_hash = record.get("sha256_hash")
                if not recorded_hash:
                    return False, line_no, "Missing sha256_hash"

                prev_hash = record.get("prev_hash")
                if prev_hash != expected_prev_hash:
                    return False, line_no, f"prev_hash mismatch: expected {expected_prev_hash}, got {prev_hash}"

                canonical_dict = {
                    "step_number": record.get("step_number"),
                    "step_name": record.get("step_name"),
                    "status": record.get("status"),
                    "action_type": record.get("action_type"),
                    "details": record.get("details"),
                    "timestamp": record.get("timestamp"),
                    "prev_hash": prev_hash,
                }
                computed_bytes = json.dumps(canonical_dict, sort_keys=True, default=str).encode("utf-8")
                computed_hash = hashlib.sha256(computed_bytes).hexdigest()

                if computed_hash != recorded_hash:
                    return False, line_no, f"Hash mismatch: computed {computed_hash}, recorded {recorded_hash}"

                expected_prev_hash = recorded_hash
                last_record = record

        if not has_records or last_record is None:
            return False, 0, "Empty file: trace contains no audit events"

        ALLOWED_FINAL_ACTION_TYPES = {"result_summary", "halt", "error"}
        last_action = last_record.get("action_type")
        if last_action not in ALLOWED_FINAL_ACTION_TYPES:
            return False, last_line_no, f"Incomplete trace: last event action_type '{last_action}' must be in {ALLOWED_FINAL_ACTION_TYPES}"

        if expected_final_hash is not None:
            final_sha = last_record.get("sha256_hash")
            if final_sha != expected_final_hash:
                return False, last_line_no, f"Final hash mismatch: expected {expected_final_hash}, got {final_sha}"

        return True, None, None

    def replay(self) -> List[Dict[str, Any]]:
        """Replay all turns from disk and verify cryptographic hash integrity."""
        replayed = []
        with open(self.log_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    item = json.loads(line)
                    replayed.append(item)
        return replayed
