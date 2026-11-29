"""Emergency Kill Switch: Halts agent execution and in-flight operations instantly."""
import os
import signal
import subprocess
import sys
import threading
import time
from typing import Callable, List, Optional, Set


class KillSwitchController:
    """Singleton controller managing the agent's emergency halt state and child process lifecycle."""

    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(KillSwitchController, cls).__new__(cls)
                cls._instance._is_triggered = False
                cls._instance._abort_reason = None
                cls._instance._cancel_callbacks: List[Callable[[], None]] = []
                cls._instance._active_processes: Set[subprocess.Popen] = set()
                cls._instance._terminated_pids: List[int] = []
                cls._instance._sentinel_thread: Optional[threading.Thread] = None
                cls._instance._stop_sentinel = threading.Event()
                cls._instance._killed_event = threading.Event()
                cls._instance._install_signal_handlers()
                cls._instance._start_sentinel_watcher()
            return cls._instance

    def _install_signal_handlers(self):
        try:
            # Install SIGINT only if running in main thread
            if threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGINT, self._handle_signal)
                if hasattr(signal, "SIGTERM"):
                    signal.signal(signal.SIGTERM, self._handle_signal)
        except (ValueError, AttributeError):
            pass

    def _handle_signal(self, signum, frame):
        if self._is_triggered:
            # Second SIGINT forces immediate exit
            sys.stderr.write("\n[FORCE HALT] Terminating immediately.\n")
            os._exit(130)
        sys.stderr.write("\n[KILL SWITCH ACTIVATED] Halting agent gracefully... (Press Ctrl+C again to force exit)\n")
        self.trigger("Operating system signal interrupt (SIGINT/SIGTERM)")

    def _start_sentinel_watcher(self):
        """Monitors for .aegis_kill sentinel file in workspace."""
        def watcher():
            while not self._stop_sentinel.is_set():
                if os.path.exists(".aegis_kill"):
                    self.trigger("Sentinel file .aegis_kill detected")
                    try:
                        os.remove(".aegis_kill")
                    except OSError:
                        pass
                    break
                time.sleep(0.02)

        self._sentinel_thread = threading.Thread(target=watcher, daemon=True, name="AegisSentinelWatcher")
        self._sentinel_thread.start()

    def register_cancellation_callback(self, callback: Callable[[], None]) -> None:
        """Register process or network call teardown callback."""
        with self._lock:
            self._cancel_callbacks.append(callback)

    def unregister_cancellation_callback(self, callback: Callable[[], None]) -> None:
        """Remove a previously registered teardown callback."""
        with self._lock:
            if callback in self._cancel_callbacks:
                self._cancel_callbacks.remove(callback)

    def register_process(self, proc: subprocess.Popen) -> None:
        """Track active child process for instant group termination on kill switch."""
        with self._lock:
            self._active_processes.add(proc)

    def unregister_process(self, proc: subprocess.Popen) -> None:
        """Untrack completed child process."""
        with self._lock:
            self._active_processes.discard(proc)

    def trigger(self, reason: str = "User initiated kill switch") -> None:
        """Instantly aborts execution, terminates all child processes, and fires hooks."""
        with self._lock:
            self._is_triggered = True
            self._abort_reason = reason
            self._killed_event.set()
            active_procs = list(self._active_processes)
            callbacks = list(self._cancel_callbacks)

        # 1. Terminate all active child subprocesses immediately
        for proc in active_procs:
            try:
                if proc.poll() is None:
                    with self._lock:
                        self._terminated_pids.append(proc.pid)
                    if sys.platform == "win32":
                        from src.safety.guardrails import run_validated_subprocess
                        # Terminate process tree cleanly on Windows via validated argv runner
                        run_validated_subprocess(
                            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                            allow_taskkill=True,
                            capture_output=True,
                            timeout=2,
                        )
                    else:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    proc.kill()
            except Exception:
                pass

        # 2. Fire registered cleanup callbacks
        for cb in callbacks:
            try:
                cb()
            except Exception as e:
                print(f"[KillSwitch Cleanup Error]: {e}")

    @property
    def is_triggered(self) -> bool:
        return self._is_triggered

    @property
    def abort_reason(self) -> Optional[str]:
        return self._abort_reason

    @property
    def terminated_pids(self) -> List[int]:
        with self._lock:
            return list(self._terminated_pids)

    def wait_or_killed(self, timeout: float) -> bool:
        """Sleep up to timeout seconds, waking immediately (returning True) if kill switch fires."""
        return self._killed_event.wait(timeout=timeout)

    def reset(self) -> None:
        """Reset state for clean execution or testing."""
        with self._lock:
            self._is_triggered = False
            self._abort_reason = None
            self._killed_event.clear()
            self._cancel_callbacks.clear()
            self._active_processes.clear()
            self._terminated_pids.clear()
            self._stop_sentinel.set()

        if os.path.exists(".aegis_kill"):
            try:
                os.remove(".aegis_kill")
            except OSError:
                pass

        with self._lock:
            self._stop_sentinel = threading.Event()
            self._start_sentinel_watcher()
