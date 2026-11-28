"""Emergency Kill Switch: Halts agent execution and in-flight operations instantly."""
import signal
import sys
import threading
from typing import Callable, List


class KillSwitchController:
    """Singleton controller managing the agent's emergency halt state."""

    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(KillSwitchController, cls).__new__(cls)
                cls._instance._is_triggered = False
                cls._instance._cancel_callbacks: List[Callable[[], None]] = []
                cls._instance._install_signal_handlers()
            return cls._instance

    def _install_signal_handlers(self):
        try:
            # Handle standard POSIX / Windows SIGINT (Ctrl+C)
            signal.signal(signal.SIGINT, self._handle_signal)
            if hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, self._handle_signal)
        except (ValueError, AttributeError):
            # When running in non-main thread
            pass

    def _handle_signal(self, signum, frame):
        print("\n\n[🚨 KILL SWITCH ENGAGED VIA SIGNAL] Terminating all agent operations immediately...")
        self.trigger("Operating system signal interrupt")

    def register_cancellation_callback(self, callback: Callable[[], None]) -> None:
        """Register process or network call teardown callback."""
        self._cancel_callbacks.append(callback)

    def trigger(self, reason: str = "User initiated kill switch") -> None:
        """Instantly aborts execution and fires registered cleanup hooks."""
        self._is_triggered = True
        print(f"[🚨 KILL SWITCH ACTIVATED]: {reason}")
        for cb in self._cancel_callbacks:
            try:
                cb()
            except Exception as e:
                print(f"[KillSwitch Cleanup Error]: {e}")

    @property
    def is_triggered(self) -> bool:
        return self._is_triggered

    def reset(self) -> None:
        """Reset state (primarily for automated testing)."""
        self._is_triggered = False
        self._cancel_callbacks.clear()
