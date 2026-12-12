"""In-process event subscription and dispatching for real-time terminal monitoring."""

import threading
from typing import Callable, List
from agentaction_gateway.schemas import AuditRecord

DecisionListener = Callable[[AuditRecord], None]

_listeners: List[DecisionListener] = []
_lock = threading.Lock()


def register_decision_listener(listener: DecisionListener) -> None:
    """Register a callback to receive real-time authorization decisions."""
    with _lock:
        if listener not in _listeners:
            _listeners.append(listener)


def unregister_decision_listener(listener: DecisionListener) -> None:
    """Unregister a previously registered callback."""
    with _lock:
        if listener in _listeners:
            _listeners.remove(listener)


def clear_decision_listeners() -> None:
    """Clear all registered callbacks."""
    with _lock:
        _listeners.clear()


def emit_decision_event(record: AuditRecord) -> None:
    """Dispatch an authorization decision to all registered listeners."""
    with _lock:
        current_listeners = list(_listeners)
    for listener in current_listeners:
        try:
            listener(record)
        except Exception:
            # Prevent a failing UI/listener from interrupting core gateway processing
            pass
