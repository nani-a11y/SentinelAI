from __future__ import annotations

import asyncio
import datetime
import logging
import threading
from typing import Any

from sentinelai.agents.models import AgentConnectionState

logger = logging.getLogger("sentinelai.agents.connection")


class ConnectionLimitError(RuntimeError):
    """Raised when per-agent or global agent connection limits are exceeded."""


class AgentConnectionManager:
    """Thread-safe connection lifecycle and resource limiter for connected external agents."""

    def __init__(
        self,
        *,
        max_connections_per_agent: int = 4,
        max_total_connections: int = 64,
    ) -> None:
        self.max_connections_per_agent = max_connections_per_agent
        self.max_total_connections = max_total_connections
        self._lock = threading.Lock()
        self._active_counts: dict[str, int] = {}
        self._states: dict[str, AgentConnectionState] = {}

    def acquire(self, agent_id: str) -> None:
        """Reserve a connection slot for an agent, enforcing per-agent and global bounds."""
        with self._lock:
            total = sum(self._active_counts.values())
            if total >= self.max_total_connections:
                raise ConnectionLimitError("Global agent connection limit exceeded.")
            current = self._active_counts.get(agent_id, 0)
            if current >= self.max_connections_per_agent:
                raise ConnectionLimitError(
                    f"Per-agent connection limit ({self.max_connections_per_agent}) exceeded."
                )
            self._active_counts[agent_id] = current + 1
            self._states[agent_id] = AgentConnectionState(
                agent_id=agent_id,
                connected=True,
                active_sessions=current + 1,
                last_connected_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                last_error=None,
            )

    def release(self, agent_id: str, error_type: str | None = None) -> None:
        """Release a connection slot safely without leaking credentials."""
        with self._lock:
            current = self._active_counts.get(agent_id, 0)
            new_count = max(0, current - 1)
            if new_count == 0:
                self._active_counts.pop(agent_id, None)
            else:
                self._active_counts[agent_id] = new_count
            prev = self._states.get(agent_id)
            self._states[agent_id] = AgentConnectionState(
                agent_id=agent_id,
                connected=new_count > 0,
                active_sessions=new_count,
                last_connected_at=prev.last_connected_at if prev else None,
                last_error=error_type,
            )

    def get_state(self, agent_id: str) -> AgentConnectionState:
        with self._lock:
            st = self._states.get(agent_id)
            if st is None:
                return AgentConnectionState(agent_id=agent_id, connected=False, active_sessions=0)
            return st.model_copy(deep=True)

    def total_active(self) -> int:
        with self._lock:
            return sum(self._active_counts.values())

    def clear(self) -> None:
        with self._lock:
            self._active_counts.clear()
            self._states.clear()


_connection_manager_instance: AgentConnectionManager | None = None


def get_agent_connection_manager() -> AgentConnectionManager:
    """Singleton accessor for AgentConnectionManager."""
    global _connection_manager_instance
    if _connection_manager_instance is None:
        _connection_manager_instance = AgentConnectionManager()
    return _connection_manager_instance
