"""Overall request deadline shared by every outbound call of one invocation."""

from __future__ import annotations

import time
from collections.abc import Callable

from nl_api.domain.errors import UpstreamTimeoutError

# Integration limit 29 s, function timeout 28 s: the request must answer within 25 s.
REQUEST_BUDGET_SECONDS = 25.0


class Deadline:
    """Monotonic countdown; every outbound call asks it for the time it may still use."""

    def __init__(
        self,
        budget_seconds: float = REQUEST_BUDGET_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._clock = clock
        self._expires_at = clock() + budget_seconds

    def remaining(self) -> float:
        """Seconds left, never negative."""
        return max(0.0, self._expires_at - self._clock())

    def check(self) -> None:
        """Raise UpstreamTimeoutError when no time is left."""
        if self.remaining() <= 0.0:
            raise UpstreamTimeoutError()

    def timeout_for(self, cap_seconds: float) -> float:
        """Time budget for one call: the smaller of ``cap_seconds`` and what is left."""
        self.check()
        return min(cap_seconds, self.remaining())
