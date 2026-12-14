"""Thread-safe dual token-bucket rate limiter (RPM + TPM) for Bedrock spend guardrails."""

from __future__ import annotations

import os
import threading
import time
from typing import Optional


class RateLimitExceededError(RuntimeError):
    """Raised when a Bedrock request cannot acquire an RPM/TPM permit within max_wait_s."""


class TokenBucketRateLimiter:
    """Enforces Requests-Per-Minute (RPM) and Tokens-Per-Minute (TPM) ceilings."""

    def __init__(
        self,
        max_rpm: Optional[int] = None,
        max_tpm: Optional[int] = None,
        max_wait_s: Optional[float] = None,
    ) -> None:
        self.max_rpm = int(max_rpm if max_rpm is not None else os.getenv("FINOPS_MAX_RPM", "60"))
        self.max_tpm = int(max_tpm if max_tpm is not None else os.getenv("FINOPS_MAX_TPM", "120000"))
        self.max_wait_s = float(
            max_wait_s if max_wait_s is not None else os.getenv("FINOPS_RATE_LIMIT_MAX_WAIT_S", "15.0")
        )

        self._lock = threading.Lock()
        self._req_tokens = float(self.max_rpm)
        self._tok_tokens = float(self.max_tpm)
        self._last_refill = time.monotonic()

        self.total_requests = 0
        self.throttled_requests = 0

    def _refill_locked(self, now: float) -> None:
        elapsed = max(0.0, now - self._last_refill)
        if elapsed <= 0.0:
            return
        if self.max_rpm > 0:
            self._req_tokens = min(
                float(self.max_rpm),
                self._req_tokens + elapsed * (self.max_rpm / 60.0),
            )
        if self.max_tpm > 0:
            self._tok_tokens = min(
                float(self.max_tpm),
                self._tok_tokens + elapsed * (self.max_tpm / 60.0),
            )
        self._last_refill = now

    def acquire(self, estimated_tokens: int = 1) -> float:
        """Acquire 1 request permit and `estimated_tokens` token permits. Returns wait time in seconds."""
        req_cost = 1.0 if self.max_rpm > 0 else 0.0
        tok_cost = float(min(max(1, estimated_tokens), self.max_tpm)) if self.max_tpm > 0 else 0.0

        deadline = time.monotonic() + max(0.0, self.max_wait_s)
        total_waited = 0.0
        was_throttled = False

        while True:
            with self._lock:
                now = time.monotonic()
                self._refill_locked(now)

                req_ok = (self.max_rpm <= 0) or (self._req_tokens >= req_cost)
                tok_ok = (self.max_tpm <= 0) or (self._tok_tokens >= tok_cost)

                if req_ok and tok_ok:
                    self._req_tokens -= req_cost
                    self._tok_tokens -= tok_cost
                    self.total_requests += 1
                    if was_throttled:
                        self.throttled_requests += 1
                    return total_waited

                wait_req = (
                    (req_cost - self._req_tokens) / (self.max_rpm / 60.0)
                    if not req_ok and self.max_rpm > 0
                    else 0.0
                )
                wait_tok = (
                    (tok_cost - self._tok_tokens) / (self.max_tpm / 60.0)
                    if not tok_ok and self.max_tpm > 0
                    else 0.0
                )
                needed_wait = max(wait_req, wait_tok, 0.01)

                if now + needed_wait > deadline:
                    self.throttled_requests += 1
                    raise RateLimitExceededError(
                        f"Bedrock rate limit exceeded (max_rpm={self.max_rpm}, "
                        f"max_tpm={self.max_tpm}, needed_wait={needed_wait:.2f}s)"
                    )

            was_throttled = True
            sleep_for = min(needed_wait, max(0.01, deadline - time.monotonic()))
            time.sleep(sleep_for)
            total_waited += sleep_for

    def record_actual_usage(self, actual_tokens: int, estimated_tokens: int) -> None:
        """Adjust token bucket after Bedrock reports exact input/output tokens."""
        if self.max_tpm <= 0:
            return
        delta = actual_tokens - estimated_tokens
        if delta == 0:
            return
        with self._lock:
            self._refill_locked(time.monotonic())
            self._tok_tokens = max(0.0, min(float(self.max_tpm), self._tok_tokens - delta))
