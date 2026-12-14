"""Lightweight TTL response cache for CloudWatch alert-storm deduplication."""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from agent.context.log_pruner import normalize_cloudwatch_line
from agent.schemas.incident import IncidentTriageReport

_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(\.\d+)?Z?")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_NUM_RE = re.compile(r"\b\d+\b")


def normalize_log_signature(logs: str) -> str:
    """Produce a deterministic, timestamp/ephemeral-ID-stripped signature for log bursts."""
    if not logs or not logs.strip():
        return ""

    sig_lines = []
    for raw_line in logs.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        norm = normalize_cloudwatch_line(stripped)
        s = _TS_RE.sub("[TIME]", norm)
        s = _UUID_RE.sub("[UUID]", s)
        s = _ADDR_RE.sub("[ADDR]", s)
        s = _IP_RE.sub("[IP]", s)
        s = _NUM_RE.sub("[NUM]", s)
        sig_lines.append(s)

    return "\n".join(sig_lines)


@dataclass
class _CacheEntry:
    expires_at: float
    report: IncidentTriageReport
    model_id: str


class ResponseCache:
    """Thread-safe in-memory TTL cache keyed by (alert_name, normalized_log_signature)."""

    def __init__(
        self,
        ttl_seconds: Optional[float] = None,
        max_entries: Optional[int] = None,
    ) -> None:
        self.ttl_seconds = float(
            ttl_seconds if ttl_seconds is not None else os.getenv("FINOPS_CACHE_TTL_SECONDS", "300")
        )
        self.max_entries = int(
            max_entries if max_entries is not None else os.getenv("FINOPS_CACHE_MAX_ENTRIES", "512")
        )
        self._lock = threading.Lock()
        self._store: Dict[str, _CacheEntry] = {}
        self.hits = 0
        self.misses = 0

    @staticmethod
    def build_key(
        alert_name: str,
        logs: str,
        deploy_history: Optional[str] = None,
    ) -> str:
        norm_alert = " ".join((alert_name or "").strip().lower().split())
        norm_logs = normalize_log_signature(logs)
        norm_deploy = " ".join((deploy_history or "").strip().split())
        raw = f"{norm_alert}\n--\n{norm_logs}\n--\n{norm_deploy}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _evict_expired_locked(self, now: float) -> None:
        expired = [k for k, entry in self._store.items() if entry.expires_at <= now]
        for k in expired:
            del self._store[k]

    def get(
        self,
        alert_name: str,
        logs: str,
        deploy_history: Optional[str] = None,
    ) -> Optional[Tuple[IncidentTriageReport, str]]:
        if self.ttl_seconds <= 0:
            return None

        key = self.build_key(alert_name, logs, deploy_history)
        now = time.monotonic()

        with self._lock:
            self._evict_expired_locked(now)
            entry = self._store.get(key)
            if entry is None:
                self.misses += 1
                return None
            self.hits += 1
            return entry.report.model_copy(deep=True), entry.model_id

    def set(
        self,
        alert_name: str,
        logs: str,
        report: IncidentTriageReport,
        model_id: str,
        deploy_history: Optional[str] = None,
    ) -> None:
        if self.ttl_seconds <= 0 or self.max_entries <= 0:
            return

        key = self.build_key(alert_name, logs, deploy_history)
        now = time.monotonic()

        with self._lock:
            self._evict_expired_locked(now)
            if key not in self._store and len(self._store) >= self.max_entries:
                oldest_key = min(self._store.items(), key=lambda kv: kv[1].expires_at)[0]
                del self._store[oldest_key]
            self._store[key] = _CacheEntry(
                expires_at=now + self.ttl_seconds,
                report=report.model_copy(deep=True),
                model_id=model_id,
            )

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
            self.hits = 0
            self.misses = 0
