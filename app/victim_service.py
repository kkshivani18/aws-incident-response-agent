"""victim microservice for simulating realistic AWS incidents (5xx, latency, OOM)."""

from __future__ import annotations

import logging
import os
import time
from typing import Dict

from fastapi import FastAPI, HTTPException

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("victim-service")

app = FastAPI(title="AIRA Victim Microservice", version="1.0")

_FAULT_STATE: Dict[str, bool] = {
    "force_5xx": os.getenv("VICTIM_FORCE_5XX", "false").lower() == "true",
    "high_latency": os.getenv("VICTIM_HIGH_LATENCY", "false").lower() == "true",
}


@app.get("/health")
def health() -> Dict[str, str]:
    if _FAULT_STATE["force_5xx"]:
        logger.error("[FATAL] Health check failing due to simulated post-deploy 5xx fault.")
        raise HTTPException(status_code=500, detail="Simulated 500 Internal Server Error")
    return {"status": "ok", "service": "checkout-service"}


@app.get("/work")
def work() -> Dict[str, str]:
    if _FAULT_STATE["high_latency"]:
        logger.warning("[WARN] Upstream timeout simulation: sleeping 2.5s")
        time.sleep(2.5)
    if _FAULT_STATE["force_5xx"]:
        logger.error("[ERROR] NullPointerException in CheckoutController: returning 500")
        raise HTTPException(status_code=500, detail="Simulated application 5xx spike")
    return {"status": "processed"}


@app.post("/fault/{mode}")
def set_fault(mode: str, enabled: bool = True) -> Dict[str, object]:
    """Toggle simulated faults (5xx, latency, oom) for live incident drills."""
    if mode == "5xx":
        _FAULT_STATE["force_5xx"] = enabled
    elif mode == "latency":
        _FAULT_STATE["high_latency"] = enabled
    elif mode == "oom" and enabled:
        logger.critical("container checkout-service allocating memory until OOMKilled (137)")
        _ = bytearray(512 * 1024 * 1024)
    else:
        raise HTTPException(status_code=400, detail=f"Unknown fault mode: {mode}")
    return {"mode": mode, "enabled": enabled, "state": _FAULT_STATE}
