"""Generic EventBridge -> CloudWatch Alarm ingest Lambda for AIRA.

Listens to `CloudWatch Alarm State Change` events (ALARM state), extracts service and metric metadata dynamically across AWS namespaces (defaulting to `AWS/ECS` via `ALLOWED_NAMESPACES`), and forwards a structured triage payload to `POST /triage`.
Zero service names, cluster names, or account IDs are hardcoded. Expanding from ECS to RDS, Lambda, EC2, or ALB later only requires adding namespaces to `ALLOWED_NAMESPACES` (and corresponding read-only/remediation adapters).
"""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple

logger = logging.getLogger("aira-alarm-ingest")
logger.setLevel(logging.INFO)


def _csv_env(name: str) -> FrozenSet[str]:
    raw = os.getenv(name, "")
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


def _infer_severity(alarm_name: str, namespace: str) -> str:
    upper = (alarm_name or "").upper()
    if any(token in upper for token in ("CRITICAL", "SEV1", "P1", "OOM", "DOWN", "OUTAGE")):
        return "CRITICAL"
    if any(token in upper for token in ("WARN", "SEV3", "P3", "LOW")):
        return "MEDIUM"
    if namespace == "AWS/ECS" and any(token in upper for token in ("5XX", "CPU", "MEMORY", "ERROR")):
        return "HIGH"
    return "HIGH"


def _extract_metric_metadata(detail: Dict[str, Any]) -> Tuple[str, str, Dict[str, str]]:
    """Extract (namespace, metric_name, dimensions) from standard CloudWatch Alarm EventBridge shapes."""
    config = detail.get("configuration") or {}
    metrics = config.get("metrics") or []
    for entry in metrics:
        metric_stat = entry.get("metricStat") or {}
        metric = metric_stat.get("metric") or {}
        if metric:
            ns = str(metric.get("namespace") or "").strip()
            name = str(metric.get("name") or "").strip()
            dims_raw = metric.get("dimensions") or {}
            dims = {str(k): str(v) for k, v in dims_raw.items()} if isinstance(dims_raw, dict) else {}
            return ns, name, dims

    # Fallback for older/custom alarm shapes that place namespace/dimensions directly on configuration
    ns = str(config.get("namespace") or "").strip()
    name = str(config.get("metricName") or "").strip()
    dims_raw = config.get("dimensions") or {}
    dims: Dict[str, str] = {}
    if isinstance(dims_raw, dict):
        dims = {str(k): str(v) for k, v in dims_raw.items()}
    elif isinstance(dims_raw, list):
        for d in dims_raw:
            if isinstance(d, dict) and d.get("name") and d.get("value"):
                dims[str(d["name"])] = str(d["value"])
    return ns, name, dims


def parse_alarm_event(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Normalize an EventBridge CloudWatch Alarm event into a triage request dict."""
    if not isinstance(event, dict):
        return None

    detail_type = str(event.get("detail-type") or "")
    if detail_type and detail_type != "CloudWatch Alarm State Change":
        return None

    detail = event.get("detail") or {}
    state = detail.get("state") or {}
    state_value = str(state.get("value") or "").upper()
    if state_value != "ALARM":
        return None

    alarm_name = str(detail.get("alarmName") or "").strip()
    if not alarm_name:
        return None

    reason = str(state.get("reason") or "").strip()
    reason_data = str(state.get("reasonData") or "").strip()
    timestamp = str(state.get("timestamp") or event.get("time") or "").strip()
    region = str(event.get("region") or "").strip()
    account = str(event.get("account") or "").strip()
    namespace, metric_name, dimensions = _extract_metric_metadata(detail)

    cluster = dimensions.get("ClusterName") or os.getenv("TARGET_ECS_CLUSTER", "").strip() or None
    service_name = (
        dimensions.get("ServiceName")
        or dimensions.get("FunctionName")
        or dimensions.get("DBInstanceIdentifier")
        or dimensions.get("InstanceId")
        or dimensions.get("LoadBalancer")
        or ""
    ).strip()

    log_lines: List[str] = [
        f"Alarm: {alarm_name}",
        f"State: {state_value}",
        f"Namespace: {namespace or 'unknown'}",
        f"Metric: {metric_name or 'unknown'}",
    ]
    if service_name:
        log_lines.append(f"Target: {service_name}")
    if cluster:
        log_lines.append(f"Cluster: {cluster}")
    if dimensions:
        log_lines.append(f"Dimensions: {json.dumps(dimensions, sort_keys=True)}")
    if region:
        log_lines.append(f"Region: {region}")
    if account:
        log_lines.append(f"Account: {account}")
    if timestamp:
        log_lines.append(f"TriggeredAt: {timestamp}")
    if reason:
        log_lines.append(f"Reason: {reason}")
    if reason_data:
        log_lines.append(f"ReasonData: {reason_data}")

    payload: Dict[str, Any] = {
        "alert_name": alarm_name,
        "logs": "\n".join(log_lines),
        "severity": _infer_severity(alarm_name, namespace),
    }
    if cluster:
        payload["cluster"] = cluster

    return {
        "namespace": namespace,
        "metric_name": metric_name,
        "service_name": service_name,
        "cluster": cluster,
        "dimensions": dimensions,
        "triage_payload": payload,
    }


def _default_http_post(url: str, payload: Dict[str, Any], headers: Dict[str, str], timeout: int) -> Tuple[int, str]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.getcode() or 200), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        return int(exc.code), err_body


def handle_alarm_event(
    event: Dict[str, Any],
    http_post: Optional[Callable[[str, Dict[str, Any], Dict[str, str], int], Tuple[int, str]]] = None,
) -> Dict[str, Any]:
    """Parse an EventBridge CloudWatch Alarm event and forward it to AIRA `POST /triage`."""
    parsed = parse_alarm_event(event)
    if parsed is None:
        return {"dispatched": False, "status": "SKIPPED_NON_ALARM"}

    allowed_namespaces = _csv_env("ALLOWED_NAMESPACES")
    namespace = parsed["namespace"]
    if allowed_namespaces and namespace not in allowed_namespaces:
        return {
            "dispatched": False,
            "status": "SKIPPED_NAMESPACE",
            "namespace": namespace,
            "allowed_namespaces": sorted(allowed_namespaces),
        }

    triage_base = os.getenv("AIRA_TRIAGE_URL", "").strip().rstrip("/")
    if not triage_base:
        return {
            "dispatched": False,
            "status": "SKIPPED_NO_TRIAGE_URL",
            "namespace": namespace,
            "alert_name": parsed["triage_payload"]["alert_name"],
        }

    target_url = triage_base if triage_base.endswith("/triage") else f"{triage_base}/triage"
    headers = {"Content-Type": "application/json"}
    api_key = os.getenv("AIRA_API_KEY", "").strip()
    if api_key:
        headers["X-API-Key"] = api_key

    timeout = max(5, int(os.getenv("TRIAGE_TIMEOUT_SECONDS", "25")))
    poster = http_post or _default_http_post

    try:
        status_code, resp_text = poster(target_url, parsed["triage_payload"], headers, timeout)
    except Exception as exc:
        logger.exception("Failed dispatching alarm '%s' to %s", parsed["triage_payload"]["alert_name"], target_url)
        return {
            "dispatched": False,
            "status": "DISPATCH_ERROR",
            "error": str(exc),
            "target_url": target_url,
        }

    incident_id = None
    try:
        parsed_resp = json.loads(resp_text)
        if isinstance(parsed_resp, dict):
            incident_id = parsed_resp.get("incident_id")
    except json.JSONDecodeError:
        pass

    dispatched = 200 <= status_code < 300
    return {
        "dispatched": dispatched,
        "status": "DISPATCHED" if dispatched else "DISPATCH_FAILED",
        "status_code": status_code,
        "incident_id": incident_id,
        "namespace": namespace,
        "service_name": parsed["service_name"],
        "cluster": parsed["cluster"],
        "target_url": target_url,
    }


def lambda_handler(event: Dict[str, Any], _context: Any = None) -> Dict[str, Any]:
    """AWS Lambda entrypoint."""
    result = handle_alarm_event(event)
    logger.info("Alarm ingest result: %s", json.dumps(result))
    return result
