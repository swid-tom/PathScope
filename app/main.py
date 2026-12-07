"""FastAPI app: REST API + dashboard for latency/path history."""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import ipaddress
import io
import json
import logging
import os
import secrets
from typing import List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import text
from starlette.requests import Request

from app.config import CONFIG_PATH, TargetConfig, load_config
from app.config_store import update_config_file, update_config_section
from app.db import AlertEvent, DB_PATH, Hop, PortCheck, Run, SessionLocal, engine, init_db
from app.queries import (
    baseline_for_target,
    classify_status,
    effective_path_hop,
    effective_path_hops,
    integer_hop_count,
    last_path_change,
    quality_score,
    service_reachability,
)
from app.probes.incident_context import normalize_status_page_url
from app.scheduler import schedule_target_probe, start_scheduler, unschedule_target_probe

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

app = FastAPI(title="PathScope — Network Path & Edge Monitor")
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")
security = HTTPBasic(auto_error=False)
MAX_CHART_POINTS = 2000
BOOTSTRAP_ADMIN_PASSWORD_SHA256 = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
TIER1_ASN_PROVIDERS = {
    174: "Cogent Communications",
    701: "Verizon",
    1299: "Arelion",
    2914: "NTT",
    3257: "GTT",
    3320: "Deutsche Telekom",
    3356: "Lumen",
    3491: "PCCW Global",
    4134: "China Telecom",
    5511: "Orange",
    6453: "Tata Communications",
    6762: "Telecom Italia Sparkle",
    7018: "AT&T",
    12956: "Telxius",
}
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

cfg = load_config()
scheduler = None
log = logging.getLogger("pathscope.main")


class TargetCreate(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    label: Optional[str] = Field(default=None, max_length=100)
    tcp_ports: List[int] = Field(default_factory=list)
    mtr_protocol: Optional[str] = Field(default=None, pattern="^(tcp|udp|icmp)$")
    mtr_port: Optional[int] = Field(default=None, ge=1, le=65535)
    tracepath_enabled: bool = False
    alert_latency_ms: Optional[float] = Field(default=None, ge=0)
    alert_jitter_ms: Optional[float] = Field(default=None, ge=0)
    alert_loss_pct: Optional[float] = Field(default=None, ge=0, le=100)
    alert_path_change: Optional[bool] = None
    endpoint_probe_enabled: Optional[bool] = None
    endpoint_probe_protocol: Optional[str] = Field(default=None, pattern="^(tcp|icmp)$")
    endpoint_probe_count: Optional[int] = Field(default=None, ge=1, le=50)
    endpoint_probe_port: Optional[int] = Field(default=None, ge=1, le=65535)
    dscp: Optional[int] = Field(default=None, ge=0, le=63)
    status_page_url: Optional[str] = Field(default=None, max_length=512)

    @field_validator("status_page_url")
    @classmethod
    def validate_status_page_url(cls, value: str | None) -> str | None:
        return normalize_status_page_url(value)

    @model_validator(mode="after")
    def validate_tracepath_protocol(self):
        if self.tracepath_enabled and (self.mtr_protocol or cfg.mtr_protocol) != "udp":
            raise ValueError("tracepath sidecar is available only for targets using UDP MTR")
        return self


class RetentionSettings(BaseModel):
    retention_days: int = Field(ge=1, le=3650)


class AdminPasswordChange(BaseModel):
    new_password: str = Field(min_length=12, max_length=128)


def require_admin(credentials: HTTPBasicCredentials | None = Depends(security)) -> None:
    if not cfg.admin_auth_enabled:
        return
    if credentials is None or not cfg.admin_auth_password_sha256:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin authentication required",
            headers={"WWW-Authenticate": "Basic"},
        )

    supplied_hash = hashlib.sha256(credentials.password.encode("utf-8")).hexdigest()
    username_ok = secrets.compare_digest(credentials.username, cfg.admin_auth_username)
    password_ok = secrets.compare_digest(supplied_hash, cfg.admin_auth_password_sha256)
    if not (username_ok and password_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin credentials",
            headers={"WWW-Authenticate": "Basic"},
        )


def require_admin_ready(credentials: HTTPBasicCredentials | None = Depends(security)) -> None:
    require_admin(credentials)
    if cfg.admin_auth_enabled and cfg.admin_auth_password_change_required:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Change the default admin password before using other admin actions",
        )


def require_read_api_auth(credentials: HTTPBasicCredentials | None = Depends(security)) -> None:
    if not cfg.read_api_auth_required:
        return
    if not cfg.admin_auth_enabled or not cfg.admin_auth_password_sha256:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Read API authentication is enabled but admin credentials are not configured",
        )
    require_admin(credentials)


@app.on_event("startup")
def on_startup() -> None:
    global scheduler
    _initialize_bootstrap_admin_password()
    init_db()
    scheduler = start_scheduler(cfg)


def _initialize_bootstrap_admin_password() -> None:
    if not cfg.admin_auth_enabled or cfg.admin_auth_password_sha256:
        return
    cfg.admin_auth_password_sha256 = BOOTSTRAP_ADMIN_PASSWORD_SHA256
    cfg.admin_auth_password_change_required = True
    update_config_section(
        CONFIG_PATH,
        "admin_auth",
        {
            "password_sha256": BOOTSTRAP_ADMIN_PASSWORD_SHA256,
            "password_change_required": True,
        },
    )


@app.get("/")
def dashboard(request: Request):
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "targets": [{"host": t.host, "label": t.label} for t in cfg.targets]},
    )


@app.get("/admin")
def admin(request: Request, _auth: None = Depends(require_admin)):
    return templates.TemplateResponse(
        "admin.html",
        {
            "request": request,
            "password_change_required": (
                cfg.admin_auth_enabled and cfg.admin_auth_password_change_required
            ),
            "admin_auth_enabled": cfg.admin_auth_enabled,
            "env_password_managed": bool(os.environ.get("PATHSCOPE_ADMIN_PASSWORD_SHA256")),
        },
    )


@app.post("/api/admin/password")
def api_change_admin_password(
    password: AdminPasswordChange,
    _auth: None = Depends(require_admin),
):
    if not cfg.admin_auth_enabled:
        raise HTTPException(status_code=409, detail="Admin authentication is disabled")
    if os.environ.get("PATHSCOPE_ADMIN_PASSWORD_SHA256"):
        raise HTTPException(
            status_code=409,
            detail="The admin password is managed by PATHSCOPE_ADMIN_PASSWORD_SHA256",
        )

    password_hash = hashlib.sha256(password.new_password.encode("utf-8")).hexdigest()
    update_config_section(
        CONFIG_PATH,
        "admin_auth",
        {
            "password_sha256": password_hash,
            "password_change_required": False,
        },
    )
    cfg.admin_auth_password_sha256 = password_hash
    cfg.admin_auth_password_change_required = False
    return {"password_updated": True}


@app.get("/alerts")
def alerts(request: Request):
    return templates.TemplateResponse("alerts.html", {"request": request})


@app.get("/events")
def event_history(request: Request):
    return templates.TemplateResponse("events.html", {"request": request})


def _window_start(window: str) -> dt.datetime:
    now = dt.datetime.utcnow()
    mapping = {"1h": 1, "24h": 24, "7d": 24 * 7, "30d": 24 * 30}
    if window not in mapping:
        raise HTTPException(status_code=400, detail="window must be one of 1h, 24h, 7d, 30d, or custom")
    hours = mapping[window]
    return now - dt.timedelta(hours=hours)


def _parse_client_datetime(value: Optional[str]) -> Optional[dt.datetime]:
    if not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"invalid datetime: {value}") from exc
    if parsed.tzinfo is not None:
        return parsed.astimezone(dt.timezone.utc).replace(tzinfo=None)
    return parsed


def _time_range(window: str, start: Optional[str], end: Optional[str]) -> tuple[dt.datetime, Optional[dt.datetime]]:
    if window == "custom":
        start_dt = _parse_client_datetime(start)
        if start_dt is None:
            raise HTTPException(status_code=400, detail="custom window requires start")
        end_dt = _parse_client_datetime(end)
        if end_dt is not None and end_dt <= start_dt:
            raise HTTPException(status_code=400, detail="custom window end must be after start")
        return start_dt, end_dt
    return _window_start(window), None


def _sample_chart_runs(runs: list[Run]) -> list[Run]:
    if len(runs) <= MAX_CHART_POINTS:
        return runs
    last_index = len(runs) - 1
    return [
        runs[round(index * last_index / (MAX_CHART_POINTS - 1))]
        for index in range(MAX_CHART_POINTS)
    ]


def _pct_delta(value: float | None, baseline: float | None) -> float | None:
    if value is None or baseline is None or baseline == 0:
        return None
    return ((value - baseline) / baseline) * 100


def _json_list(value: str | None) -> list[str]:
    if not value:
        return []
    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, list) else []
    except ValueError:
        return []


def _json_object(value: str | None) -> dict | None:
    if not value:
        return None
    try:
        parsed = json.loads(value)
    except ValueError:
        log.error("Stored JSON object is not valid JSON")
        return None
    return parsed if isinstance(parsed, dict) else None


def _tier1_provider_for_asn(asn: Optional[str]) -> Optional[str]:
    if not asn:
        return None
    for origin in asn.strip().upper().split(","):
        parts = origin.strip().split(maxsplit=1)
        if not parts or not parts[0].startswith("AS"):
            continue
        number = parts[0][2:]
        if number.isascii() and number.isdecimal():
            provider = TIER1_ASN_PROVIDERS.get(int(number))
            if provider:
                return provider
    return None


def _classify_hop_network(host: Optional[str], asn: Optional[str]) -> tuple[str, str]:
    if not host or host.strip() == "???":
        return "no-response", "No response"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        provider = _tier1_provider_for_asn(asn)
        if provider:
            return "tier1", f"Tier 1 ISP — {provider}"
        return ("public", "Public AS network") if asn else ("unknown", "Network unknown")

    if address.is_loopback:
        return "loopback", "Loopback"
    if address.is_link_local:
        return "link-local", "Link-local"
    if address.version == 4 and address in CGNAT_NETWORK:
        return "cgnat", "CGNAT / shared address"
    if any(network.version == address.version and address in network for network in PRIVATE_NETWORKS):
        return "private", "Private network"
    if address.is_multicast:
        return "multicast", "Multicast"
    if address.is_global:
        provider = _tier1_provider_for_asn(asn)
        if provider:
            return "tier1", f"Tier 1 ISP — {provider}"
        return "public", "Public network"
    return "reserved", "Reserved / non-public"


def _endpoint_probe_status(run: Run) -> str:
    if not run.endpoint_probe_protocol:
        return "not_configured"
    if run.endpoint_error or (run.endpoint_loss_pct is not None and run.endpoint_loss_pct >= 100):
        return "down"
    if run.endpoint_avg_ms is not None:
        return "up"
    return "unknown"


@app.get("/api/targets")
def api_targets(_auth: None = Depends(require_read_api_auth)):
    return [_target_to_dict(t) for t in cfg.targets]


@app.post("/api/targets", status_code=201)
def api_add_target(target: TargetCreate, _auth: None = Depends(require_admin_ready)):
    host = target.host.strip().lower()
    label = (target.label or host).strip()
    tcp_ports = sorted(set(target.tcp_ports or []))

    if any(port < 1 or port > 65535 for port in tcp_ports):
        raise HTTPException(status_code=400, detail="tcp_ports must be between 1 and 65535")
    if any(existing.host == host for existing in cfg.targets):
        raise HTTPException(status_code=409, detail="target already exists")

    new_target = TargetConfig(
        host=host,
        label=label,
        tcp_ports=tcp_ports,
        mtr_protocol=target.mtr_protocol,
        mtr_port=target.mtr_port,
        tracepath_enabled=target.tracepath_enabled,
        alert_latency_ms=target.alert_latency_ms,
        alert_jitter_ms=target.alert_jitter_ms,
        alert_loss_pct=target.alert_loss_pct,
        alert_path_change=target.alert_path_change,
        endpoint_probe_enabled=target.endpoint_probe_enabled,
        endpoint_probe_protocol=target.endpoint_probe_protocol,
        endpoint_probe_count=target.endpoint_probe_count,
        endpoint_probe_port=target.endpoint_probe_port,
        dscp=target.dscp,
        status_page_url=target.status_page_url,
    )
    _save_targets_to_config([*cfg.targets, new_target])
    cfg.targets.append(new_target)

    if scheduler is not None:
        schedule_target_probe(scheduler, cfg, new_target)

    return _target_to_dict(new_target)


@app.put("/api/targets/{host}")
def api_update_target(host: str, target: TargetCreate, _auth: None = Depends(require_admin_ready)):
    normalized_host = host.strip().lower()
    existing = next((item for item in cfg.targets if item.host == normalized_host), None)
    if existing is None:
        raise HTTPException(status_code=404, detail="target not found")

    tcp_ports = sorted(set(target.tcp_ports or []))
    if any(port < 1 or port > 65535 for port in tcp_ports):
        raise HTTPException(status_code=400, detail="tcp_ports must be between 1 and 65535")

    updated_target = TargetConfig(
        host=existing.host,
        label=(target.label or existing.host).strip(),
        tcp_ports=tcp_ports,
        mtr_protocol=target.mtr_protocol,
        mtr_port=target.mtr_port,
        tracepath_enabled=target.tracepath_enabled,
        alert_latency_ms=target.alert_latency_ms,
        alert_jitter_ms=target.alert_jitter_ms,
        alert_loss_pct=target.alert_loss_pct,
        alert_path_change=target.alert_path_change,
        endpoint_probe_enabled=target.endpoint_probe_enabled,
        endpoint_probe_protocol=target.endpoint_probe_protocol,
        endpoint_probe_count=target.endpoint_probe_count,
        endpoint_probe_port=target.endpoint_probe_port,
        dscp=target.dscp,
        status_page_url=target.status_page_url,
    )
    target_index = cfg.targets.index(existing)
    updated_targets = list(cfg.targets)
    updated_targets[target_index] = updated_target
    _save_targets_to_config(updated_targets)
    cfg.targets[target_index] = updated_target

    if scheduler is not None:
        schedule_target_probe(scheduler, cfg, updated_target)

    return _target_to_dict(updated_target)


@app.delete("/api/targets/{host}")
def api_delete_target(host: str, delete_history: bool = Query(False), _auth: None = Depends(require_admin_ready)):
    normalized_host = host.strip().lower()
    existing = next((target for target in cfg.targets if target.host == normalized_host), None)
    if existing is None:
        raise HTTPException(status_code=404, detail="target not found")

    updated_targets = [target for target in cfg.targets if target.host != normalized_host]
    _save_targets_to_config(updated_targets)
    cfg.targets = updated_targets

    if scheduler is not None:
        unschedule_target_probe(scheduler, normalized_host)

    deleted_runs = _delete_target_history(normalized_host) if delete_history else 0

    return {"removed": normalized_host, "history_deleted": deleted_runs}


@app.get("/api/settings/retention")
def api_get_retention_settings(_auth: None = Depends(require_admin)):
    return {"retention_days": cfg.retention_days, "prune_interval_hours": 6}


@app.put("/api/settings/retention")
def api_update_retention_settings(settings: RetentionSettings, _auth: None = Depends(require_admin_ready)):
    _save_retention_to_config(settings.retention_days)
    cfg.retention_days = settings.retention_days
    return api_get_retention_settings()


@app.get("/api/maintenance/stats")
def api_maintenance_stats(_auth: None = Depends(require_read_api_auth)):
    session = SessionLocal()
    try:
        return {
            "runs": session.query(Run).count(),
            "hops": session.query(Hop).count(),
            "port_checks": session.query(PortCheck).count(),
            "db_path": DB_PATH,
            "db_size_bytes": os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0,
        }
    finally:
        session.close()


@app.post("/api/maintenance/prune")
def api_maintenance_prune(retention_days: int = Query(30, ge=1, le=3650), _auth: None = Depends(require_admin_ready)):
    session = SessionLocal()
    try:
        cutoff = dt.datetime.utcnow() - dt.timedelta(days=retention_days)
        old_run_ids = session.query(Run.id).filter(Run.timestamp < cutoff)
        session.query(Hop).filter(Hop.run_id.in_(old_run_ids)).delete(synchronize_session=False)
        session.query(PortCheck).filter(PortCheck.run_id.in_(old_run_ids)).delete(
            synchronize_session=False
        )
        deleted = session.query(Run).filter(Run.timestamp < cutoff).delete(synchronize_session=False)
        deleted_alerts = (
            session.query(AlertEvent)
            .filter(AlertEvent.timestamp < cutoff)
            .delete(synchronize_session=False)
        )
        session.commit()
        return {
            "deleted_runs": deleted,
            "deleted_alerts": deleted_alerts,
            "retention_days": retention_days,
        }
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@app.post("/api/maintenance/vacuum")
def api_maintenance_vacuum(_auth: None = Depends(require_admin_ready)):
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
        conn.execute(text("VACUUM"))
    return {"vacuumed": True, "db_size_bytes": os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0}


def _delete_target_history(host: str) -> int:
    session = SessionLocal()
    try:
        run_ids = [run_id for (run_id,) in session.query(Run.id).filter(Run.target == host).all()]
        deleted = _delete_runs_by_id(session, run_ids)
        session.query(AlertEvent).filter(AlertEvent.target == host).delete(synchronize_session=False)
        session.commit()
        return deleted
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _delete_runs_by_id(session, run_ids: List[int]) -> int:
    if not run_ids:
        return 0
    session.query(PortCheck).filter(PortCheck.run_id.in_(run_ids)).delete(synchronize_session=False)
    session.query(Hop).filter(Hop.run_id.in_(run_ids)).delete(synchronize_session=False)
    deleted = session.query(Run).filter(Run.id.in_(run_ids)).delete(synchronize_session=False)
    return deleted


def _save_targets_to_config(targets: list[TargetConfig] | None = None) -> None:
    config_targets = cfg.targets if targets is None else targets
    update_config_file(CONFIG_PATH, {"targets": [_target_to_config(target) for target in config_targets]})


def _save_retention_to_config(retention_days: int | None = None) -> None:
    config_retention_days = cfg.retention_days if retention_days is None else retention_days
    update_config_file(CONFIG_PATH, {"retention_days": config_retention_days})


def _target_to_dict(target: TargetConfig) -> dict:
    return {
        "host": target.host,
        "label": target.label,
        "tcp_ports": target.tcp_ports,
        "mtr_protocol": target.mtr_protocol,
        "mtr_port": target.mtr_port,
        "tracepath_enabled": target.tracepath_enabled,
        "alert_latency_ms": target.alert_latency_ms,
        "alert_jitter_ms": target.alert_jitter_ms,
        "alert_loss_pct": target.alert_loss_pct,
        "alert_path_change": target.alert_path_change,
        "endpoint_probe_enabled": target.endpoint_probe_enabled,
        "endpoint_probe_protocol": target.endpoint_probe_protocol,
        "endpoint_probe_count": target.endpoint_probe_count,
        "endpoint_probe_port": target.endpoint_probe_port,
        "dscp": target.dscp,
        "status_page_url": target.status_page_url,
        "tos_byte": (target.dscp << 2) if target.dscp is not None else None,
        "effective_alerts": {
            "latency_ms": target.alert_latency_ms if target.alert_latency_ms is not None else cfg.alert_latency_ms,
            "jitter_ms": target.alert_jitter_ms if target.alert_jitter_ms is not None else cfg.alert_jitter_ms,
            "loss_pct": target.alert_loss_pct if target.alert_loss_pct is not None else cfg.alert_loss_pct,
            "path_change": target.alert_path_change if target.alert_path_change is not None else cfg.alert_path_change,
        },
        "effective_mtr": {
            "protocol": target.mtr_protocol if target.mtr_protocol is not None else cfg.mtr_protocol,
            "port": target.mtr_port if target.mtr_port is not None else cfg.mtr_port,
        },
        "effective_endpoint_probe": {
            "enabled": target.endpoint_probe_enabled if target.endpoint_probe_enabled is not None else cfg.endpoint_probe_enabled,
            "protocol": target.endpoint_probe_protocol if target.endpoint_probe_protocol is not None else cfg.endpoint_probe_protocol,
            "count": target.endpoint_probe_count if target.endpoint_probe_count is not None else cfg.endpoint_probe_count,
            "port": target.endpoint_probe_port if target.endpoint_probe_port is not None else cfg.endpoint_probe_port,
        },
    }


def _target_to_config(target: TargetConfig) -> dict:
    data = {"host": target.host, "label": target.label, "tcp_ports": target.tcp_ports}
    if target.mtr_protocol is not None:
        data["mtr_protocol"] = target.mtr_protocol
    if target.mtr_port is not None:
        data["mtr_port"] = target.mtr_port
    if target.tracepath_enabled:
        data["tracepath_enabled"] = True
    if target.alert_latency_ms is not None:
        data["alert_latency_ms"] = target.alert_latency_ms
    if target.alert_jitter_ms is not None:
        data["alert_jitter_ms"] = target.alert_jitter_ms
    if target.alert_loss_pct is not None:
        data["alert_loss_pct"] = target.alert_loss_pct
    if target.alert_path_change is not None:
        data["alert_path_change"] = target.alert_path_change
    if target.endpoint_probe_enabled is not None:
        data["endpoint_probe_enabled"] = target.endpoint_probe_enabled
    if target.endpoint_probe_protocol is not None:
        data["endpoint_probe_protocol"] = target.endpoint_probe_protocol
    if target.endpoint_probe_count is not None:
        data["endpoint_probe_count"] = target.endpoint_probe_count
    if target.endpoint_probe_port is not None:
        data["endpoint_probe_port"] = target.endpoint_probe_port
    if target.dscp is not None:
        data["dscp"] = target.dscp
    if target.status_page_url is not None:
        data["status_page_url"] = target.status_page_url
    return data


@app.get("/api/status")
def api_status(
    target: str,
    latency_warning_ms: float = Query(150.0),
    latency_critical_ms: float = Query(300.0),
    loss_warning_pct: float = Query(2.0),
    loss_critical_pct: float = Query(10.0),
    _auth: None = Depends(require_read_api_auth),
):
    """RAG (green/amber/red) rollup for a target, for external monitoring dashboards."""
    session = SessionLocal()
    try:
        run = session.query(Run).filter(Run.target == target).order_by(Run.timestamp.desc()).first()
        if not run:
            return {"status": "unknown", "status_text": "No data yet", "target": target}

        last_hop = effective_path_hop(session, run.id)
        avg_ms = run.endpoint_avg_ms if run.endpoint_avg_ms is not None else last_hop.avg_ms if last_hop else None
        loss_pct = run.endpoint_loss_pct if run.endpoint_loss_pct is not None else last_hop.loss_pct if last_hop else None
        jitter_ms = run.endpoint_jitter_ms if run.endpoint_jitter_ms is not None else last_hop.stdev_ms if last_hop else None
        ports = session.query(PortCheck).filter(PortCheck.run_id == run.id).all()
        reachable = service_reachability(run, ports)
        quality = quality_score(run, last_hop, ports)
        last_change = last_path_change(session, target)

        if avg_ms is None and loss_pct is None and reachable is None:
            if run.success:
                status, reasons = "unknown", ["No usable path or endpoint measurement"]
            else:
                status, reasons = "red", [run.error or "Path probe failed"]
        else:
            status, reasons = classify_status(
                avg_ms,
                loss_pct,
                reachable,
                latency_warning_ms,
                latency_critical_ms,
                loss_warning_pct,
                loss_critical_pct,
            )
        if not run.success:
            if reachable is True and status == "green":
                status = "amber"
            if run.error and run.error not in reasons:
                reasons.append(f"Path probe failed: {run.error}")

        status_text = "OK" if status == "green" else "; ".join(reasons)

        return {
            "status": status,
            "status_text": status_text,
            "mtr_status": "up" if run.success else "down",
            "endpoint_status": _endpoint_probe_status(run),
            "target": target,
            "resolved_ip": run.resolved_ip,
            "reverse_dns_name": run.reverse_dns_name,
            "reverse_dns_match": run.reverse_dns_match,
            "reverse_dns_error": run.reverse_dns_error,
            "public_dns_ips": _json_list(run.public_dns_ips),
            "public_dns_status": run.public_dns_status,
            "dns_validation_warning": run.dns_validation_warning,
            "dns_sinkhole_match": run.dns_sinkhole_match,
            "dns_sinkhole_range": run.dns_sinkhole_range,
            "dest_avg_ms": avg_ms,
            "dest_loss_pct": loss_pct,
            "dest_jitter_ms": jitter_ms,
            "endpoint_probe_protocol": run.endpoint_probe_protocol,
            "endpoint_avg_ms": run.endpoint_avg_ms,
            "endpoint_loss_pct": run.endpoint_loss_pct,
            "endpoint_jitter_ms": run.endpoint_jitter_ms,
            "service_reachable": reachable,
            "quality": quality,
            "path_changed": bool(run.path_changed),
            "last_path_change": last_change.isoformat() + "Z" if last_change else None,
            "hop_count": integer_hop_count(last_hop.hop_num) if last_hop else None,
            "timestamp": run.timestamp.isoformat() + "Z",
        }
    finally:
        session.close()


@app.get("/api/latest")
def api_latest(
    at: Optional[str] = None,
    _auth: None = Depends(require_read_api_auth),
):
    snapshot_at = _parse_client_datetime(at)
    session = SessionLocal()
    try:
        out = []
        for t in cfg.targets:
            query = session.query(Run).filter(Run.target == t.host)
            if snapshot_at is not None:
                query = query.filter(Run.timestamp <= snapshot_at)
            run = query.order_by(Run.timestamp.desc()).first()
            if not run:
                out.append({"target": t.host, "label": t.label, "status": "no data"})
                continue

            last_hop = effective_path_hop(session, run.id)
            baseline = baseline_for_target(session, t.host, run.timestamp, cfg.baseline_days)
            ports = session.query(PortCheck).filter(PortCheck.run_id == run.id).all()
            quality = quality_score(run, last_hop, ports)
            last_change = last_path_change(session, t.host, at=snapshot_at)
            out.append(
                {
                    "target": t.host,
                    "label": t.label,
                    "timestamp": run.timestamp.isoformat() + "Z",
                    "resolved_ip": run.resolved_ip,
                    "reverse_dns_name": run.reverse_dns_name,
                    "reverse_dns_match": run.reverse_dns_match,
                    "reverse_dns_error": run.reverse_dns_error,
                    "public_dns_ips": _json_list(run.public_dns_ips),
                    "public_dns_status": run.public_dns_status,
                    "dns_validation_warning": run.dns_validation_warning,
                    "dns_sinkhole_match": run.dns_sinkhole_match,
                    "dns_sinkhole_range": run.dns_sinkhole_range,
                    "dns_ms": run.dns_ms,
                    "success": run.success,
                    "mtr_status": "up" if run.success else "down",
                    "endpoint_status": _endpoint_probe_status(run),
                    "service_reachable": service_reachability(run, ports),
                    "error": run.error,
                    "hop_count": integer_hop_count(last_hop.hop_num) if last_hop else None,
                    "dest_avg_ms": last_hop.avg_ms if last_hop else None,
                    "dest_loss_pct": last_hop.loss_pct if last_hop else None,
                    "dest_jitter_ms": last_hop.stdev_ms if last_hop else None,
                    "endpoint_probe_protocol": run.endpoint_probe_protocol,
                    "endpoint_avg_ms": run.endpoint_avg_ms,
                    "endpoint_loss_pct": run.endpoint_loss_pct,
                    "endpoint_jitter_ms": run.endpoint_jitter_ms,
                    "endpoint_error": run.endpoint_error,
                    "quality": quality,
                    "path_changed": bool(run.path_changed),
                    "last_path_change": last_change.isoformat() + "Z" if last_change else None,
                    "effective_alerts": {
                        "latency_ms": t.alert_latency_ms if t.alert_latency_ms is not None else cfg.alert_latency_ms,
                        "jitter_ms": t.alert_jitter_ms if t.alert_jitter_ms is not None else cfg.alert_jitter_ms,
                        "loss_pct": t.alert_loss_pct if t.alert_loss_pct is not None else cfg.alert_loss_pct,
                    },
                    "baseline": baseline,
                    "latency_deviation_pct": _pct_delta(last_hop.avg_ms if last_hop else None, baseline["latency_ms"]),
                    "jitter_deviation_pct": _pct_delta(last_hop.stdev_ms if last_hop else None, baseline["jitter_ms"]),
                    "ports": [
                        {
                            "protocol": p.protocol,
                            "port": p.port,
                            "success": p.success,
                            "latency_ms": p.latency_ms,
                            "error": p.error,
                        }
                        for p in ports
                    ],
                }
            )
        return out
    finally:
        session.close()


@app.get("/api/alerts")
def api_alerts(
    limit: int = Query(50, ge=1, le=500),
    recent_minutes: Optional[int] = Query(None, ge=1, le=10080),
    alert_id: Optional[int] = Query(None, ge=1),
    _auth: None = Depends(require_read_api_auth),
):
    session = SessionLocal()
    try:
        query = session.query(AlertEvent)
        if alert_id is not None:
            query = query.filter(AlertEvent.id == alert_id)
        if recent_minutes is not None:
            cutoff = dt.datetime.utcnow() - dt.timedelta(minutes=recent_minutes)
            query = query.filter(AlertEvent.timestamp >= cutoff)
        events = query.order_by(AlertEvent.timestamp.desc()).limit(limit).all()
        run_ids = {event.run_id for event in events if event.run_id is not None}
        event_run_ids = set()
        if run_ids:
            event_run_ids = {
                row[0]
                for row in session.query(Run.id)
                .filter(Run.id.in_(run_ids), Run.incident_context_json.isnot(None))
                .all()
            }
        return [
            {
                "id": event.id,
                "target": event.target,
                "timestamp": event.timestamp.isoformat() + "Z",
                "severity": event.severity,
                "kind": event.kind,
                "message": event.message,
                "details": json.loads(event.details) if event.details else {},
                "run_id": event.run_id,
                "has_event": event.run_id in event_run_ids,
            }
            for event in events
        ]
    finally:
        session.close()


@app.get("/api/alerts/count")
def api_alert_count(
    recent_minutes: int = Query(30, ge=1, le=10080),
    _auth: None = Depends(require_read_api_auth),
):
    session = SessionLocal()
    try:
        cutoff = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) - dt.timedelta(minutes=recent_minutes)
        count = session.query(AlertEvent).filter(AlertEvent.timestamp >= cutoff).count()
        return {"count": count}
    finally:
        session.close()


@app.delete("/api/alerts")
def api_clear_alerts(_auth: None = Depends(require_admin_ready)):
    session = SessionLocal()
    try:
        deleted = session.query(AlertEvent).delete(synchronize_session=False)
        session.commit()
        return {"deleted_alerts": deleted}
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@app.get("/api/summary")
def api_summary(
    target: str,
    window: str = "24h",
    start: Optional[str] = None,
    end: Optional[str] = None,
    _auth: None = Depends(require_read_api_auth),
):
    """Time series of destination (last hop) latency + loss for charting."""
    session = SessionLocal()
    try:
        since, until = _time_range(window, start, end)
        query = session.query(Run).filter(Run.target == target, Run.timestamp >= since)
        if until is not None:
            query = query.filter(Run.timestamp <= until)
        runs = _sample_chart_runs(query.order_by(Run.timestamp.asc()).all())
        hops_by_run = effective_path_hops(session, [run.id for run in runs])
        points = []
        for run in runs:
            last_hop = hops_by_run.get(run.id)
            points.append(
                {
                    "timestamp": run.timestamp.isoformat() + "Z",
                    "dns_ms": run.dns_ms,
                    "hop_count": integer_hop_count(last_hop.hop_num) if last_hop else None,
                    "avg_ms": last_hop.avg_ms if last_hop else None,
                    "loss_pct": last_hop.loss_pct if last_hop else None,
                    "jitter_ms": last_hop.stdev_ms if last_hop else None,
                    "endpoint_avg_ms": run.endpoint_avg_ms,
                    "endpoint_loss_pct": run.endpoint_loss_pct,
                    "endpoint_jitter_ms": run.endpoint_jitter_ms,
                    "success": run.success,
                }
            )
        return points
    finally:
        session.close()


@app.get("/api/runs")
def api_runs(
    target: str,
    window: str = "24h",
    limit: int = Query(200, ge=1, le=5000),
    start: Optional[str] = None,
    end: Optional[str] = None,
    at: Optional[str] = None,
    _auth: None = Depends(require_read_api_auth),
):
    session = SessionLocal()
    try:
        since, until = _time_range(window, start, end)
        snapshot_at = _parse_client_datetime(at)
        if snapshot_at is not None and (until is None or snapshot_at < until):
            until = snapshot_at
        query = session.query(Run).filter(Run.target == target, Run.timestamp >= since)
        if until is not None:
            query = query.filter(Run.timestamp <= until)
        runs = query.order_by(Run.timestamp.desc()).limit(limit).all()
        return [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat() + "Z",
                "resolved_ip": r.resolved_ip,
                "reverse_dns_name": r.reverse_dns_name,
                "reverse_dns_match": r.reverse_dns_match,
                "reverse_dns_error": r.reverse_dns_error,
                "public_dns_ips": _json_list(r.public_dns_ips),
                "public_dns_status": r.public_dns_status,
                "dns_validation_warning": r.dns_validation_warning,
                "dns_sinkhole_match": r.dns_sinkhole_match,
                "dns_sinkhole_range": r.dns_sinkhole_range,
                "dns_ms": r.dns_ms,
                "success": r.success,
                "error": r.error,
                "endpoint_probe_protocol": r.endpoint_probe_protocol,
                "endpoint_avg_ms": r.endpoint_avg_ms,
                "endpoint_loss_pct": r.endpoint_loss_pct,
                "endpoint_jitter_ms": r.endpoint_jitter_ms,
                "tracepath": _json_object(r.tracepath_json),
                "incident_context": _json_object(r.incident_context_json),
            }
            for r in runs
        ]
    finally:
        session.close()


@app.get("/api/incident-context")
def api_incident_context(
    target: str,
    window: str = "24h",
    start: Optional[str] = None,
    end: Optional[str] = None,
    _auth: None = Depends(require_read_api_auth),
):
    session = SessionLocal()
    try:
        since, until = _time_range(window, start, end)
        query = (
            session.query(Run)
            .filter(
                Run.target == target,
                Run.timestamp >= since,
                Run.incident_context_json.isnot(None),
            )
        )
        if until is not None:
            query = query.filter(Run.timestamp <= until)
        run = query.order_by(Run.timestamp.desc()).first()
        if run is None:
            return {"timestamp": None, "context": None}
        return {
            "timestamp": run.timestamp.isoformat() + "Z",
            "context": _json_object(run.incident_context_json),
        }
    finally:
        session.close()


@app.get("/api/events")
def api_events(
    limit: int = Query(100, ge=1, le=500),
    target: Optional[str] = None,
    event_id: Optional[int] = Query(None, ge=1),
    window: Optional[str] = None,
    start: Optional[str] = None,
    end: Optional[str] = None,
    _auth: None = Depends(require_read_api_auth),
):
    session = SessionLocal()
    try:
        query = session.query(Run).filter(Run.incident_context_json.isnot(None))
        if target:
            query = query.filter(Run.target == target)
        if event_id is not None:
            query = query.filter(Run.id == event_id)
        if window is not None:
            since, until = _time_range(window, start, end)
            query = query.filter(Run.timestamp >= since)
            if until is not None:
                query = query.filter(Run.timestamp <= until)
        runs = query.order_by(Run.timestamp.desc()).limit(limit).all()
        return [
            {
                "id": run.id,
                "target": run.target,
                "timestamp": run.timestamp.isoformat() + "Z",
                "context": _json_object(run.incident_context_json),
            }
            for run in runs
        ]
    finally:
        session.close()


@app.get("/api/runs/{run_id}/hops")
def api_run_hops(run_id: int, _auth: None = Depends(require_read_api_auth)):
    session = SessionLocal()
    try:
        run = session.get(Run, run_id)
        if not run:
            raise HTTPException(status_code=404, detail="run not found")
        hops = session.query(Hop).filter(Hop.run_id == run_id).order_by(Hop.hop_num.asc()).all()
        result = []
        for hop in hops:
            network_class, network_type = _classify_hop_network(hop.host, hop.asn)
            result.append({
                "hop_num": hop.hop_num,
                "host": hop.host,
                "probe_source": hop.probe_source,
                "loss_pct": hop.loss_pct,
                "sent": hop.sent,
                "last_ms": hop.last_ms,
                "avg_ms": hop.avg_ms,
                "best_ms": hop.best_ms,
                "worst_ms": hop.worst_ms,
                "stdev_ms": hop.stdev_ms,
                "asn": hop.asn,
                "asn_source": hop.asn_source,
                "bgp_prefix": hop.bgp_prefix,
                "network_class": network_class,
                "network_type": network_type,
                "org": hop.org,
                "country": hop.country,
                "city": hop.city,
            })
        return result
    finally:
        session.close()


@app.get("/api/export.csv")
def api_export_csv(
    target: str,
    window: str = "24h",
    start: Optional[str] = None,
    end: Optional[str] = None,
    _auth: None = Depends(require_read_api_auth),
):
    session = SessionLocal()
    try:
        since, until = _time_range(window, start, end)
        query = session.query(Run).filter(Run.target == target, Run.timestamp >= since)
        if until is not None:
            query = query.filter(Run.timestamp <= until)
        runs = query.order_by(Run.timestamp.asc()).all()
        hops_by_run = effective_path_hops(session, [run.id for run in runs])

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "timestamp", "target", "resolved_ip", "dns_sinkhole_match", "dns_sinkhole_range", "dns_validation_warning", "dns_ms", "success", "error", "hop_count",
                "dest_avg_ms", "dest_loss_pct", "dest_jitter_ms", "endpoint_probe_protocol",
                "endpoint_avg_ms", "endpoint_loss_pct", "endpoint_jitter_ms",
            ]
        )
        for run in runs:
            last_hop = hops_by_run.get(run.id)
            writer.writerow(
                [
                    run.timestamp.isoformat() + "Z",
                    run.target,
                    run.resolved_ip,
                    run.dns_sinkhole_match if run.dns_sinkhole_match is not None else "",
                    run.dns_sinkhole_range or "",
                    run.dns_validation_warning or "",
                    run.dns_ms,
                    run.success,
                    run.error or "",
                    last_hop.hop_num if last_hop else "",
                    last_hop.avg_ms if last_hop else "",
                    last_hop.loss_pct if last_hop else "",
                    last_hop.stdev_ms if last_hop else "",
                    run.endpoint_probe_protocol or "",
                    run.endpoint_avg_ms if run.endpoint_avg_ms is not None else "",
                    run.endpoint_loss_pct if run.endpoint_loss_pct is not None else "",
                    run.endpoint_jitter_ms if run.endpoint_jitter_ms is not None else "",
                ]
            )

        buf.seek(0)
        filename = f"{target}_{window}.csv"
        return StreamingResponse(
            iter([buf.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )
    finally:
        session.close()
