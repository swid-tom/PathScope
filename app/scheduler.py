"""Scheduled jobs: run probes for each target and prune old data."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import logging
from typing import Optional

import requests
from apscheduler.jobstores.base import JobLookupError
from apscheduler.schedulers.background import BackgroundScheduler

from app.config import AppConfig, TargetConfig
from app.db import AlertEvent, Hop, PortCheck, Run, SessionLocal
from app.probes import (
    dns_probe,
    endpoint_probe,
    geoip,
    incident_context,
    mtr_probe,
    port_probe,
    tls_probe,
    traceroute_probe,
    tracepath_probe,
)
from app.queries import effective_path_hop

log = logging.getLogger("pathscope.scheduler")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _sinkhole_range_for_ip(ip: str, ranges: list[str]) -> Optional[str]:
    try:
        address = ipaddress.ip_address(ip)
        for cidr in ranges:
            if address in ipaddress.ip_network(cidr, strict=False):
                return cidr
    except ValueError:
        return None
    return None


def _path_hosts_from_hubs(hubs: list[dict]) -> list[str]:
    return [h.get("host") or "???" for h in hubs if h.get("host") and h.get("host") != "???"]


def _path_signature_from_hubs(hubs: list[dict]) -> str:
    return "|".join(_path_hosts_from_hubs(hubs))


def _effective_metrics(run: Run, hop: Hop | None) -> dict[str, tuple[float | None, str]]:
    return {
        "latency": (
            run.endpoint_avg_ms if run.endpoint_avg_ms is not None else hop.avg_ms if hop else None,
            "endpoint" if run.endpoint_avg_ms is not None else "mtr",
        ),
        "jitter": (
            run.endpoint_jitter_ms if run.endpoint_jitter_ms is not None else hop.stdev_ms if hop else None,
            "endpoint" if run.endpoint_jitter_ms is not None else "mtr",
        ),
        "loss": (
            run.endpoint_loss_pct if run.endpoint_loss_pct is not None else hop.loss_pct if hop else None,
            "endpoint" if run.endpoint_loss_pct is not None else "mtr",
        ),
    }


def _alert_thresholds(cfg: AppConfig, target: TargetConfig) -> dict[str, float]:
    return {
        "latency": target.alert_latency_ms if target.alert_latency_ms is not None else getattr(cfg, "alert_latency_ms", 250),
        "jitter": target.alert_jitter_ms if target.alert_jitter_ms is not None else getattr(cfg, "alert_jitter_ms", 50),
        "loss": target.alert_loss_pct if target.alert_loss_pct is not None else getattr(cfg, "alert_loss_pct", 2),
    }


def _endpoint_failed(run: Run | None) -> bool:
    return bool(
        run
        and run.endpoint_probe_protocol
        and (
            run.endpoint_error
            or (run.endpoint_loss_pct is not None and run.endpoint_loss_pct >= 100)
        )
    )


def _service_results(ports: list[PortCheck]) -> dict[tuple[str, int], bool]:
    return {(port.protocol, port.port): bool(port.success) for port in ports}


def _record_alert(session, cfg: AppConfig, run: Run, severity: str, kind: str, message: str, details: Optional[dict] = None) -> None:
    if not cfg.alert_enabled:
        return
    event = AlertEvent(
        target=run.target,
        run_id=run.id,
        severity=severity,
        kind=kind,
        message=message,
        details=json.dumps(details or {}, sort_keys=True),
    )
    session.add(event)
    if cfg.alert_webhook_url:
        try:
            response = requests.post(
                cfg.alert_webhook_url,
                json={"target": run.target, "severity": severity, "kind": kind, "message": message, "run_id": run.id, "details": details or {}},
                timeout=5,
            )
            response.raise_for_status()
        except requests.RequestException:
            log.exception("alert webhook failed for %s", run.target)


def _evaluate_alerts(session, cfg: AppConfig, target: TargetConfig, run: Run) -> None:
    previous_run = (
        session.query(Run)
        .filter(Run.target == run.target, Run.id < run.id)
        .order_by(Run.id.desc())
        .first()
    )
    if cfg.alert_enabled:
        if not run.success:
            if previous_run is None or previous_run.success:
                message = run.error or "Network path probe failed"
                endpoint_status = (
                    "not configured"
                    if not run.endpoint_probe_protocol
                    else "down"
                    if _endpoint_failed(run)
                    else "up"
                    if run.endpoint_avg_ms is not None
                    else "unknown"
                )
                _record_alert(
                    session,
                    cfg,
                    run,
                    "critical",
                    "probe_failure",
                    f"MTR path probe failed: {message}",
                    {
                        "probe": "mtr",
                        "error": message,
                        "endpoint_status": endpoint_status,
                        "previous_run_id": previous_run.id if previous_run else None,
                    },
                )
        elif previous_run is not None and not previous_run.success:
            _record_alert(
                session,
                cfg,
                run,
                "info",
                "probe_recovery",
                "MTR path probe recovered",
                {"previous_run_id": previous_run.id, "previous_error": previous_run.error},
            )

    hop = effective_path_hop(session, run.id)
    previous_hop = effective_path_hop(session, previous_run.id) if previous_run else None
    thresholds = _alert_thresholds(cfg, target)
    metrics = _effective_metrics(run, hop)
    previous_metrics = _effective_metrics(previous_run, previous_hop) if previous_run else {}

    if not cfg.alert_enabled:
        return

    current_ports = session.query(PortCheck).filter(PortCheck.run_id == run.id).all()
    previous_ports = (
        session.query(PortCheck).filter(PortCheck.run_id == previous_run.id).all()
        if previous_run
        else []
    )

    endpoint_failed = _endpoint_failed(run)
    previous_endpoint_failed = _endpoint_failed(previous_run)
    if endpoint_failed and not previous_endpoint_failed:
        _record_alert(
            session,
            cfg,
            run,
            "critical",
            "endpoint_failure",
            f"Endpoint probe failed: {run.endpoint_error or '100% packet loss'}",
            {
                "error": run.endpoint_error,
                "endpoint_probe_protocol": run.endpoint_probe_protocol,
                "endpoint_loss_pct": run.endpoint_loss_pct,
            },
        )
    elif run.endpoint_probe_protocol and previous_endpoint_failed and not endpoint_failed:
        _record_alert(
            session,
            cfg,
            run,
            "info",
            "endpoint_recovery",
            "Endpoint probe recovered",
            {"endpoint_probe_protocol": run.endpoint_probe_protocol},
        )

    current_services = _service_results(current_ports)
    previous_services = _service_results(previous_ports)
    for (protocol, port), success in current_services.items():
        was_successful = previous_services.get((protocol, port))
        if not success and was_successful is not False:
            _record_alert(
                session,
                cfg,
                run,
                "critical",
                "service_failure",
                f"{protocol.upper()}/{port} check failed",
                {
                    "protocol": protocol,
                    "port": port,
                    "error": next(
                        (
                            check.error
                            for check in current_ports
                            if check.protocol == protocol and check.port == port
                        ),
                        None,
                    ),
                },
            )
        elif success and was_successful is False:
            _record_alert(
                session,
                cfg,
                run,
                "info",
                "service_recovery",
                f"{protocol.upper()}/{port} check recovered",
                {"protocol": protocol, "port": port},
            )

    path_change = target.alert_path_change if target.alert_path_change is not None else cfg.alert_path_change

    if path_change and run.path_changed:
        previous = (
            session.query(Run)
            .filter(Run.target == run.target, Run.id != run.id, Run.success.is_(True), Run.path_signature.isnot(None))
            .order_by(Run.timestamp.desc())
            .first()
        )
        previous_path = previous.path_signature.split("|") if previous and previous.path_signature else []
        current_path = run.path_signature.split("|") if run.path_signature else []
        details = {
            "previous_run_id": previous.id if previous else None,
            "previous_timestamp": previous.timestamp.isoformat() + "Z" if previous else None,
            "previous_path": previous_path,
            "current_path": current_path,
            "added_hops": [hop for hop in current_path if hop not in previous_path],
            "removed_hops": [hop for hop in previous_path if hop not in current_path],
            "previous_hop_count": len(previous_path),
            "current_hop_count": len(current_path),
        }
        _record_alert(session, cfg, run, "warning", "path_change", "Network path changed from previous successful run", details)

    for metric, (value, source) in metrics.items():
        if value is None:
            continue
        threshold = thresholds[metric]
        previous_value = previous_metrics.get(metric, (None, source))[0]
        is_breached = value >= threshold
        was_breached = previous_value is not None and previous_value >= threshold
        if is_breached == was_breached:
            continue

        unit = "%" if metric == "loss" else "ms"
        severity = "warning" if metric == "jitter" else "critical"
        if is_breached:
            _record_alert(
                session,
                cfg,
                run,
                severity,
                metric,
                f"{metric.capitalize()} {value:.1f}{unit} >= {threshold:.1f}{unit}",
                {
                    "measured_pct" if metric == "loss" else "measured_ms": value,
                    "threshold_pct" if metric == "loss" else "threshold_ms": threshold,
                    "source": source,
                    "endpoint_probe_protocol": run.endpoint_probe_protocol,
                    "hop_num": hop.hop_num if hop else None,
                    "host": hop.host if hop else None,
                },
            )
        else:
            _record_alert(
                session,
                cfg,
                run,
                "info",
                f"{metric}_recovery",
                f"{metric.capitalize()} returned below its {threshold:.1f}{unit} limit",
                {
                    "measured_pct" if metric == "loss" else "measured_ms": value,
                    "threshold_pct" if metric == "loss" else "threshold_ms": threshold,
                    "source": source,
                },
            )


def probe_target(target: TargetConfig, cfg: AppConfig) -> None:
    session = SessionLocal()
    try:
        tos = (target.dscp << 2) if target.dscp is not None else None
        ips, dns_ms, dns_err = dns_probe.resolve(target.host)
        resolved_ip = ips[0] if ips else None
        sinkhole_range = _sinkhole_range_for_ip(resolved_ip, cfg.dns_sinkhole_ranges) if resolved_ip else None
        hubs = []
        geo_map = {}
        previous = None
        service_checks = []

        run = Run(
            target=target.host,
            timestamp=dt.datetime.utcnow(),
            resolved_ip=resolved_ip,
            dns_ms=dns_ms,
            success=bool(resolved_ip),
            error=dns_err,
            dns_sinkhole_match=bool(sinkhole_range),
            dns_sinkhole_range=sinkhole_range,
            dns_validation_warning=f"Resolved IP is in configured DNS sinkhole/security range {sinkhole_range}" if sinkhole_range else None,
        )
        session.add(run)
        session.flush()
        prior_run = (
            session.query(Run)
            .filter(Run.target == target.host, Run.id != run.id)
            .order_by(Run.timestamp.desc(), Run.id.desc())
            .first()
        )

        if resolved_ip:
            mtr_protocol = target.mtr_protocol or cfg.mtr_protocol
            mtr_port = target.mtr_port or cfg.mtr_port
            hubs, mtr_err = mtr_probe.run_mtr(
                resolved_ip,
                count=cfg.mtr_count,
                protocol=mtr_protocol,
                port=mtr_port,
                tos=tos,
            )
            max_hops = max(
                (int(hub["count"]) for hub in (hubs or []) if str(hub.get("count", "")).isdigit()),
                default=30,
            )
            if target.tracepath_enabled and mtr_protocol == "udp":
                tracepath_result, tracepath_err = tracepath_probe.run_tracepath(
                    resolved_ip,
                    max_hops=max_hops,
                    port=mtr_port,
                )
                if tracepath_result is None:
                    tracepath_result = {
                        "protocol": "udp",
                        "port": mtr_port,
                        "error": tracepath_err or "tracepath did not return results",
                    }
                    log.warning("tracepath sidecar failed for %s: %s", target.host, tracepath_result["error"])
                else:
                    tracepath_result["port"] = mtr_port
                run.tracepath_json = json.dumps(tracepath_result, separators=(",", ":"))

            if hubs:
                if any(not hub.get("host") or hub.get("host") == "???" for hub in hubs):
                    traceroute_hubs, traceroute_err = traceroute_probe.run_traceroute(
                        resolved_ip,
                        max_hops=max_hops,
                        protocol=mtr_protocol,
                        port=mtr_port,
                        tos=tos,
                    )
                    if traceroute_hubs is not None:
                        hubs = traceroute_probe.fill_unknown_hops(hubs, traceroute_hubs)
                    elif traceroute_err:
                        log.warning("traceroute fallback failed for %s: %s", target.host, traceroute_err)
                else:
                    hubs = traceroute_probe.fill_unknown_hops(hubs, [])

                signature = _path_signature_from_hubs(hubs)
                previous = (
                    session.query(Run)
                    .filter(Run.target == target.host, Run.id != run.id, Run.success.is_(True), Run.path_signature.isnot(None))
                    .order_by(Run.timestamp.desc())
                    .first()
                )
                run.path_signature = signature
                run.path_changed = bool(previous and previous.path_signature != signature)

                hop_ips = [h.get("host") for h in hubs if h.get("host") and _is_ip(h["host"])]
                geo_map = geoip.lookup_batch(hop_ips, cfg.geoip_cache_ttl_seconds) if cfg.geoip_enabled else {}

                for hub in hubs:
                    host = hub.get("host") or "???"
                    geo = geo_map.get(host, {})
                    session.add(
                        Hop(
                            run_id=run.id,
                            hop_num=hub.get("count"),
                            host=host,
                            loss_pct=hub.get("Loss%"),
                            sent=hub.get("Snt"),
                            last_ms=hub.get("Last"),
                            avg_ms=hub.get("Avg"),
                            best_ms=hub.get("Best"),
                            worst_ms=hub.get("Wrst"),
                            stdev_ms=hub.get("StDev"),
                            asn=geo.get("as"),
                            asn_source=geo.get("asn_source"),
                            bgp_prefix=geo.get("bgp_prefix"),
                            org=geo.get("org"),
                            country=geo.get("country"),
                            city=geo.get("city"),
                            probe_source=hub.get("probe_source", "mtr"),
                        )
                    )
            else:
                run.error = mtr_err
                run.success = False

            endpoint_enabled = target.endpoint_probe_enabled if target.endpoint_probe_enabled is not None else cfg.endpoint_probe_enabled
            if endpoint_enabled:
                protocol = (target.endpoint_probe_protocol or cfg.endpoint_probe_protocol).lower().strip()
                endpoint_count = target.endpoint_probe_count or cfg.endpoint_probe_count
                endpoint_port = target.endpoint_probe_port or cfg.endpoint_probe_port or (target.tcp_ports[0] if target.tcp_ports else 443)
                if protocol == "icmp":
                    ok, avg_ms, loss_pct, jitter_ms, err = endpoint_probe.icmp_ping(
                        resolved_ip, count=endpoint_count, timeout=cfg.port_timeout_seconds, tos=tos
                    )
                    run.endpoint_probe_protocol = "icmp"
                else:
                    ok, avg_ms, loss_pct, jitter_ms, err = endpoint_probe.tcp_probe(
                        resolved_ip, port=endpoint_port, count=endpoint_count, timeout=cfg.port_timeout_seconds, tos=tos
                    )
                    run.endpoint_probe_protocol = f"tcp/{endpoint_port}"
                run.endpoint_avg_ms = avg_ms
                run.endpoint_loss_pct = loss_pct
                run.endpoint_jitter_ms = jitter_ms
                run.endpoint_error = None if ok else err

            for tcp_port in target.tcp_ports:
                ok, ms, err = port_probe.tcp_check(resolved_ip, tcp_port, timeout=cfg.port_timeout_seconds, tos=tos)
                service_checks.append({"protocol": "tcp", "port": tcp_port, "success": ok, "error": err})
                session.add(
                    PortCheck(run_id=run.id, protocol="tcp", port=tcp_port, success=ok, latency_ms=ms, error=err)
                )
                if cfg.tls_enabled:
                    tls_ok, tls_ms, tls_err = tls_probe.tls_check(target.host, resolved_ip, tcp_port, timeout=cfg.port_timeout_seconds, tos=tos)
                    service_checks.append(
                        {"protocol": "tls", "port": tcp_port, "success": tls_ok, "error": tls_err}
                    )
                    session.add(
                        PortCheck(run_id=run.id, protocol="tls", port=tcp_port, success=tls_ok, latency_ms=tls_ms, error=tls_err)
                    )

            if cfg.stun_enabled:
                ok, ms, err = port_probe.stun_check(resolved_ip, cfg.stun_port, timeout=cfg.port_timeout_seconds, tos=tos)
                service_checks.append(
                    {"protocol": "udp-stun", "port": cfg.stun_port, "success": ok, "error": err}
                )
                session.add(
                    PortCheck(
                        run_id=run.id, protocol="udp-stun", port=cfg.stun_port, success=ok, latency_ms=ms, error=err
                    )
                )

            session.flush()

        trigger_reasons = []
        if not resolved_ip and (prior_run is None or prior_run.success):
            trigger_reasons.append("dns_failure")
        if resolved_ip and not run.success and (prior_run is None or prior_run.success):
            trigger_reasons.append("mtr_failure")
        if run.path_changed:
            trigger_reasons.append("path_change")
        previous_endpoint_failure = _endpoint_failed(prior_run)
        endpoint_failure = _endpoint_failed(run)
        if endpoint_failure and not previous_endpoint_failure:
            trigger_reasons.append("endpoint_failure")
        elif run.endpoint_probe_protocol and previous_endpoint_failure and not endpoint_failure:
            trigger_reasons.append("endpoint_recovery")
        if (
            run.endpoint_loss_pct is not None
            and run.endpoint_loss_pct > 0
            and not (prior_run and prior_run.endpoint_loss_pct and prior_run.endpoint_loss_pct > 0)
        ):
            trigger_reasons.append("endpoint_loss")

        thresholds = _alert_thresholds(cfg, target)
        current_hop = effective_path_hop(session, run.id)
        previous_hop = effective_path_hop(session, prior_run.id) if prior_run else None
        current_metrics = _effective_metrics(run, current_hop)
        previous_metrics = _effective_metrics(prior_run, previous_hop) if prior_run else {}
        triggered_metrics = {}
        for metric, (value, source) in current_metrics.items():
            threshold = thresholds[metric]
            previous_value = previous_metrics.get(metric, (None, source))[0]
            if value is not None and value >= threshold and (
                previous_value is None or previous_value < threshold
            ):
                trigger_reasons.append(f"{metric}_threshold")
                triggered_metrics[metric] = {
                    "value": value,
                    "threshold": threshold,
                    "source": source,
                }

        current_failed_services = {
            (check["protocol"], check["port"])
            for check in service_checks
            if not check["success"]
        }
        current_service_results = {
            (check["protocol"], check["port"]): check["success"] for check in service_checks
        }
        previous_service_results = _service_results(prior_run.port_checks) if prior_run else {}
        new_service_failures = {
            service
            for service in current_failed_services
            if previous_service_results.get(service) is not False
        }
        recovered_services = {
            service
            for service, success in current_service_results.items()
            if success and previous_service_results.get(service) is False
        }
        if new_service_failures:
            trigger_reasons.append("service_failure")
        if recovered_services:
            trigger_reasons.append("service_recovery")

        if trigger_reasons:
            if cfg.geoip_enabled and resolved_ip and resolved_ip not in geo_map:
                geo_map.update(geoip.lookup_batch([resolved_ip], cfg.geoip_cache_ttl_seconds))

            def route_snapshot(route_hubs, metadata):
                return [
                    {
                        "hop": item.get("count"),
                        "host": item.get("host") or "???",
                        "asn": metadata.get(item.get("host") or "", {}).get("as"),
                        "bgp_prefix": metadata.get(item.get("host") or "", {}).get("bgp_prefix"),
                    }
                    for item in route_hubs
                ]

            current_route = route_snapshot(hubs, geo_map)
            previous_route = []
            if previous is not None:
                previous_route = [
                    {
                        "hop": hop.hop_num,
                        "host": hop.host,
                        "asn": hop.asn,
                        "bgp_prefix": hop.bgp_prefix,
                    }
                    for hop in sorted(previous.hops, key=lambda item: item.hop_num or 0)
                ]

            target_metadata = geo_map.get(resolved_ip, {}) if resolved_ip else {}
            prefix = (target_metadata.get("bgp_prefix") or "").split(",")[0].strip() or None
            origin_asns = [
                asn.strip()
                for asn in (target_metadata.get("as") or "").split(",")
                if asn.strip()
            ]
            local = {
                "target": target.host,
                "resolved_ip": resolved_ip,
                "path_changed": bool(run.path_changed),
                "path_signature": run.path_signature,
                "previous_path": previous_route,
                "current_path": current_route,
                "mtr_success": bool(run.success),
                "mtr_error": run.error,
                "mtr_status": "up" if run.success else "down",
                "endpoint_protocol": run.endpoint_probe_protocol,
                "endpoint_status": (
                    "not_configured"
                    if run.endpoint_probe_protocol is None
                    else "down"
                    if endpoint_failure
                    else "up"
                    if run.endpoint_avg_ms is not None
                    else "unknown"
                ),
                "endpoint_avg_ms": run.endpoint_avg_ms,
                "endpoint_loss_pct": run.endpoint_loss_pct,
                "endpoint_jitter_ms": run.endpoint_jitter_ms,
                "endpoint_error": run.endpoint_error,
                "metric_thresholds": thresholds,
                "triggered_metrics": triggered_metrics,
                "failed_services": [
                    {"protocol": protocol, "port": port}
                    for protocol, port in sorted(new_service_failures)
                ],
                "recovered_services": [
                    {"protocol": protocol, "port": port}
                    for protocol, port in sorted(recovered_services)
                ],
                "service_checks": service_checks,
            }
            context = incident_context.collect_incident_context(
                event_time=run.timestamp,
                trigger_reasons=trigger_reasons,
                local=local,
                prefix=prefix,
                origin_asns=origin_asns,
                status_page_url=target.status_page_url,
            )
            run.incident_context_json = json.dumps(context, separators=(",", ":"))

        _evaluate_alerts(session, cfg, target, run)
        session.commit()
    except Exception:
        log.exception("probe_target failed for %s", target.host)
        session.rollback()
    finally:
        session.close()


def prune_old_data(cfg: AppConfig) -> None:
    session = SessionLocal()
    try:
        retention_days = cfg.retention_days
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
        if deleted:
            log.info("pruned %d runs older than %d days", deleted, retention_days)
        if deleted_alerts:
            log.info("pruned %d alerts older than %d days", deleted_alerts, retention_days)
    except Exception:
        log.exception("prune_old_data failed")
        session.rollback()
    finally:
        session.close()


def start_scheduler(cfg: AppConfig) -> BackgroundScheduler:
    scheduler = BackgroundScheduler(timezone="UTC")
    target_count = max(len(cfg.targets), 1)
    probe_spacing = max(1, int(cfg.interval_seconds / target_count))

    for index, target in enumerate(cfg.targets):
        schedule_target_probe(scheduler, cfg, target, delay_seconds=index * probe_spacing)

    scheduler.add_job(
        prune_old_data,
        "interval",
        hours=6,
        args=[cfg],
        id="prune_old_data",
        max_instances=1,
    )

    scheduler.start()
    return scheduler


def schedule_target_probe(
    scheduler: BackgroundScheduler,
    cfg: AppConfig,
    target: TargetConfig,
    delay_seconds: int = 0,
) -> None:
    scheduler.add_job(
        probe_target,
        "interval",
        seconds=cfg.interval_seconds,
        args=[target, cfg],
        id=f"probe:{target.host}",
        next_run_time=dt.datetime.utcnow() + dt.timedelta(seconds=delay_seconds),
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )


def unschedule_target_probe(scheduler: BackgroundScheduler, host: str) -> None:
    try:
        scheduler.remove_job(f"probe:{host}")
    except JobLookupError:
        pass
