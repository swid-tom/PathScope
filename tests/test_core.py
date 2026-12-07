import datetime as dt
import errno
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.security import HTTPBasicCredentials
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request
import yaml

from app.config import TargetConfig, load_config
from app.config_store import update_config_file, update_config_section
from app.db import AlertEvent, Base, Hop, PortCheck, Run
from app import db, main
from app.main import _sample_chart_runs, _time_range
from app.queries import (
    classify_status,
    effective_path_hop,
    effective_path_hops,
    integer_hop_count,
    last_path_change,
    quality_score,
    service_reachability,
)
from app.scheduler import _evaluate_alerts, prune_old_data


class CoreBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.session = sessionmaker(bind=self.engine, expire_on_commit=False)()

    def tearDown(self):
        self.session.close()
        self.engine.dispose()

    def add_run(self, **values):
        values.setdefault("target", "monitor.example")
        values.setdefault("timestamp", dt.datetime(2026, 1, 1))
        values.setdefault("success", True)
        run = Run(**values)
        self.session.add(run)
        self.session.flush()
        return run

    def test_init_db_migrates_bgp_fields_on_an_existing_database(self):
        legacy_engine = create_engine("sqlite:///:memory:")
        try:
            with legacy_engine.begin() as connection:
                connection.exec_driver_sql(
                    "CREATE TABLE runs (id INTEGER PRIMARY KEY, target VARCHAR, timestamp DATETIME)"
                )
                connection.exec_driver_sql(
                    "CREATE TABLE hops (id INTEGER PRIMARY KEY, run_id INTEGER, asn VARCHAR)"
                )
                connection.exec_driver_sql(
                    "CREATE TABLE alert_events (id INTEGER PRIMARY KEY, target VARCHAR, timestamp DATETIME)"
                )

            with patch.object(db, "engine", legacy_engine):
                db.init_db()

            with legacy_engine.connect() as connection:
                hop_columns = {
                    row[1] for row in connection.exec_driver_sql("PRAGMA table_info(hops)").fetchall()
                }
                run_columns = {
                    row[1] for row in connection.exec_driver_sql("PRAGMA table_info(runs)").fetchall()
                }
            self.assertIn("asn_source", hop_columns)
            self.assertIn("bgp_prefix", hop_columns)
            self.assertIn("probe_source", hop_columns)
            self.assertIn("incident_context_json", run_columns)
            self.assertIn("tracepath_json", run_columns)
        finally:
            legacy_engine.dispose()

    def test_effective_hops_are_loaded_in_bulk_and_ignore_unresponsive_hops(self):
        first = self.add_run()
        second = self.add_run(timestamp=dt.datetime(2026, 1, 2))
        self.session.add_all(
            [
                Hop(run_id=first.id, hop_num=1, host="192.0.2.1", avg_ms=10, loss_pct=0),
                Hop(run_id=first.id, hop_num=2, host="???", avg_ms=None, loss_pct=100),
                Hop(run_id=first.id, hop_num=3, host="192.0.2.3", avg_ms=30, loss_pct=0),
                Hop(run_id=second.id, hop_num=1, host="???", avg_ms=None, loss_pct=100),
            ]
        )
        self.session.flush()

        effective = effective_path_hops(self.session, [first.id, second.id])

        self.assertEqual(effective[first.id].hop_num, 3)
        self.assertEqual(effective[second.id].hop_num, 1)
        self.assertEqual(effective_path_hop(self.session, first.id).avg_ms, 30)

    def test_empty_service_checks_do_not_report_false_unreachable(self):
        run = Run(
            success=True,
            endpoint_probe_protocol="tcp/443",
            endpoint_avg_ms=12.0,
            endpoint_error=None,
        )
        self.assertTrue(service_reachability(run, []))
        self.assertIsNone(service_reachability(Run(success=True), []))
        self.assertIsNone(
            service_reachability(
                Run(success=True, endpoint_probe_protocol="tcp/443"),
                [],
            )
        )
        self.assertFalse(service_reachability(run, [PortCheck(success=False)]))

    def test_sqlite_connections_enable_foreign_key_enforcement(self):
        engine = create_engine("sqlite:///:memory:")
        event.listen(engine, "connect", db._configure_sqlite)
        try:
            with engine.connect() as connection:
                self.assertEqual(connection.exec_driver_sql("PRAGMA foreign_keys").scalar(), 1)
        finally:
            engine.dispose()

    def test_status_classification_distinguishes_unconfigured_services(self):
        status, reasons = classify_status(None, None, None, 150, 300, 2, 10)
        self.assertEqual(status, "green")
        self.assertEqual(reasons, [])

        status, reasons = classify_status(None, None, False, 150, 300, 2, 10)
        self.assertEqual(status, "red")
        self.assertEqual(reasons, ["service port unreachable"])

    def test_hop_counts_are_normalized_to_non_negative_integers(self):
        self.assertEqual(integer_hop_count(12), 12)
        self.assertEqual(integer_hop_count(12.0), 12)
        self.assertIsNone(integer_hop_count(12.9))
        self.assertIsNone(integer_hop_count(12.5))
        self.assertIsNone(integer_hop_count(-1))
        self.assertIsNone(integer_hop_count(None))

    def test_last_path_change_returns_latest_successful_change(self):
        older_change = self.add_run(
            timestamp=dt.datetime(2026, 1, 1),
            path_changed=True,
            success=True,
        )
        newer_change = self.add_run(
            timestamp=dt.datetime(2026, 1, 2),
            path_changed=True,
            success=True,
        )
        newer_no_change = self.add_run(
            timestamp=dt.datetime(2026, 1, 3),
            path_changed=False,
            success=True,
        )
        self.add_run(
            timestamp=dt.datetime(2026, 1, 4),
            path_changed=True,
            success=False,
        )
        self.session.commit()

        result = last_path_change(self.session, "monitor.example")

        self.assertEqual(result, newer_change.timestamp)
        self.assertNotEqual(result, older_change.timestamp)
        self.assertNotEqual(result, newer_no_change.timestamp)
        self.assertEqual(
            last_path_change(self.session, "monitor.example", at=dt.datetime(2026, 1, 1, 12)),
            older_change.timestamp,
        )
        self.assertIsNone(last_path_change(self.session, "never-seen.example"))

    def test_api_status_uses_endpoint_probe_when_no_service_ports_are_configured(self):
        run = self.add_run(
            endpoint_probe_protocol="tcp/443",
            endpoint_avg_ms=12.0,
            endpoint_error=None,
        )
        self.session.commit()
        session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        with patch.object(main, "SessionLocal", session_factory):
            result = main.api_status(
                target=run.target,
                latency_warning_ms=150,
                latency_critical_ms=300,
                loss_warning_pct=2,
                loss_critical_pct=10,
                _auth=None,
            )

        self.assertEqual(result["status"], "green")
        self.assertTrue(result["service_reachable"])

        no_service_probe = self.add_run(
            target="without-checks.example",
            endpoint_probe_protocol=None,
            endpoint_avg_ms=None,
        )
        self.session.commit()
        with patch.object(main, "SessionLocal", session_factory):
            result = main.api_status(
                target=no_service_probe.target,
                latency_warning_ms=150,
                latency_critical_ms=300,
                loss_warning_pct=2,
                loss_critical_pct=10,
                _auth=None,
            )

        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["service_reachable"])

    def test_api_status_reports_path_failure_as_partial_when_endpoint_is_reachable(self):
        run = self.add_run(
            success=False,
            error="MTR timed out",
            endpoint_probe_protocol="tcp/443",
            endpoint_avg_ms=20,
            endpoint_loss_pct=0,
            endpoint_jitter_ms=1,
        )
        self.session.commit()
        session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        with patch.object(main, "SessionLocal", session_factory):
            result = main.api_status(
                target=run.target,
                latency_warning_ms=150,
                latency_critical_ms=300,
                loss_warning_pct=2,
                loss_critical_pct=10,
                _auth=None,
            )

        self.assertEqual(result["status"], "amber")
        self.assertEqual(result["mtr_status"], "down")
        self.assertEqual(result["endpoint_status"], "up")
        self.assertTrue(result["service_reachable"])

    def test_api_latest_includes_effective_metric_thresholds(self):
        run = self.add_run()
        self.session.commit()
        target = TargetConfig(
            host=run.target,
            label=run.target,
            alert_latency_ms=100,
            alert_jitter_ms=None,
            alert_loss_pct=3,
        )
        session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        with (
            patch.object(main, "SessionLocal", session_factory),
            patch.object(main.cfg, "targets", [target]),
            patch.object(main.cfg, "alert_latency_ms", 200),
            patch.object(main.cfg, "alert_jitter_ms", 40),
            patch.object(main.cfg, "alert_loss_pct", 5),
            patch.object(main, "baseline_for_target", return_value={"latency_ms": None, "jitter_ms": None}),
            patch.object(main, "last_path_change", return_value=None),
        ):
            result = main.api_latest(_auth=None)

        self.assertEqual(
            result[0]["effective_alerts"],
            {"latency_ms": 100, "jitter_ms": 40, "loss_pct": 3},
        )

    def test_api_latest_returns_the_latest_snapshot_at_or_before_requested_time(self):
        earlier = self.add_run(
            timestamp=dt.datetime(2026, 1, 1),
            endpoint_avg_ms=12,
            path_changed=True,
        )
        later = self.add_run(
            timestamp=dt.datetime(2026, 1, 2),
            endpoint_avg_ms=99,
        )
        self.session.add_all(
            [
                Hop(run_id=earlier.id, hop_num=1, host="192.0.2.1", avg_ms=10, loss_pct=0, stdev_ms=1),
                Hop(run_id=later.id, hop_num=1, host="192.0.2.2", avg_ms=90, loss_pct=0, stdev_ms=2),
            ]
        )
        self.session.commit()
        target = TargetConfig(
            host=earlier.target,
            label=earlier.target,
            alert_latency_ms=100,
            alert_jitter_ms=40,
            alert_loss_pct=3,
        )
        session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        with (
            patch.object(main, "SessionLocal", session_factory),
            patch.object(main.cfg, "targets", [target]),
            patch.object(main.cfg, "alert_latency_ms", 200),
            patch.object(main.cfg, "alert_jitter_ms", 40),
            patch.object(main.cfg, "alert_loss_pct", 5),
            patch.object(main, "baseline_for_target", return_value={"latency_ms": None, "jitter_ms": None}),
            patch.object(main, "last_path_change", return_value=earlier.timestamp),
        ):
            result = main.api_latest(at="2026-01-01T12:00:00Z", _auth=None)

        self.assertEqual(result[0]["timestamp"], "2026-01-01T00:00:00Z")
        self.assertEqual(result[0]["endpoint_avg_ms"], 12)
        self.assertEqual(result[0]["dest_avg_ms"], 10)

    def test_api_runs_can_select_latest_run_at_or_before_requested_time(self):
        earlier = self.add_run(timestamp=dt.datetime(2026, 1, 1))
        later = self.add_run(timestamp=dt.datetime(2026, 1, 2))
        self.session.commit()
        session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        with patch.object(main, "SessionLocal", session_factory):
            runs = main.api_runs(
                target=earlier.target,
                window="custom",
                start="2025-12-31T00:00:00Z",
                end="2026-01-03T00:00:00Z",
                at="2026-01-01T12:00:00Z",
                limit=1,
                _auth=None,
            )

        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["id"], earlier.id)
        self.assertNotEqual(runs[0]["id"], later.id)

    def test_tier1_provider_lookup_requires_an_exact_asn_match(self):
        self.assertEqual(main._tier1_provider_for_asn("AS174 Cogent Communications"), "Cogent Communications")
        self.assertEqual(main._tier1_provider_for_asn("as1299 Arelion"), "Arelion")
        self.assertEqual(main._tier1_provider_for_asn("AS6453, AS174"), "Tata Communications")
        self.assertIsNone(main._tier1_provider_for_asn("AS1740 Example ISP"))
        self.assertIsNone(main._tier1_provider_for_asn("Example ISP AS174"))
        self.assertIsNone(main._tier1_provider_for_asn(None))

    def test_hop_network_classification_marks_tier1_private_cgnat_and_unknown_hops(self):
        run = self.add_run()
        self.session.add_all(
            [
                Hop(
                    run_id=run.id,
                    hop_num=1,
                    host="8.8.8.8",
                    asn="AS174",
                    asn_source="Team Cymru",
                    bgp_prefix="8.8.8.0/24",
                ),
                Hop(run_id=run.id, hop_num=2, host="192.168.1.1"),
                Hop(run_id=run.id, hop_num=3, host="100.64.0.1"),
                Hop(run_id=run.id, hop_num=4, host="???"),
            ]
        )
        self.session.commit()
        session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        with patch.object(main, "SessionLocal", session_factory):
            results = main.api_run_hops(run.id, _auth=None)

        self.assertEqual(
            [(hop["network_class"], hop["network_type"]) for hop in results],
            [
                ("tier1", "Tier 1 ISP — Cogent Communications"),
                ("private", "Private network"),
                ("cgnat", "CGNAT / shared address"),
                ("no-response", "No response"),
            ],
        )
        self.assertEqual(results[0]["asn_source"], "Team Cymru")
        self.assertEqual(results[0]["bgp_prefix"], "8.8.8.0/24")

    def test_time_range_rejects_bad_windows_and_custom_dates(self):
        for window, start, end in (
            ("invalid", None, None),
            ("custom", None, None),
            ("custom", "not-a-date", None),
            ("custom", "2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z"),
        ):
            with self.subTest(window=window, start=start, end=end):
                with self.assertRaises(HTTPException) as raised:
                    _time_range(window, start, end)
                self.assertEqual(raised.exception.status_code, 400)

    def test_read_api_auth_is_opt_in_and_requires_configured_admin_credentials(self):
        with patch.object(main.cfg, "read_api_auth_required", False):
            main.require_read_api_auth(None)

        with patch.multiple(
            main.cfg,
            read_api_auth_required=True,
            admin_auth_enabled=False,
            admin_auth_password_sha256=None,
        ):
            with self.assertRaises(HTTPException) as raised:
                main.require_read_api_auth(None)
            self.assertEqual(raised.exception.status_code, 503)

        with patch.multiple(
            main.cfg,
            read_api_auth_required=True,
            admin_auth_enabled=True,
            admin_auth_username="admin",
            admin_auth_password_sha256=hashlib.sha256(b"secret").hexdigest(),
        ):
            main.require_read_api_auth(HTTPBasicCredentials(username="admin", password="secret"))
            with self.assertRaises(HTTPException) as raised:
                main.require_read_api_auth(HTTPBasicCredentials(username="admin", password="wrong"))
            self.assertEqual(raised.exception.status_code, 401)

        protected_paths = {
            "/api/targets",
            "/api/maintenance/stats",
            "/api/status",
            "/api/latest",
            "/api/alerts",
            "/api/alerts/count",
            "/api/events",
            "/api/summary",
            "/api/runs",
            "/api/runs/{run_id}/hops",
            "/api/export.csv",
        }
        write_paths = [
            ("/api/targets", "POST"),
            ("/api/targets/{host}", "PUT"),
            ("/api/targets/{host}", "DELETE"),
            ("/api/settings/retention", "PUT"),
            ("/api/maintenance/prune", "POST"),
            ("/api/maintenance/vacuum", "POST"),
            ("/api/alerts", "DELETE"),
        ]
        for path in protected_paths:
            with self.subTest(path=path):
                route = next(route for route in main.app.routes if getattr(route, "path", None) == path)
                self.assertIn(
                    main.require_read_api_auth,
                    [dependency.call for dependency in route.dependant.dependencies],
                )
        for path, method in write_paths:
            with self.subTest(path=path, method=method):
                route = next(
                    route
                    for route in main.app.routes
                    if getattr(route, "path", None) == path and method in route.methods
                )
                self.assertIn(
                    main.require_admin_ready,
                    [dependency.call for dependency in route.dependant.dependencies],
                )
        password_route = next(
            route for route in main.app.routes
            if getattr(route, "path", None) == "/api/admin/password"
        )
        self.assertIn(
            main.require_admin,
            [dependency.call for dependency in password_route.dependant.dependencies],
        )

    def test_bootstrap_password_is_hashed_and_forced_rotation_is_persisted(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.yaml"
            config_path.write_text(
                "admin_auth:\n  enabled: true\n  username: admin\n  password_sha256: null\n",
                encoding="utf-8",
            )
            with (
                patch.object(main, "CONFIG_PATH", str(config_path)),
                patch.multiple(
                    main.cfg,
                    admin_auth_enabled=True,
                    admin_auth_password_sha256=None,
                    admin_auth_password_change_required=False,
                ),
            ):
                main._initialize_bootstrap_admin_password()
                saved = yaml.safe_load(config_path.read_text(encoding="utf-8"))
                main.require_admin(
                    HTTPBasicCredentials(username="admin", password="password")
                )

        self.assertEqual(
            saved["admin_auth"]["password_sha256"],
            main.BOOTSTRAP_ADMIN_PASSWORD_SHA256,
        )
        self.assertTrue(saved["admin_auth"]["password_change_required"])

    def test_password_change_persists_hash_and_disables_forced_rotation(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.yaml"
            config_path.write_text(
                "admin_auth:\n  enabled: true\n  username: admin\n  password_sha256: old-hash\n",
                encoding="utf-8",
            )
            with (
                patch.object(main, "CONFIG_PATH", str(config_path)),
                patch.dict(os.environ, {"PATHSCOPE_ADMIN_PASSWORD_SHA256": ""}),
                patch.multiple(
                    main.cfg,
                    admin_auth_enabled=True,
                    admin_auth_password_sha256="old-hash",
                    admin_auth_password_change_required=True,
                ),
            ):
                response = main.api_change_admin_password(
                    main.AdminPasswordChange(new_password="a-strong-new-password"),
                    _auth=None,
                )
                saved = yaml.safe_load(config_path.read_text(encoding="utf-8"))
                main.require_admin(
                    HTTPBasicCredentials(username="admin", password="a-strong-new-password")
                )

        expected_hash = hashlib.sha256(b"a-strong-new-password").hexdigest()
        self.assertEqual(response, {"password_updated": True})
        self.assertEqual(saved["admin_auth"]["password_sha256"], expected_hash)
        self.assertFalse(saved["admin_auth"]["password_change_required"])

    def test_admin_ready_guard_blocks_actions_until_password_rotated(self):
        with (
            patch.multiple(
                main.cfg,
                admin_auth_enabled=True,
                admin_auth_username="admin",
                admin_auth_password_sha256=hashlib.sha256(b"password").hexdigest(),
                admin_auth_password_change_required=True,
            ),
        ):
            with self.assertRaises(HTTPException) as raised:
                main.require_admin_ready(
                    HTTPBasicCredentials(username="admin", password="password")
                )
        self.assertEqual(raised.exception.status_code, 403)

    def test_admin_template_only_shows_password_form_during_forced_change(self):
        request = Request({"type": "http", "method": "GET", "path": "/admin", "headers": []})
        template = main.templates.env.get_template("admin.html")

        forced_html = template.render(
            request=request,
            admin_auth_enabled=True,
            password_change_required=True,
            env_password_managed=False,
        )
        self.assertIn("Change the default admin password", forced_html)
        self.assertNotIn('id="targetForm"', forced_html)

        normal_html = template.render(
            request=request,
            admin_auth_enabled=True,
            password_change_required=False,
            env_password_managed=False,
        )
        self.assertIn('id="targetForm"', normal_html)
        self.assertIn('id="passwordForm"', normal_html)

    def test_chart_sampling_caps_points_and_keeps_range_endpoints(self):
        runs = [Run(id=index) for index in range(4001)]

        sampled = _sample_chart_runs(runs)

        self.assertEqual(len(sampled), 2000)
        self.assertEqual(sampled[0].id, runs[0].id)
        self.assertEqual(sampled[-1].id, runs[-1].id)

    def test_config_updates_replace_atomically_and_preserve_other_values(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.yaml"
            config_path.write_text("targets: []\nretention_days: 30\n", encoding="utf-8")

            update_config_file(str(config_path), {"retention_days": 14})

            self.assertIn("retention_days: 14", config_path.read_text(encoding="utf-8"))
            self.assertIn("targets: []", config_path.read_text(encoding="utf-8"))
            self.assertEqual(list(Path(directory).iterdir()), [config_path])

    def test_config_update_supports_bind_mounts_that_reject_atomic_replace(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.yaml"
            config_path.write_text("admin_auth:\n  enabled: true\n", encoding="utf-8")
            with patch(
                "app.config_store.os.replace",
                side_effect=OSError(errno.EBUSY, "device or resource busy"),
            ):
                update_config_section(
                    str(config_path),
                    "admin_auth",
                    {"password_change_required": True},
                )

            saved = yaml.safe_load(config_path.read_text(encoding="utf-8"))
            self.assertTrue(saved["admin_auth"]["password_change_required"])
            self.assertEqual(list(Path(directory).iterdir()), [config_path])

    def test_example_config_keeps_read_api_authentication_opt_in(self):
        example_config = Path(__file__).resolve().parents[1] / "config.example.yaml"
        self.assertFalse(load_config(str(example_config)).read_api_auth_required)

    def test_probe_alerts_are_deduplicated_and_recovery_is_recorded(self):
        cfg = SimpleNamespace(
            alert_enabled=True,
            alert_webhook_url=None,
            alert_latency_ms=250,
            alert_jitter_ms=50,
            alert_loss_pct=2,
            alert_path_change=True,
        )
        target = TargetConfig(host="monitor.example", label="Monitor")

        first_failure = self.add_run(success=False, error="DNS unavailable")
        _evaluate_alerts(self.session, cfg, target, first_failure)
        self.session.commit()

        repeated_failure = self.add_run(success=False, error="DNS unavailable")
        _evaluate_alerts(self.session, cfg, target, repeated_failure)
        self.session.commit()

        recovered = self.add_run(success=True)
        _evaluate_alerts(self.session, cfg, target, recovered)
        self.session.commit()

        kinds = [
            event.kind
            for event in self.session.query(AlertEvent).order_by(AlertEvent.id.asc()).all()
        ]
        self.assertEqual(kinds, ["probe_failure", "probe_recovery"])

    def test_metric_alerts_fire_on_threshold_crossing_and_recovery_only(self):
        cfg = SimpleNamespace(
            alert_enabled=True,
            alert_webhook_url=None,
            alert_latency_ms=250,
            alert_jitter_ms=50,
            alert_loss_pct=2,
            alert_path_change=False,
        )
        target = TargetConfig(host="monitor.example", label="Monitor")
        first = self.add_run(
            endpoint_probe_protocol="tcp/443",
            endpoint_avg_ms=300,
            endpoint_jitter_ms=60,
            endpoint_loss_pct=5,
        )
        _evaluate_alerts(self.session, cfg, target, first)
        self.session.commit()

        repeated = self.add_run(
            endpoint_probe_protocol="tcp/443",
            endpoint_avg_ms=320,
            endpoint_jitter_ms=65,
            endpoint_loss_pct=4,
        )
        _evaluate_alerts(self.session, cfg, target, repeated)
        self.session.commit()

        recovered = self.add_run(
            endpoint_probe_protocol="tcp/443",
            endpoint_avg_ms=100,
            endpoint_jitter_ms=5,
            endpoint_loss_pct=0,
        )
        _evaluate_alerts(self.session, cfg, target, recovered)
        self.session.commit()

        events = self.session.query(AlertEvent).order_by(AlertEvent.id.asc()).all()
        self.assertEqual(
            [event.kind for event in events],
            [
                "latency",
                "jitter",
                "loss",
                "latency_recovery",
                "jitter_recovery",
                "loss_recovery",
            ],
        )
        self.assertEqual(events[0].details and yaml.safe_load(events[0].details)["source"], "endpoint")

    def test_endpoint_and_service_failure_transitions_alert_independently_of_mtr(self):
        cfg = SimpleNamespace(
            alert_enabled=True,
            alert_webhook_url=None,
            alert_latency_ms=250,
            alert_jitter_ms=50,
            alert_loss_pct=2,
            alert_path_change=False,
        )
        target = TargetConfig(host="monitor.example", label="Monitor")
        failed = self.add_run(
            success=True,
            endpoint_probe_protocol="tcp/443",
            endpoint_error="connection refused",
            endpoint_loss_pct=100,
        )
        self.session.add(
            PortCheck(
                run_id=failed.id,
                protocol="tcp",
                port=443,
                success=False,
                error="connection refused",
            )
        )
        _evaluate_alerts(self.session, cfg, target, failed)
        self.session.commit()

        recovered = self.add_run(
            success=True,
            endpoint_probe_protocol="tcp/443",
            endpoint_avg_ms=20,
            endpoint_loss_pct=0,
        )
        self.session.add(
            PortCheck(run_id=recovered.id, protocol="tcp", port=443, success=True, latency_ms=20)
        )
        _evaluate_alerts(self.session, cfg, target, recovered)
        self.session.commit()

        kinds = [
            event.kind
            for event in self.session.query(AlertEvent).order_by(AlertEvent.id.asc()).all()
        ]
        self.assertIn("endpoint_failure", kinds)
        self.assertIn("endpoint_recovery", kinds)
        self.assertIn("service_failure", kinds)
        self.assertIn("service_recovery", kinds)

    def test_quality_score_is_unknown_when_success_has_no_usable_metrics(self):
        result = quality_score(self.add_run(), None, [])

        self.assertIsNone(result["score"])
        self.assertEqual(result["grade"], "Unknown")

    def test_automatic_prune_removes_child_rows_and_old_alerts(self):
        now = dt.datetime.utcnow()
        old_run = self.add_run(timestamp=now - dt.timedelta(days=2))
        current_run = self.add_run(timestamp=now)
        old_run_id = old_run.id
        current_run_id = current_run.id
        self.session.add_all(
            [
                Hop(run_id=old_run.id, hop_num=1, host="192.0.2.1"),
                PortCheck(run_id=old_run.id, protocol="tcp", port=443, success=False),
                AlertEvent(
                    target=old_run.target,
                    timestamp=now - dt.timedelta(days=2),
                    severity="warning",
                    kind="latency",
                    message="old",
                    run_id=old_run.id,
                ),
                Hop(run_id=current_run.id, hop_num=1, host="192.0.2.2"),
            ]
        )
        self.session.commit()
        session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        with patch("app.scheduler.SessionLocal", session_factory):
            prune_old_data(SimpleNamespace(retention_days=1))

        self.session.expire_all()
        self.assertIsNone(self.session.get(Run, old_run_id))
        self.assertEqual(self.session.query(Hop).filter(Hop.run_id == old_run_id).count(), 0)
        self.assertEqual(self.session.query(PortCheck).filter(PortCheck.run_id == old_run_id).count(), 0)
        self.assertEqual(self.session.query(AlertEvent).count(), 0)
        self.assertIsNotNone(self.session.get(Run, current_run_id))

    def test_alert_count_only_counts_events_in_the_recent_window(self):
        now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
        self.session.add_all(
            [
                AlertEvent(
                    target="monitor.example",
                    timestamp=now - dt.timedelta(minutes=10),
                    severity="warning",
                    kind="latency",
                    message="Recent alert",
                ),
                AlertEvent(
                    target="monitor.example",
                    timestamp=now - dt.timedelta(minutes=45),
                    severity="critical",
                    kind="loss",
                    message="Older alert",
                ),
            ]
        )
        self.session.commit()
        session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        with patch.object(main, "SessionLocal", session_factory):
            result = main.api_alert_count(recent_minutes=30, _auth=None)

        self.assertEqual(result, {"count": 1})

    def test_alert_history_can_fetch_a_specific_event_by_id(self):
        target = AlertEvent(
            target="monitor.example",
            timestamp=dt.datetime(2026, 1, 1),
            severity="warning",
            kind="latency",
            message="Alert to find",
        )
        self.session.add(target)
        self.session.commit()
        session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        with patch.object(main, "SessionLocal", session_factory):
            result = main.api_alerts(limit=1, recent_minutes=None, alert_id=target.id, _auth=None)

        self.assertEqual([alert["id"] for alert in result], [target.id])

    def test_alert_history_marks_only_investigation_runs_as_events(self):
        investigation = self.add_run(incident_context_json='{"trigger_reasons":["loss_threshold"]}')
        routine_run = self.add_run(timestamp=dt.datetime(2026, 1, 2))
        alerts = [
            AlertEvent(
                target=investigation.target,
                run_id=investigation.id,
                severity="warning",
                kind="path_change",
                message="Path changed during an investigation",
            ),
            AlertEvent(
                target=routine_run.target,
                run_id=routine_run.id,
                severity="warning",
                kind="path_change",
                message="Routine path change",
            ),
        ]
        self.session.add_all(alerts)
        self.session.commit()
        session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

        with patch.object(main, "SessionLocal", session_factory):
            result = main.api_alerts(limit=10, recent_minutes=None, alert_id=None, _auth=None)

        has_event_by_run_id = {alert["run_id"]: alert["has_event"] for alert in result}
        self.assertTrue(has_event_by_run_id[investigation.id])
        self.assertFalse(has_event_by_run_id[routine_run.id])


if __name__ == "__main__":
    unittest.main()
