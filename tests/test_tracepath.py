import datetime as dt
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import main, scheduler
from app.config import TargetConfig
from app.db import Base, Hop, Run
from app.probes import tracepath_probe


class TracepathProbeTests(unittest.TestCase):
    def test_parser_keeps_pmtu_and_marks_asymmetry_separately(self):
        output = """\
 1?: [LOCALHOST]                        pmtu 1500
 1:  192.0.2.1                            0.411ms
 2:  192.0.2.2                    asymm  1   0.390ms pmtu 1480
 3:  203.0.113.1                          3.514ms reached
     Resume: pmtu 1480 hops 3 back 2
"""

        result = tracepath_probe.parse_tracepath_output(output)

        self.assertEqual(result["path_mtu_bytes"], 1480)
        self.assertEqual(result["hop_count"], 3)
        self.assertEqual(result["return_hop_count"], 2)
        self.assertTrue(result["destination_reached"])
        self.assertEqual([hop["host"] for hop in result["hops"]], [
            "192.0.2.1",
            "192.0.2.2",
            "203.0.113.1",
        ])
        self.assertEqual(result["asymmetry_hints"], [{"hop_num": 2, "return_hops": 1}])
        self.assertEqual(result["hops"][1]["pmtu_bytes"], 1480)

    def test_parser_does_not_report_local_default_mtu_as_remote_path_mtu(self):
        output = """\
 1?: [LOCALHOST] pmtu 1500
     Resume: pmtu 1500 hops 30 back 30
"""

        result = tracepath_probe.parse_tracepath_output(output)

        self.assertIsNone(result["path_mtu_bytes"])
        self.assertFalse(result["destination_reached"])

    @patch("app.probes.tracepath_probe.subprocess.run")
    def test_runner_uses_udp_port_and_bounds_runtime(self, run):
        run.return_value = SimpleNamespace(
            returncode=0,
            stdout=" 1:  192.0.2.1  1.0ms reached\n     Resume: pmtu 1500 hops 1 back 1\n",
            stderr="",
        )

        result, error = tracepath_probe.run_tracepath("example.com", max_hops=8, port=3478)

        self.assertIsNone(error)
        self.assertEqual(result["path_mtu_bytes"], 1500)
        self.assertEqual(
            run.call_args.args[0],
            ["tracepath", "-n", "-m", "8", "-p", "3478", "example.com"],
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 21)

    def test_target_tracepath_option_requires_udp_mtr(self):
        with self.assertRaises(ValidationError):
            main.TargetCreate(host="example.com", mtr_protocol="tcp", tracepath_enabled=True)

        target = main.TargetCreate(
            host="example.com",
            mtr_protocol="udp",
            tracepath_enabled=True,
        )
        self.assertTrue(target.tracepath_enabled)
        config_target = TargetConfig(
            host="example.com",
            label="Example",
            mtr_protocol="udp",
            tracepath_enabled=True,
        )
        self.assertTrue(main._target_to_dict(config_target)["tracepath_enabled"])
        self.assertTrue(main._target_to_config(config_target)["tracepath_enabled"])

    def test_runs_api_returns_tracepath_sidecar_metadata(self):
        engine = create_engine("sqlite:///:memory:")
        try:
            Base.metadata.create_all(engine)
            session = sessionmaker(bind=engine, expire_on_commit=False)()
            session.add(
                Run(
                    target="example.com",
                    timestamp=dt.datetime.now(dt.timezone.utc).replace(tzinfo=None),
                    success=True,
                    tracepath_json=json.dumps({"protocol": "udp", "path_mtu_bytes": 1480}),
                )
            )
            session.commit()
            with patch.object(main, "SessionLocal", sessionmaker(bind=engine, expire_on_commit=False)):
                runs = main.api_runs(target="example.com", window="24h", limit=10, _auth=None)
            self.assertEqual(runs[0]["tracepath"]["path_mtu_bytes"], 1480)
            session.close()
        finally:
            engine.dispose()

    @patch("app.scheduler.tracepath_probe.run_tracepath")
    @patch(
        "app.scheduler.mtr_probe.run_mtr",
        return_value=(
            [{"count": 1, "host": "203.0.113.1", "Loss%": 0, "Snt": 5, "Avg": 3.0}],
            None,
        ),
    )
    @patch("app.scheduler.dns_probe.resolve", return_value=(["203.0.113.1"], 1.0, None))
    def test_scheduler_stores_tracepath_separately_from_mtr(self, _resolve, _mtr, run_tracepath):
        run_tracepath.return_value = (
            {
                "protocol": "udp",
                "path_mtu_bytes": 1480,
                "hop_count": 1,
                "return_hop_count": 1,
                "destination_reached": True,
                "asymmetry_hints": [],
                "hops": [{"hop_num": 1, "host": "203.0.113.1", "rtt_ms": 4.0}],
            },
            None,
        )
        engine = create_engine("sqlite:///:memory:")
        try:
            Base.metadata.create_all(engine)
            session = sessionmaker(bind=engine, expire_on_commit=False)()
            config = SimpleNamespace(
                dns_sinkhole_ranges=[],
                geoip_enabled=False,
                mtr_count=5,
                mtr_protocol="udp",
                mtr_port=3478,
                endpoint_probe_enabled=False,
                tls_enabled=False,
                stun_enabled=False,
                alert_enabled=False,
            )
            target = TargetConfig(
                host="example.com",
                label="Example",
                mtr_protocol="udp",
                mtr_port=3478,
                tracepath_enabled=True,
            )
            with patch("app.scheduler.SessionLocal", return_value=session):
                scheduler.probe_target(target, config)

            run = session.query(Run).one()
            tracepath = json.loads(run.tracepath_json)
            self.assertEqual(tracepath["path_mtu_bytes"], 1480)
            self.assertEqual(tracepath["port"], 3478)
            self.assertEqual(session.query(Hop).one().avg_ms, 3.0)
            _resolve.assert_called_once_with("example.com")
            _mtr.assert_called_once_with(
                "203.0.113.1",
                count=5,
                protocol="udp",
                port=3478,
                tos=None,
            )
            run_tracepath.assert_called_once_with("203.0.113.1", max_hops=1, port=3478)
            session.close()
        finally:
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
