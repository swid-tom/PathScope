import unittest
from types import SimpleNamespace
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import TargetConfig
from app.db import Base, Hop, Run
from app.probes import traceroute_probe
from app import scheduler


class TracerouteProbeTests(unittest.TestCase):
    def test_parser_keeps_only_responsive_numeric_hops(self):
        output = """\
traceroute to example.com (203.0.113.1), 3 hops max
 1  192.0.2.1  1.250 ms
 2  * 
 3  203.0.113.1  12.5 ms !X
"""

        hops = traceroute_probe.parse_traceroute_output(output)

        self.assertEqual([hop["count"] for hop in hops], [1, 3])
        self.assertEqual(hops[0]["host"], "192.0.2.1")
        self.assertEqual(hops[0]["Avg"], 1.25)
        self.assertEqual(hops[1]["Loss%"], 0.0)
        self.assertEqual(hops[1]["Snt"], 1)

    def test_fill_unknown_hops_replaces_only_matching_unknown_numbers(self):
        mtr_hops = [
            {"count": 1, "host": "192.0.2.1", "Avg": 1.0},
            {"count": "2", "host": "???", "Avg": None, "Loss%": 100},
            {"count": 3, "host": "???", "Avg": None, "Loss%": 100},
        ]
        traceroute_hops = [
            {"count": 1, "host": "192.0.2.10", "Avg": 9.0},
            {"count": 2, "host": "192.0.2.2", "Avg": 2.0},
        ]

        merged = traceroute_probe.fill_unknown_hops(mtr_hops, traceroute_hops)

        self.assertEqual(merged[0]["host"], "192.0.2.1")
        self.assertEqual(merged[0]["probe_source"], "mtr")
        self.assertEqual(merged[1]["host"], "192.0.2.2")
        self.assertEqual(merged[1]["Avg"], 2.0)
        self.assertEqual(merged[1]["probe_source"], "traceroute")
        self.assertEqual(merged[2]["host"], "???")
        self.assertEqual(merged[2]["probe_source"], "mtr")
        self.assertEqual(mtr_hops[1]["host"], "???")

    @patch("app.scheduler.traceroute_probe.run_traceroute")
    @patch(
        "app.scheduler.mtr_probe.run_mtr",
        return_value=(
            [
                {"count": 1, "host": "192.0.2.1", "Loss%": 0, "Snt": 5, "Avg": 1.0},
                {"count": 2, "host": "???", "Loss%": 100, "Snt": 5},
            ],
            None,
        ),
    )
    @patch("app.scheduler.dns_probe.resolve", return_value=(["203.0.113.1"], 1.0, None))
    def test_scheduler_persists_traceroute_filled_hops(self, _resolve, _mtr, run_traceroute):
        run_traceroute.return_value = (
            [{"count": 2, "host": "192.0.2.2", "Avg": 2.5, "Loss%": 0, "Snt": 1}],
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
                mtr_protocol="tcp",
                mtr_port=443,
                endpoint_probe_enabled=False,
                tls_enabled=False,
                stun_enabled=False,
                alert_enabled=False,
            )
            with patch("app.scheduler.SessionLocal", return_value=session):
                scheduler.probe_target(TargetConfig(host="example.com", label="Example"), config)

            run = session.query(Run).one()
            hops = session.query(Hop).filter(Hop.run_id == run.id).order_by(Hop.hop_num).all()

            self.assertEqual([hop.host for hop in hops], ["192.0.2.1", "192.0.2.2"])
            self.assertEqual(hops[0].probe_source, "mtr")
            self.assertEqual(hops[1].probe_source, "traceroute")
            self.assertEqual(hops[1].avg_ms, 2.5)
            _resolve.assert_called_once_with("example.com")
            _mtr.assert_called_once_with(
                "203.0.113.1",
                count=5,
                protocol="tcp",
                port=443,
                tos=None,
            )
            run_traceroute.assert_called_once_with(
                "203.0.113.1",
                max_hops=2,
                protocol="tcp",
                port=443,
                tos=None,
            )
            session.close()
        finally:
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
