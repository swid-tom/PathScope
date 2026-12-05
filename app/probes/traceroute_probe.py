"""Run traceroute to fill unanswered MTR hop slots."""
from __future__ import annotations

import ipaddress
import re
import subprocess
from typing import Optional


def parse_traceroute_output(output: str) -> list[dict]:
    """Parse numeric Linux traceroute output into responsive hop records."""
    hops = []
    for line in output.splitlines():
        match = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not match:
            continue

        hop_num = int(match.group(1))
        tokens = match.group(2).split()
        address = None
        address_index = None
        for index, token in enumerate(tokens):
            candidate = token.strip("()[],:")
            try:
                address = str(ipaddress.ip_address(candidate))
                address_index = index
                break
            except ValueError:
                continue
        if address is None or address_index is None:
            continue

        latency_match = re.search(
            r"(\d+(?:\.\d+)?)\s*ms\b",
            " ".join(tokens[address_index + 1 :]),
        )
        if not latency_match:
            continue

        latency_ms = float(latency_match.group(1))
        hops.append(
            {
                "count": hop_num,
                "host": address,
                "Loss%": 0.0,
                "Snt": 1,
                "Last": latency_ms,
                "Avg": latency_ms,
                "Best": latency_ms,
                "Wrst": latency_ms,
                "StDev": None,
            }
        )
    return hops


def run_traceroute(
    host: str,
    max_hops: int,
    protocol: str = "tcp",
    port: int = 443,
    tos: int | None = None,
) -> tuple[Optional[list[dict]], Optional[str]]:
    """Return responsive traceroute hops and an optional execution error."""
    cmd = ["traceroute", "-n", "-q", "1", "-w", "1", "-m", str(max_hops)]
    if protocol == "tcp":
        cmd.extend(["-T", "-p", str(port)])
    elif protocol == "icmp":
        cmd.append("-I")
    elif protocol == "udp":
        cmd.extend(["-U", "-p", str(port)])
    if tos is not None:
        cmd.extend(["-t", str(tos)])
    cmd.append(host)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(10, max_hops + 5),
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"traceroute timed out after {max(10, max_hops + 5)}s"
    except FileNotFoundError:
        return None, "traceroute binary not found (install the traceroute package)"

    if result.returncode != 0 and not result.stdout.strip():
        return None, result.stderr.strip() or f"traceroute exited with code {result.returncode}"
    return parse_traceroute_output(result.stdout), None


def fill_unknown_hops(mtr_hops: list[dict], traceroute_hops: list[dict]) -> list[dict]:
    """Use responsive traceroute records only for unanswered MTR hop numbers."""
    traceroute_by_num = {
        hop_num: hop
        for hop in traceroute_hops
        if (hop_num := _hop_number(hop.get("count"))) is not None
    }
    merged = []
    for mtr_hop in mtr_hops:
        hop = {**mtr_hop, "probe_source": "mtr"}
        if not hop.get("host") or hop["host"] == "???":
            traceroute_hop = traceroute_by_num.get(_hop_number(hop.get("count")))
            if traceroute_hop and traceroute_hop.get("host"):
                hop.update(traceroute_hop)
                hop["probe_source"] = "traceroute"
        merged.append(hop)
    return merged


def _hop_number(value: object) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
