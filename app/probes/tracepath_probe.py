"""Collect an independent UDP tracepath route and path-MTU estimate."""
from __future__ import annotations

import ipaddress
import re
import subprocess
from typing import Optional


def parse_tracepath_output(output: str) -> dict:
    """Parse iputils tracepath's hop lines and final route summary."""
    hops = []
    path_mtu_bytes = None
    summary_path_mtu_bytes = None
    summary_hop_count = None
    return_hop_count = None
    destination_reached = False

    for line in output.splitlines():
        resume = re.search(r"\bResume:\s*(.*)", line)
        if resume:
            summary = resume.group(1)
            path_mtu_match = re.search(r"\bpmtu\s+(\d+)", summary)
            hops_match = re.search(r"\bhops\s+(\d+)", summary)
            back_match = re.search(r"\bback\s+(\d+)", summary)
            if path_mtu_match:
                summary_path_mtu_bytes = int(path_mtu_match.group(1))
            if hops_match:
                summary_hop_count = int(hops_match.group(1))
            if back_match:
                return_hop_count = int(back_match.group(1))
            continue

        hop_match = re.match(r"^\s*(\d+)(\?)?:\s*(.*)$", line)
        if not hop_match:
            continue

        hop_num = int(hop_match.group(1))
        details = hop_match.group(3)
        pmtu_match = re.search(r"\bpmtu\s+(\d+)", details)
        asymmetry_match = re.search(r"\basymm\s+(\d+)", details)
        latency_match = re.search(r"(\d+(?:\.\d+)?)\s*ms\b", details)
        address = None
        for token in details.split():
            candidate = token.strip("()[],:")
            try:
                address = str(ipaddress.ip_address(candidate))
                break
            except ValueError:
                continue

        if "[LOCALHOST]" in details:
            continue
        if address is None and "no reply" not in details.lower():
            continue

        hops.append(
            {
                "hop_num": hop_num,
                "host": address or "???",
                "rtt_ms": float(latency_match.group(1)) if latency_match else None,
                "pmtu_bytes": int(pmtu_match.group(1)) if pmtu_match else None,
                "asymm_return_hops": int(asymmetry_match.group(1)) if asymmetry_match else None,
                "destination_reached": "reached" in details.split(),
                "ttl_guessed": bool(hop_match.group(2)),
            }
        )
        if address and pmtu_match:
            path_mtu_bytes = int(pmtu_match.group(1))
        if address and "reached" in details.split():
            destination_reached = True

    if destination_reached and summary_path_mtu_bytes is not None:
        path_mtu_bytes = summary_path_mtu_bytes

    asymmetry_hints = [
        {"hop_num": hop["hop_num"], "return_hops": hop["asymm_return_hops"]}
        for hop in hops
        if hop["asymm_return_hops"] is not None
    ]
    return {
        "protocol": "udp",
        "path_mtu_bytes": path_mtu_bytes,
        "hop_count": summary_hop_count or max((hop["hop_num"] for hop in hops), default=None),
        "return_hop_count": return_hop_count,
        "destination_reached": destination_reached,
        "asymmetry_hints": asymmetry_hints,
        "hops": hops,
    }


def run_tracepath(
    host: str,
    max_hops: int = 30,
    port: int = 33434,
) -> tuple[Optional[dict], Optional[str]]:
    """Run tracepath without privileges and return its independent UDP findings."""
    cmd = ["tracepath", "-n", "-m", str(max_hops), "-p", str(port), host]
    timeout = max(15, min(max_hops * 2 + 5, 45))
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"tracepath timed out after {timeout}s"
    except FileNotFoundError:
        return None, "tracepath binary not found (install iputils-tracepath)"

    if result.returncode != 0 and not result.stdout.strip():
        return None, result.stderr.strip() or f"tracepath exited with code {result.returncode}"
    return parse_tracepath_output(result.stdout), None
