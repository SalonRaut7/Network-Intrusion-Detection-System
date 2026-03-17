"""
rules.py — Rule-based detection engine for the NIDS.

Architecture
------------
* ``BaseRule`` — abstract interface every detection rule must implement.
* ``PortScanRule`` — flags IPs that hit >N distinct ports within T seconds.
* ``BruteForceRule`` — flags IPs that make >N login-like connections in T seconds.
* ``SuspiciousTrafficRule`` — flags anomalously large packets or uncommon protocols.
* ``DetectionEngine`` — orchestrator that feeds every captured packet through
  all registered rules and collects any resulting alerts.

Adding a new rule
-----------------
1. Subclass ``BaseRule``.
2. Implement ``check(packet_info) -> Optional[dict]``.
3. Register the instance in ``DetectionEngine.rules``.
"""

from __future__ import annotations

import ipaddress
import time
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from config.settings import (
    BRUTE_FORCE_PORTS,
    BRUTE_FORCE_THRESHOLD,
    BRUTE_FORCE_WINDOW_SECONDS,
    DDOS_PACKET_THRESHOLD,
    DDOS_UNIQUE_IP_THRESHOLD,
    DDOS_WINDOW_SECONDS,
    DEBUG,
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_WINDOW_SECONDS,
    SUSPICIOUS_PACKET_SIZE,
    TRUSTED_IP_PREFIXES,
    WEB_PORTS,
    WHITELISTED_IPS,
    WHITELISTED_NETWORKS,
    WHITELISTED_PORTS,
)


# Pre-parse whitelisted networks once at import time for efficiency.
_WHITELISTED_NETS = [ipaddress.ip_network(n) for n in WHITELISTED_NETWORKS]


def _is_private_local_ip(ip: str) -> bool:
    """Return True for the RFC1918 ranges we explicitly ignore here.

    This is intentionally narrow and only covers the private ranges called out
    in the requirements, so existing detection behaviour elsewhere stays intact.
    """
    return ip.startswith("192.168.") or ip.startswith("10.")


def _is_multicast_ip(ip: str) -> bool:
    """Return True for IPv4 multicast destinations such as 224.0.0.22."""
    return ip.startswith("224.")


# ---------------------------------------------------------------------------
# Whitelist helper
# ---------------------------------------------------------------------------
def is_whitelisted(pkt: "PacketInfo") -> bool:
    """Return True if *pkt* represents trusted/internal traffic.

    Decision logic (first match wins):

    1. Source IP is an explicitly trusted host (loopback, systemd-resolved …).
       Dashboard → API calls all originate from 127.0.0.1, so this single
       check suppresses all false positives from self-generated traffic.
    2. Both source *and* destination fall inside the same whitelisted network
       (e.g. 127.0.0.0/8 → 127.0.0.0/8).  This catches any remaining
       intra-loopback traffic regardless of the specific address.
    3. Destination port is a known internal service port (FastAPI, Vite …).

    Simulation scripts use spoofed source IPs outside the loopback range
    (e.g. 192.168.1.45, 10.0.0.99), so they are *not* caught by rules 1–2
    and will pass through to the detection rules as intended.
    """
    # Rule 1: trusted source IP
    if pkt.source_ip in WHITELISTED_IPS:
        return True

    # Rule 2: both endpoints inside a whitelisted network
    try:
        src_addr = ipaddress.ip_address(pkt.source_ip)
        dst_addr = ipaddress.ip_address(pkt.destination_ip)
        for net in _WHITELISTED_NETS:
            if src_addr in net and dst_addr in net:
                return True
    except ValueError:
        pass

    # Rule 3: destination is an internal service port
    if pkt.destination_port in WHITELISTED_PORTS:
        return True

    return False


# ---------------------------------------------------------------------------
# Data class representing a parsed network packet
# ---------------------------------------------------------------------------
@dataclass
class PacketInfo:
    """Lightweight representation of a captured packet."""

    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str           # "TCP", "UDP", "ICMP", etc.
    packet_size: int        # bytes
    timestamp: float = field(default_factory=time.time)


# ---------------------------------------------------------------------------
# Abstract base rule
# ---------------------------------------------------------------------------
class BaseRule(ABC):
    """Interface every detection rule must satisfy."""

    @abstractmethod
    def check(self, pkt: PacketInfo) -> Optional[Dict[str, Any]]:
        """Analyse *pkt* and optionally return an alert dict.

        Returns
        -------
        dict  — alert payload (attack_type, source_ip, destination_ip,
                severity, description)  **or**
        None  — no alert triggered.
        """


# ---------------------------------------------------------------------------
# Port Scan Detection
# ---------------------------------------------------------------------------
class PortScanRule(BaseRule):
    """Detect port-scanning behaviour.

    Trigger: a single source IP connects to more than
    ``PORT_SCAN_THRESHOLD`` distinct destination ports within
    ``PORT_SCAN_WINDOW_SECONDS``.
    """

    def __init__(self) -> None:
        # { source_ip: [(dest_port, timestamp), …] }
        self._tracker: Dict[str, List[tuple]] = defaultdict(list)
        # { source_ip: timestamp_of_last_alert } — cooldown bookkeeping
        self._last_alert: Dict[str, float] = {}

    _COOLDOWN_SECONDS: float = 10.0  # minimum gap between alerts for the same source

    # ----- helpers ---------------------------------------------------------
    def _prune(self, ip: str, now: float) -> None:
        """Remove entries older than the detection window."""
        cutoff = now - PORT_SCAN_WINDOW_SECONDS
        self._tracker[ip] = [
            (port, ts) for port, ts in self._tracker[ip] if ts >= cutoff
        ]

    # ----- main check ------------------------------------------------------
    def check(self, pkt: PacketInfo) -> Optional[Dict[str, Any]]:
        if pkt.destination_port == 0:
            return None  # ignore non-TCP/UDP

        now = pkt.timestamp
        self._tracker[pkt.source_ip].append((pkt.destination_port, now))
        self._prune(pkt.source_ip, now)

        distinct_ports = {p for p, _ in self._tracker[pkt.source_ip]}

        if len(distinct_ports) > PORT_SCAN_THRESHOLD:
            # --- Cooldown: suppress duplicate alerts for the same source ---
            last_alert_time = self._last_alert.get(pkt.source_ip, 0.0)
            if now - last_alert_time < self._COOLDOWN_SECONDS:
                return None  # still within cooldown window

            alert = {
                "attack_type": "Port Scan",
                "source_ip": pkt.source_ip,
                "destination_ip": pkt.destination_ip,
                "severity": "HIGH",
                "description": (
                    f"Port scan detected from {pkt.source_ip}: "
                    f"{len(distinct_ports)} distinct ports probed within "
                    f"{PORT_SCAN_WINDOW_SECONDS}s."
                ),
            }
            # Reset tracker and record alert time for this source IP
            self._last_alert[pkt.source_ip] = now
            self._tracker[pkt.source_ip] = []
            return alert

        return None


# ---------------------------------------------------------------------------
# Brute Force Detection
# ---------------------------------------------------------------------------
class BruteForceRule(BaseRule):
    """Detect brute-force login attempts.

    Trigger: a single source IP sends more than
    ``BRUTE_FORCE_THRESHOLD`` connection attempts to a login-service
    port (SSH, FTP, SMTP, MySQL, RDP) within ``BRUTE_FORCE_WINDOW_SECONDS``.

    Common web ports (80, 443, 8080, 8443) are explicitly ignored
    to avoid false positives from normal browser traffic.
    """

    # Once an alert fires for a source IP, suppress further alerts from that
    # IP for this many seconds.  Mirrors the same pattern used in PortScanRule
    # so that simulate_brute_force.py produces exactly one alert per run.
    _COOLDOWN_SECONDS: float = float(BRUTE_FORCE_WINDOW_SECONDS)  # 60 s

    def __init__(self) -> None:
        # { source_ip: [timestamp, …] }
        self._tracker: Dict[str, List[float]] = defaultdict(list)
        # { source_ip: timestamp_of_last_alert } — prevents duplicate alerts
        self._last_alert: Dict[str, float] = {}

    def _prune(self, ip: str, now: float) -> None:
        cutoff = now - BRUTE_FORCE_WINDOW_SECONDS
        self._tracker[ip] = [ts for ts in self._tracker[ip] if ts >= cutoff]

    def check(self, pkt: PacketInfo) -> Optional[Dict[str, Any]]:
        # Only consider packets targeting known login-service ports
        if pkt.destination_port not in BRUTE_FORCE_PORTS:
            return None

        now = pkt.timestamp
        self._tracker[pkt.source_ip].append(now)
        self._prune(pkt.source_ip, now)

        attempts = len(self._tracker[pkt.source_ip])
        if attempts > BRUTE_FORCE_THRESHOLD:
            # --- Cooldown: emit at most one alert per IP per cooldown window ---
            last_alert_time = self._last_alert.get(pkt.source_ip, 0.0)
            if now - last_alert_time < self._COOLDOWN_SECONDS:
                return None  # still within cooldown — suppress duplicate

            alert = {
                "attack_type": "Brute Force",
                "source_ip": pkt.source_ip,
                "destination_ip": pkt.destination_ip,
                "severity": "HIGH",
                "description": (
                    f"Brute-force detected from {pkt.source_ip}: "
                    f"{attempts} login attempts to port "
                    f"{pkt.destination_port} within "
                    f"{BRUTE_FORCE_WINDOW_SECONDS}s."
                ),
            }
            # Record alert time and reset attempt counter for this IP
            self._last_alert[pkt.source_ip] = now
            self._tracker[pkt.source_ip] = []
            return alert

        return None


# ---------------------------------------------------------------------------
# Suspicious Traffic Detection
# ---------------------------------------------------------------------------
class SuspiciousTrafficRule(BaseRule):
    """Flag traffic that is anomalous by size or protocol.

    Triggers on:
    * Packets larger than ``SUSPICIOUS_PACKET_SIZE`` bytes **and** not
      on a standard web/dashboard port (large web payloads are normal).
    * Truly unusual protocols after excluding expected multicast and
      private-network chatter.
    """

    _COMMON_PROTOCOLS = {"TCP", "UDP"}

    def check(self, pkt: PacketInfo) -> Optional[Dict[str, Any]]:
        reasons: list[str] = []

        # Large-packet check — skip if the traffic is on a web port
        # (e.g. HTTPS downloads / streaming are routinely large).
        is_web_traffic = (
            pkt.destination_port in WEB_PORTS
            or pkt.source_port in WEB_PORTS
        )
        if pkt.packet_size > SUSPICIOUS_PACKET_SIZE and not is_web_traffic:
            reasons.append(
                f"Unusually large packet ({pkt.packet_size} bytes)"
            )

        # Multicast membership traffic (e.g. IGMP to 224.0.0.22) and local
        # private-network protocol chatter should not be treated as hostile.
        if pkt.protocol not in self._COMMON_PROTOCOLS:
            is_benign_multicast = _is_multicast_ip(pkt.destination_ip)
            is_private_local = (
                _is_private_local_ip(pkt.source_ip)
                or _is_private_local_ip(pkt.destination_ip)
            )
            if not is_benign_multicast and not is_private_local:
                reasons.append(f"Uncommon protocol: {pkt.protocol}")

        if reasons:
            return {
                "attack_type": "Suspicious Traffic",
                "source_ip": pkt.source_ip,
                "destination_ip": pkt.destination_ip,
                "severity": "MEDIUM",
                "description": "; ".join(reasons),
            }

        return None


# ---------------------------------------------------------------------------
# DDoS Detection
# ---------------------------------------------------------------------------
class DDoSRule(BaseRule):
    """Detect high-volume distributed traffic targeting one destination IP.

    Trigger: for a single destination IP, more than
    ``DDOS_PACKET_THRESHOLD`` packets arrive within ``DDOS_WINDOW_SECONDS``
    and they originate from more than ``DDOS_UNIQUE_IP_THRESHOLD`` unique
    source IP addresses.
    """

    _COOLDOWN_SECONDS: float = float(DDOS_WINDOW_SECONDS)

    def __init__(self) -> None:
        # { destination_ip: [(source_ip, timestamp), ...] }
        self._tracker: Dict[str, List[tuple[str, float]]] = defaultdict(list)
        # { destination_ip: timestamp_of_last_alert }
        self._last_alert: Dict[str, float] = {}

    def _prune(self, destination_ip: str, now: float) -> None:
        """Keep only events inside the DDoS observation window."""
        cutoff = now - DDOS_WINDOW_SECONDS
        self._tracker[destination_ip] = [
            (src_ip, ts)
            for src_ip, ts in self._tracker[destination_ip]
            if ts >= cutoff
        ]

    def check(self, pkt: PacketInfo) -> Optional[Dict[str, Any]]:
        now = pkt.timestamp
        destination_ip = pkt.destination_ip

        self._tracker[destination_ip].append((pkt.source_ip, now))
        self._prune(destination_ip, now)

        total_packets = len(self._tracker[destination_ip])
        unique_sources = len({src for src, _ in self._tracker[destination_ip]})

        if (
            total_packets > DDOS_PACKET_THRESHOLD
            and unique_sources > DDOS_UNIQUE_IP_THRESHOLD
        ):
            last_alert_time = self._last_alert.get(destination_ip, 0.0)
            if now - last_alert_time < self._COOLDOWN_SECONDS:
                return None

            alert = {
                "attack_type": "DDoS",
                "source_ip": "MULTIPLE",
                "destination_ip": destination_ip,
                "severity": "CRITICAL",
                "description": (
                    f"DDoS detected: {total_packets} packets from "
                    f"{unique_sources} unique IPs targeting "
                    f"{destination_ip} within {DDOS_WINDOW_SECONDS}s."
                ),
            }

            # Record alert time and reset destination state to avoid storms.
            self._last_alert[destination_ip] = now
            self._tracker[destination_ip] = []
            return alert

        return None


# ---------------------------------------------------------------------------
# Detection Engine (orchestrator)
# ---------------------------------------------------------------------------
class DetectionEngine:
    """Run every registered rule against incoming packets.

    Usage::

        engine = DetectionEngine()
        alerts = engine.analyze(packet_info)
    """

    def __init__(self) -> None:
        self.rules: List[BaseRule] = [
            PortScanRule(),
            BruteForceRule(),
            SuspiciousTrafficRule(),
            DDoSRule(),
        ]

    def analyze(self, pkt: PacketInfo) -> List[Dict[str, Any]]:
        """Return a list of alert dicts produced by the registered rules.

        Packets are dropped (without analysis) when:
        * They match the whitelist (localhost / dashboard / API traffic).
        * Their destination IP belongs to a trusted CDN / cloud prefix.
        """
        # --- Global whitelist check: ignore internal/self traffic ---
        if is_whitelisted(pkt):
            # Only print the suppression message in debug mode so that normal
            # localhost / dashboard traffic does not flood the console.
            if DEBUG:
                print(f"[IDS] Ignored packet from {pkt.source_ip} (whitelisted)")
            return []

        # --- Trusted-IP whitelist check (engine-level) ---
        if any(pkt.destination_ip.startswith(p) for p in TRUSTED_IP_PREFIXES):
            return []

        alerts: List[Dict[str, Any]] = []
        for rule in self.rules:
            result = rule.check(pkt)
            if result is not None:
                alerts.append(result)
        return alerts
