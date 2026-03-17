"""
sniffer.py — Real-time packet capture using Scapy.

Runs ``scapy.sniff()`` in a background daemon thread so the main
FastAPI event loop is never blocked.  Each packet is parsed into a
``PacketInfo`` and fed to the ``DetectionEngine``; any resulting alerts
are forwarded to the ``AlertManager``.
"""

from __future__ import annotations

import threading
import time
from typing import Optional

from scapy.all import IP, TCP, UDP, ICMP, sniff, conf  # type: ignore[import-untyped]

from alerts.alert_manager import AlertManager
from config.settings import SNIFFER_FILTER, SNIFFER_INTERFACE, SNIFFER_PACKET_COUNT
from detection_engine.rules import DetectionEngine, PacketInfo


def _resolve_interface() -> Optional[str]:
    """Determine the best network interface(s) to sniff on.

    Priority:
    1. Explicit override from ``SNIFFER_INTERFACE`` in settings.
    2. Auto-detect the default interface via Scapy + add ``lo`` for
       localhost simulations.
    3. Fall back to ``"lo"`` if detection fails.
    """
    if SNIFFER_INTERFACE is not None:
        return SNIFFER_INTERFACE

    try:
        # Scapy exposes the default gateway interface
        default_iface = conf.iface
        if default_iface and str(default_iface) != "lo":
            # Sniff on both the default NIC and loopback so that
            # simulation scripts targeting 127.0.0.1 are captured.
            ifaces = ["lo", str(default_iface)]
            print(f"[IDS] Sniffer running on interfaces: {', '.join(ifaces)}")
            return ifaces  # type: ignore[return-value]
    except Exception:
        pass

    print("[IDS] Sniffer running on interface: lo")
    return "lo"


class PacketSniffer:
    """Captures live network traffic and pushes packets through the IDS pipeline."""

    def __init__(
        self,
        engine: Optional[DetectionEngine] = None,
        alert_manager: Optional[AlertManager] = None,
    ) -> None:
        self.engine = engine or DetectionEngine()
        self.alert_manager = alert_manager or AlertManager()
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._iface = _resolve_interface()

    # ------------------------------------------------------------------
    # Packet parsing
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_packet(raw_pkt) -> Optional[PacketInfo]:
        """Extract relevant fields from a Scapy packet object.

        Returns ``None`` for packets that cannot be meaningfully parsed
        (e.g. non-IP traffic filtered out before reaching here).
        """
        if not raw_pkt.haslayer(IP):
            return None

        ip_layer = raw_pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = "OTHER"
        src_port = 0
        dst_port = 0

        if raw_pkt.haslayer(TCP):
            proto = "TCP"
            src_port = raw_pkt[TCP].sport
            dst_port = raw_pkt[TCP].dport
        elif raw_pkt.haslayer(UDP):
            proto = "UDP"
            src_port = raw_pkt[UDP].sport
            dst_port = raw_pkt[UDP].dport
        elif raw_pkt.haslayer(ICMP):
            proto = "ICMP"

        return PacketInfo(
            source_ip=src_ip,
            destination_ip=dst_ip,
            source_port=src_port,
            destination_port=dst_port,
            protocol=proto,
            packet_size=len(raw_pkt),
            timestamp=time.time(),
        )

    # ------------------------------------------------------------------
    # Callback per packet
    # ------------------------------------------------------------------
    def _process_packet(self, raw_pkt) -> None:
        """Called by Scapy for every captured packet."""
        pkt = self._parse_packet(raw_pkt)
        if pkt is None:
            return

        alerts = self.engine.analyze(pkt)
        for alert in alerts:
            self.alert_manager.handle_alert(alert)

    # ------------------------------------------------------------------
    # Thread management
    # ------------------------------------------------------------------
    def _sniff_loop(self) -> None:
        """Blocking sniff loop — runs inside the daemon thread."""
        sniff(
            iface=self._iface,
            filter=SNIFFER_FILTER,
            prn=self._process_packet,
            store=False,
            count=SNIFFER_PACKET_COUNT,
            stop_filter=lambda _: not self._running,
        )

    def start(self) -> None:
        """Start capturing in a background daemon thread."""
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._sniff_loop, daemon=True, name="PacketSniffer"
        )
        self._thread.start()
        print("[IDS] Packet sniffer started")

    def stop(self) -> None:
        """Signal the sniffer to stop (may take up to one packet cycle)."""
        self._running = False
        print("[IDS] Packet sniffer stopping …")

    @property
    def is_running(self) -> bool:
        """Return True if the sniffer thread is alive."""
        return self._running and self._thread is not None and self._thread.is_alive()
