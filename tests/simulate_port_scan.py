#!/usr/bin/env python3
"""
simulate_port_scan.py — Simulate a port-scan attack for NIDS testing.

Sends TCP SYN packets to many different ports on the target host
within a short window so the PortScanRule triggers an alert.

Usage (requires root):
    sudo python tests/simulate_port_scan.py [target_ip]
"""

import sys
import time
import random

from scapy.all import IP, TCP, send  # type: ignore[import-untyped]

TARGET_IP = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORTS = list(range(20, 90))  # 70 distinct ports — well above the threshold

SRC_IP = f"192.168.1.{random.randint(2, 254)}" #spoofed attacker IP


def main() -> None:
    print(f"[*] Simulating port scan from {SRC_IP} → {TARGET_IP}")
    print(f"[*] Scanning {len(PORTS)} ports …")

    for port in PORTS:
        pkt = IP(src=SRC_IP, dst=TARGET_IP) / TCP(dport=port, flags="S")
        send(pkt, verbose=False)

    print("[✓] Port scan simulation complete — check the NIDS console for alerts.")


if __name__ == "__main__":
    main()
