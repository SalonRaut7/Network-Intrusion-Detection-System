#!/usr/bin/env python3
"""
simulate_brute_force.py — Simulate a brute-force login attack.

Sends rapid TCP SYN packets to SSH port 22 on the target host from a
single source IP so the BruteForceRule triggers an alert.

Usage (requires root):
    sudo python tests/simulate_brute_force.py [target_ip]
"""

import sys
import time

from scapy.all import IP, TCP, send  # type: ignore[import-untyped]

TARGET_IP = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
SSH_PORT = 22
ATTEMPTS = 15            # well above the 5-attempt threshold
SRC_IP = "10.0.0.99"     # spoofed attacker IP


def main() -> None:
    print(f"[*] Simulating brute-force SSH attack from {SRC_IP} → {TARGET_IP}:{SSH_PORT}")
    print(f"[*] Sending {ATTEMPTS} connection attempts …")

    for i in range(ATTEMPTS):
        pkt = IP(src=SRC_IP, dst=TARGET_IP) / TCP(
            sport=40000 + i, dport=SSH_PORT, flags="S"
        )
        send(pkt, verbose=False)
        time.sleep(0.2)   # slight delay to look realistic

    print("[✓] Brute-force simulation complete — check the NIDS console for alerts.")


if __name__ == "__main__":
    main()
