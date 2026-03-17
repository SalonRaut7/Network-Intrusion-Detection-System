#!/usr/bin/env python3
"""
simulate_ddos.py — Simulate a distributed DDoS burst for NIDS testing.

Sends a high volume of TCP packets to one target IP from many randomized
source IP addresses so the DDoSRule can trigger.

Usage (requires root):
    sudo python tests/simulate_ddos.py [target_ip]

Notes:
    Destination port defaults to 9001 (non-whitelisted in this project).
    Using port 80 would be ignored by the global whitelist.
"""

import random
import sys
import time

from scapy.all import IP, TCP, send  # type: ignore[import-untyped]

TARGET_IP = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
DEST_PORT = 9001
PACKET_COUNT = 200
SOURCE_POOL_SIZE = 80


def random_source_ip() -> str:
    """Generate randomized source IPs to emulate distributed senders."""
    host = random.randint(2, 250)
    return f"192.168.1.{host}"


def main() -> None:
    print(
        f"[*] Simulating DDoS traffic to {TARGET_IP}:{DEST_PORT} "
        f"with {PACKET_COUNT} packets"
    )

    # Pre-generate a pool of sources so many addresses repeat naturally.
    source_pool = [random_source_ip() for _ in range(SOURCE_POOL_SIZE)]

    for i in range(PACKET_COUNT):
        src_ip = random.choice(source_pool)
        pkt = IP(src=src_ip, dst=TARGET_IP) / TCP(
            sport=40000 + (i % 2000),
            dport=DEST_PORT,
            flags="S",
        )
        send(pkt, verbose=False)

    print("[✓] DDoS simulation complete — check the NIDS console/dashboard for a DDoS alert.")


if __name__ == "__main__":
    main()
