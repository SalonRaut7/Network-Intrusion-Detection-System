"""
settings.py — Central configuration for the NIDS project.

All tuneable parameters (thresholds, paths, network settings) live here
so they can be changed in one place without touching detection logic.
"""

import os

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATABASE_PATH = os.path.join(BASE_DIR, "logs", "nids.db")
DATABASE_URL = f"sqlite+aiosqlite:///{DATABASE_PATH}"
SYNC_DATABASE_URL = f"sqlite:///{DATABASE_PATH}"

# ---------------------------------------------------------------------------
# Packet Sniffer
# ---------------------------------------------------------------------------
SNIFFER_INTERFACE = None          # None = sniff on all interfaces
SNIFFER_FILTER = "ip"             # BPF filter (capture only IP packets)
SNIFFER_PACKET_COUNT = 0          # 0 = infinite

# ---------------------------------------------------------------------------
# Detection — Port Scan
# ---------------------------------------------------------------------------
PORT_SCAN_THRESHOLD = 10          # distinct ports to trigger alert
PORT_SCAN_WINDOW_SECONDS = 5      # time window in seconds

# ---------------------------------------------------------------------------
# Detection — Brute Force
# ---------------------------------------------------------------------------
BRUTE_FORCE_THRESHOLD = 5         # attempts to trigger alert
BRUTE_FORCE_WINDOW_SECONDS = 60   # time window in seconds
BRUTE_FORCE_PORTS = {22, 21, 25, 3306, 3389}  # login-service ports only

# Web ports explicitly excluded from brute-force detection
# Includes the FastAPI backend (8000) and Vite dev server (5173).
WEB_PORTS = {80, 443, 8080, 8443, 8000, 5173}

# ---------------------------------------------------------------------------
# Detection — Suspicious Traffic
# ---------------------------------------------------------------------------
SUSPICIOUS_PACKET_SIZE = 15000    # bytes — packets larger than this are flagged

# ---------------------------------------------------------------------------
# Detection — DDoS
# ---------------------------------------------------------------------------
DDOS_PACKET_THRESHOLD = 100       # packets to one destination within window
DDOS_UNIQUE_IP_THRESHOLD = 10     # unique source IPs targeting destination
DDOS_WINDOW_SECONDS = 5           # observation + cooldown window in seconds

# ---------------------------------------------------------------------------
# Whitelist — traffic that must NEVER generate alerts
# ---------------------------------------------------------------------------

# Individual IPs that are always trusted (loopback, systemd-resolved, etc.)
WHITELISTED_IPS = [
    "127.0.0.1",
    "127.0.0.53",   # systemd-resolved DNS stub
]

# Destination ports belonging to internal services (dashboard, API, …).
# Packets whose destination port matches one of these are silently dropped.
WHITELISTED_PORTS = [
    8000,   # FastAPI backend
    5173,   # Vite / React dashboard
    3000,   # alternative dev server
    80,     # HTTP
    443,    # HTTPS
]

# CIDR ranges treated as fully internal.  Traffic where BOTH source and
# destination fall inside the same whitelisted network is ignored.
WHITELISTED_NETWORKS = [
    "127.0.0.0/8",   # entire loopback range
]

# ---------------------------------------------------------------------------
# Trusted IP Prefixes (CDN / Cloud — skip detection entirely)
# ---------------------------------------------------------------------------
TRUSTED_IP_PREFIXES = [
    "142.250.",       # Google
    "172.217.",       # Google
    "34.0.",          # Google Cloud
    "35.0.",          # Google Cloud
    "104.16.",        # Cloudflare
    "104.17.",        # Cloudflare
    "151.101.",       # Fastly CDN
    "13.107.",        # Microsoft CDN
    "23.235.",        # Fastly
]

# ---------------------------------------------------------------------------
# API / Server
# ---------------------------------------------------------------------------
API_HOST = "0.0.0.0"
API_PORT = 8000

# ---------------------------------------------------------------------------
# Debug Mode
# ---------------------------------------------------------------------------
# When False (production default) suppressed/whitelisted packets are silent.
# Set to True to print [IDS] Ignored … lines for every dropped packet,
# which is useful when tuning whitelist rules.
DEBUG = False

# ---------------------------------------------------------------------------
# Demo Mode — clears database on every startup for clean demonstrations
# ---------------------------------------------------------------------------
DEMO_MODE = True
