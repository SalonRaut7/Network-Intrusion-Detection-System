#!/usr/bin/env python3
"""
verify_system.py — End-to-end health check for the NIDS.

Tests:
  1. Database connectivity
  2. API endpoint availability
  3. Packet sniffer status (via /api/health)
  4. Alert insertion into the database

Usage:
    python scripts/verify_system.py
"""

import os
import sys
import json
import urllib.request
import urllib.error

# Ensure the project root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

API_BASE = "http://localhost:8000"
passed = 0
failed = 0


def check(label: str, condition: bool) -> None:
    global passed, failed
    if condition:
        print(f"[CHECK] {label} OK")
        passed += 1
    else:
        print(f"[FAIL]  {label}")
        failed += 1


def http_get(path: str) -> dict | None:
    try:
        req = urllib.request.Request(f"{API_BASE}{path}")
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())
    except Exception:
        return None


def main() -> None:
    global passed, failed
    print("=" * 50)
    print("  NIDS System Verification")
    print("=" * 50 + "\n")

    # 1. Database connectivity (direct)
    try:
        from database.db import init_sync_db, get_sync_session
        init_sync_db()
        session = get_sync_session()
        session.close()
        check("Database connection", True)
    except Exception as e:
        check(f"Database connection ({e})", False)

    # 2. API responding
    health = http_get("/api/health")
    check("API responding", health is not None)

    # 3. Sniffer status
    if health:
        check("Packet sniffer running", health.get("sniffer_running", False))
    else:
        check("Packet sniffer running (API unreachable)", False)

    # 4. Alert pipeline — insert a test alert and read it back
    try:
        from datetime import datetime, timezone
        from database.models import AlertEvent
        from database.db import get_sync_session

        session = get_sync_session()
        event = AlertEvent(
            timestamp=datetime.now(timezone.utc),
            attack_type="System Test",
            source_ip="0.0.0.0",
            severity="LOW",
            description="Verification script test alert",
        )
        session.add(event)
        session.commit()
        eid = event.event_id
        session.close()

        # Read back via API
        alerts = http_get("/api/alerts?limit=5")
        found = False
        if alerts:
            found = any(a.get("event_id") == eid for a in alerts)
        check("Alert pipeline working", found)
    except Exception as e:
        check(f"Alert pipeline ({e})", False)

    # Summary
    print()
    if failed == 0:
        print(f"[SUCCESS] IDS system fully operational ({passed}/{passed} checks passed)")
    else:
        print(f"[WARNING] {failed} check(s) failed — review output above")

    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
