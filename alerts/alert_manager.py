"""
alert_manager.py — Handles alert generation, console output, DB persistence
and real-time WebSocket broadcasting.

The ``AlertManager`` is the single point through which every detected event
flows before being shown to the operator.
"""

from __future__ import annotations

import json
import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Dict, Set, Tuple

from database.db import get_sync_session
from database.models import AlertEvent
from config.settings import BRUTE_FORCE_WINDOW_SECONDS, DEBUG


# ---------------------------------------------------------------------------
# Secondary alert deduplication (safety net)
# ---------------------------------------------------------------------------
# The detection rules suppress most duplicates internally, but this dict acts
# as a second line of defence at the manager level in case two rules or two
# sniffer threads race to emit the same alert.
#
# Key   : (attack_type, source_ip)
# Value : UNIX timestamp of the last time this combination was handled
_alert_last_seen: Dict[Tuple[str, str], float] = {}

# How long (seconds) to suppress duplicate alerts per attack type.
# "Port Scan" uses 10 s (matches PortScanRule._COOLDOWN_SECONDS).
# "Brute Force" uses the full brute-force window (matches BruteForceRule).
# Any other alert type defaults to 0 (no suppression at manager level).
_ALERT_COOLDOWN: Dict[str, float] = {
    "Port Scan": 10.0,
    "Brute Force": float(BRUTE_FORCE_WINDOW_SECONDS),
}


# ---------------------------------------------------------------------------
# Shared event loop reference (set by FastAPI lifespan)
# ---------------------------------------------------------------------------
_event_loop: asyncio.AbstractEventLoop | None = None


def set_event_loop(loop: asyncio.AbstractEventLoop) -> None:
    """Store the main FastAPI event loop so the sniffer thread can use it."""
    global _event_loop
    _event_loop = loop


# ---------------------------------------------------------------------------
# WebSocket client registry (filled by the FastAPI ws endpoint)
# ---------------------------------------------------------------------------
_ws_clients: Set[Any] = set()


def register_ws_client(ws: Any) -> None:
    """Add a WebSocket connection to the broadcast set."""
    _ws_clients.add(ws)


def unregister_ws_client(ws: Any) -> None:
    """Remove a WebSocket connection from the broadcast set."""
    _ws_clients.discard(ws)


# ---------------------------------------------------------------------------
# AlertManager
# ---------------------------------------------------------------------------
class AlertManager:
    """Process and dispatch alerts to all output channels."""

    # ---- console ----------------------------------------------------------
    @staticmethod
    def _print_alert(alert: Dict[str, Any]) -> None:
        """Pretty-print an alert to stdout."""
        print(
            "\n" + "=" * 60 + "\n"
            f"  [ALERT]\n"
            f"  Attack Type : {alert['attack_type']}\n"
            f"  Source IP   : {alert['source_ip']}\n"
            f"  Dest IP     : {alert.get('destination_ip', 'N/A')}\n"
            f"  Severity    : {alert['severity']}\n"
            f"  Description : {alert.get('description', '')}\n"
            + "=" * 60
        )

    # ---- database ---------------------------------------------------------
    @staticmethod
    def _persist_alert(alert: Dict[str, Any]) -> dict:
        """Write the alert to SQLite and return the serialised event."""
        session = get_sync_session()
        try:
            event = AlertEvent(
                timestamp=datetime.now(timezone.utc),
                attack_type=alert["attack_type"],
                source_ip=alert["source_ip"],
                destination_ip=alert.get("destination_ip"),
                severity=alert["severity"],
                description=alert.get("description"),
            )
            session.add(event)
            session.commit()
            session.refresh(event)
            result = event.to_dict()
        finally:
            session.close()
        return result

    # ---- websocket broadcast ----------------------------------------------
    @staticmethod
    def _broadcast_ws(event_dict: dict) -> None:
        """Push the event JSON to every connected WebSocket client.

        This method is called from the sniffer thread (non-async).
        We schedule the ``send_text()`` coroutines on the main FastAPI
        event loop via ``asyncio.run_coroutine_threadsafe`` so they are
        properly awaited and we never hit *"coroutine was never awaited"*.
        """
        if not _ws_clients:
            return

        payload = json.dumps(event_dict, default=str)

        loop = _event_loop
        if loop is None or loop.is_closed():
            return

        async def _send_all() -> None:
            for ws in list(_ws_clients):
                try:
                    await ws.send_text(payload)
                except Exception:
                    _ws_clients.discard(ws)

        asyncio.run_coroutine_threadsafe(_send_all(), loop)

    # ---- public entry point -----------------------------------------------
    def handle_alert(self, alert: Dict[str, Any]) -> None:
        """Console → DB → WebSocket broadcast.

        A secondary cooldown check guards against duplicate alerts that slip
        past the rule-level cooldowns (e.g. two rules firing at the same
        instant, or rapid re-runs of a simulation script).  If the same
        (attack_type, source_ip) was already handled within its cooldown
        window, the alert is silently discarded.
        """
        attack_type = alert["attack_type"]
        source_ip = alert["source_ip"]
        key: Tuple[str, str] = (attack_type, source_ip)
        now = time.time()

        cooldown = _ALERT_COOLDOWN.get(attack_type, 0.0)
        if cooldown > 0.0:
            last_seen = _alert_last_seen.get(key, 0.0)
            if now - last_seen < cooldown:
                # Duplicate within cooldown window — discard silently unless
                # DEBUG mode is active, in which case emit a note to stdout.
                if DEBUG:
                    print(
                        f"[IDS] Suppressed duplicate '{attack_type}' alert "
                        f"from {source_ip} "
                        f"(cooldown {cooldown:.0f}s active)"
                    )
                return
            _alert_last_seen[key] = now

        self._print_alert(alert)
        event_dict = self._persist_alert(alert)
        self._broadcast_ws(event_dict)
