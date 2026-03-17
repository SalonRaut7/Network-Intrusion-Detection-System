"""
main.py — FastAPI backend for the NIDS dashboard.

Endpoints
---------
GET    /api/alerts        — Recent alert events (newest first, limit 100).
GET    /api/stats         — Attack-type counts, protocol distribution, alerts-over-time.
GET    /api/logs          — Full event log (paginated).
GET    /api/health        — System health check.
DELETE /api/alerts/reset  — Clear all alert records.
WS     /ws/alerts         — Real-time alert push to the dashboard.

Lifespan
--------
On startup the app initialises the database and starts the packet sniffer
in a background thread.  When ``DEMO_MODE`` is enabled the database is
wiped on each startup for clean demonstrations.
"""

from __future__ import annotations

import asyncio
import ipaddress
import subprocess
from contextlib import asynccontextmanager
from typing import List

from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import delete, func, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from alerts.alert_manager import register_ws_client, set_event_loop, unregister_ws_client
from config.settings import API_HOST, API_PORT, DEMO_MODE
from database.db import get_async_session, init_async_db, init_sync_db, get_sync_session
from database.models import AlertEvent
from packet_capture.sniffer import PacketSniffer


class BlockIPRequest(BaseModel):
    """Minimal request model for the block-ip endpoint."""

    ip: str


# ---------------------------------------------------------------------------
# Application lifespan
# ---------------------------------------------------------------------------
sniffer = PacketSniffer()


@asynccontextmanager
async def lifespan(app: FastAPI):  # noqa: ANN201
    """Startup / shutdown hook."""
    # -- startup --
    init_sync_db()           # ensure tables exist for the sniffer thread
    await init_async_db()    # same for async engine

    # Demo mode: wipe previous logs for a clean demo
    if DEMO_MODE:
        session = get_sync_session()
        try:
            session.execute(delete(AlertEvent))
            session.commit()
            print("[IDS] Demo mode enabled — logs reset")
        finally:
            session.close()

    # Store event loop reference so the sniffer thread can broadcast via WS
    loop = asyncio.get_running_loop()
    set_event_loop(loop)

    sniffer.start()
    yield
    # -- shutdown --
    sniffer.stop()


app = FastAPI(
    title="NIDS — Network Intrusion Detection System",
    version="1.0.0",
    lifespan=lifespan,
)

# Allow React dev-server origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# REST endpoints
# ---------------------------------------------------------------------------
@app.get("/api/alerts", response_model=List[dict])
async def get_alerts(
    limit: int = Query(100, ge=1, le=500),
    session: AsyncSession = Depends(get_async_session),
):
    """Return the most recent alerts, newest first."""
    result = await session.execute(
        select(AlertEvent).order_by(AlertEvent.timestamp.desc()).limit(limit)
    )
    events = result.scalars().all()
    return [e.to_dict() for e in events]


@app.get("/api/stats")
async def get_stats(session: AsyncSession = Depends(get_async_session)):
    """Return aggregated statistics for the dashboard charts."""

    # Attack counts by type
    type_rows = await session.execute(
        select(AlertEvent.attack_type, func.count(AlertEvent.event_id))
        .group_by(AlertEvent.attack_type)
    )
    attack_counts = {row[0]: row[1] for row in type_rows}

    # Severity distribution
    sev_rows = await session.execute(
        select(AlertEvent.severity, func.count(AlertEvent.event_id))
        .group_by(AlertEvent.severity)
    )
    severity_counts = {row[0]: row[1] for row in sev_rows}

    # Top suspicious IPs (by alert count)
    ip_rows = await session.execute(
        select(AlertEvent.source_ip, func.count(AlertEvent.event_id).label("cnt"))
        .group_by(AlertEvent.source_ip)
        .order_by(text("cnt DESC"))
        .limit(10)
    )
    suspicious_ips = [{"ip": row[0], "count": row[1]} for row in ip_rows]

    # Alerts over time (grouped by date)
    timeline_rows = await session.execute(
        select(
            func.date(AlertEvent.timestamp).label("day"),
            func.count(AlertEvent.event_id),
        )
        .group_by(text("day"))
        .order_by(text("day"))
    )
    timeline = [{"date": row[0], "count": row[1]} for row in timeline_rows]

    # Total count
    total = await session.execute(select(func.count(AlertEvent.event_id)))
    total_alerts = total.scalar() or 0

    return {
        "total_alerts": total_alerts,
        "attack_counts": attack_counts,
        "severity_counts": severity_counts,
        "suspicious_ips": suspicious_ips,
        "timeline": timeline,
    }


@app.get("/api/logs", response_model=List[dict])
async def get_logs(
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_async_session),
):
    """Return the full event log with simple offset pagination."""
    offset = (page - 1) * per_page
    result = await session.execute(
        select(AlertEvent)
        .order_by(AlertEvent.timestamp.desc())
        .offset(offset)
        .limit(per_page)
    )
    events = result.scalars().all()
    return [e.to_dict() for e in events]


@app.get("/api/top-attackers", response_model=List[dict])
async def get_top_attackers(session: AsyncSession = Depends(get_async_session)):
    """Return the top 5 source IPs ranked by alert volume."""
    result = await session.execute(
        select(AlertEvent.source_ip, func.count(AlertEvent.event_id).label("cnt"))
        .group_by(AlertEvent.source_ip)
        .order_by(text("cnt DESC"))
        .limit(5)
    )
    return [{"ip": row[0], "count": row[1]} for row in result]


@app.post("/api/block-ip")
async def block_ip(payload: BlockIPRequest):
    """Add a DROP rule for the supplied source IP using iptables.

    The command is executed without a shell and the IP is validated first so
    this stays a targeted, minimal administrative action.
    """
    try:
        ipaddress.ip_address(payload.ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid IP address") from exc

    command = ["iptables", "-A", "INPUT", "-s", payload.ip, "-j", "DROP"]

    try:
        completed = await asyncio.to_thread(
            subprocess.run,
            command,
            check=False,
            capture_output=True,
            text=True,
        )
    except Exception as exc:
        return {
            "status": "error",
            "ip": payload.ip,
            "message": str(exc),
        }

    if completed.returncode != 0:
        return {
            "status": "error",
            "ip": payload.ip,
            "message": (completed.stderr or completed.stdout or "iptables failed").strip(),
        }

    print(f"[IDS] Blocked IP: {payload.ip}")
    return {"status": "blocked", "ip": payload.ip}


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------
@app.get("/api/health")
async def health_check(session: AsyncSession = Depends(get_async_session)):
    """Return system health status."""
    # Check database
    db_ok = False
    alerts_count = 0
    try:
        result = await session.execute(select(func.count(AlertEvent.event_id)))
        alerts_count = result.scalar() or 0
        db_ok = True
    except Exception:
        pass

    return {
        "status": "ok" if db_ok else "degraded",
        "sniffer_running": sniffer.is_running,
        "database_connected": db_ok,
        "alerts_count": alerts_count,
    }


# ---------------------------------------------------------------------------
# Alert reset
# ---------------------------------------------------------------------------
@app.delete("/api/alerts/reset")
async def reset_alerts(session: AsyncSession = Depends(get_async_session)):
    """Clear all alert records from the database."""
    await session.execute(delete(AlertEvent))
    await session.commit()
    return {"status": "success", "message": "All alerts cleared"}


# ---------------------------------------------------------------------------
# WebSocket — real-time alerts
# ---------------------------------------------------------------------------
@app.websocket("/ws/alerts")
async def ws_alerts(ws: WebSocket):
    """Push every new alert to connected dashboard clients."""
    await ws.accept()
    register_ws_client(ws)
    try:
        while True:
            # Keep connection alive; the client doesn't send data.
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        unregister_ws_client(ws)


# ---------------------------------------------------------------------------
# Standalone entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import uvicorn

    uvicorn.run("api.main:app", host=API_HOST, port=API_PORT, reload=True)
