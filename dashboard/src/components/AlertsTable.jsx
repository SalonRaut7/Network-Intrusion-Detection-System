/*
 * AlertsTable.jsx — Renders a real-time table of recent intrusion alerts.
 * Polls /api/alerts every 2s AND listens for WebSocket push events.
 */

import { useEffect, useState } from "react";

const API = "http://localhost:8000";
const WS = "ws://localhost:8000/ws/alerts";

export default function AlertsTable() {
    const [alerts, setAlerts] = useState([]);
    const [blockingIp, setBlockingIp] = useState(null);

    /* ---- REST polling every 2s ---- */
    useEffect(() => {
        const load = async () => {
            try {
                const res = await fetch(`${API}/api/alerts?limit=50`);
                const data = await res.json();
                setAlerts(data);
            } catch { /* API unavailable */ }
        };
        load();
        const id = setInterval(load, 2000);
        return () => clearInterval(id);
    }, []);

    /* ---- WebSocket for real-time push ---- */
    useEffect(() => {
        let ws;
        let reconnectTimer;
        const connect = () => {
            ws = new WebSocket(WS);
            ws.onmessage = (evt) => {
                try {
                    const alert = JSON.parse(evt.data);
                    setAlerts((prev) => [alert, ...prev].slice(0, 100));
                } catch { /* ignore non-JSON */ }
            };
            ws.onclose = () => {
                reconnectTimer = setTimeout(connect, 2000);   // auto-reconnect
            };
            ws.onerror = () => ws.close();
        };
        connect();
        return () => {
            clearTimeout(reconnectTimer);
            ws?.close();
        };
    }, []);

    const badgeClass = (sev) => {
        const s = (sev || "").toLowerCase();
        if (s === "high" || s === "critical") return "badge high";
        if (s === "medium") return "badge medium";
        return "badge low";
    };

    const handleBlockIP = async (ip) => {
        if (!ip || blockingIp === ip) return;

        try {
            setBlockingIp(ip);
            const res = await fetch(`${API}/api/block-ip`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ ip }),
            });
            const data = await res.json();

            if (!res.ok || data.status !== "blocked") {
                throw new Error(data.message || "Failed to block IP");
            }

            window.alert(`Blocked IP: ${ip}`);
        } catch (error) {
            window.alert(error.message || `Failed to block IP: ${ip}`);
        } finally {
            setBlockingIp(null);
        }
    };

    if (alerts.length === 0) {
        return (
            <div className="table-card">
                <h3>🔔 Recent Alerts</h3>
                <div className="empty-state">
                    <div className="icon">🛡️</div>
                    <p>No alerts detected yet. Run a simulation script to generate traffic.</p>
                </div>
            </div>
        );
    }

    return (
        <div className="table-card">
            <h3>🔔 Recent Alerts</h3>
            <table className="alerts-table" id="alerts-table">
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Attack Type</th>
                        <th>Source IP</th>
                        <th>Dest IP</th>
                        <th>Severity</th>
                        <th>Description</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                    {alerts.map((a, i) => (
                        <tr key={a.event_id || i}>
                            <td>{a.timestamp ? new Date(a.timestamp).toLocaleTimeString() : "—"}</td>
                            <td>{a.attack_type}</td>
                            <td style={{ fontFamily: "monospace" }}>{a.source_ip}</td>
                            <td style={{ fontFamily: "monospace" }}>{a.destination_ip || "—"}</td>
                            <td><span className={badgeClass(a.severity)}>{a.severity}</span></td>
                            <td style={{ maxWidth: 320, overflow: "hidden", textOverflow: "ellipsis" }}>
                                {a.description}
                            </td>
                            <td>
                                <button
                                    type="button"
                                    onClick={() => handleBlockIP(a.source_ip)}
                                    disabled={!a.source_ip || blockingIp === a.source_ip}
                                >
                                    {blockingIp === a.source_ip ? "Blocking..." : "Block IP"}
                                </button>
                            </td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}
