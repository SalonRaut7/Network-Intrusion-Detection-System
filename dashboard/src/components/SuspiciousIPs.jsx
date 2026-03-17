/*
 * SuspiciousIPs.jsx — Shows the top attackers ranked by alert count.
 * Minimal change: reuse the existing card and simply point it at the new API.
 */

import { useEffect, useState } from "react";

const API = "http://localhost:8000";

export default function SuspiciousIPs() {
    const [ips, setIps] = useState([]);

    useEffect(() => {
        const load = async () => {
            try {
                const res = await fetch(`${API}/api/top-attackers`);
                const data = await res.json();
                setIps(data || []);
            } catch { /* API unavailable */ }
        };
        load();
        const id = setInterval(load, 2000);
        return () => clearInterval(id);
    }, []);

    return (
        <div className="table-card">
            <h3>🚨 Top Attackers</h3>
            {ips.length === 0 ? (
                <div className="empty-state">
                    <div className="icon">🔍</div>
                    <p>No attackers identified yet.</p>
                </div>
            ) : (
                <ul className="ip-list" id="suspicious-ips">
                    {ips.map((item) => (
                        <li className="ip-item" key={item.ip}>
                            <span className="ip">{item.ip}</span>
                            <span className="count">{item.count} alerts</span>
                        </li>
                    ))}
                </ul>
            )}
        </div>
    );
}
