/*
 * AlertCounter.jsx — Summary statistic cards displayed at the top of the dashboard.
 * Shows total alerts, and per-attack-type counts as animated glassmorphism cards.
 */

import { useEffect, useState } from "react";

const API = "http://localhost:8000";

export default function AlertCounter() {
    const [stats, setStats] = useState(null);

    useEffect(() => {
        const fetchStats = async () => {
            try {
                const res = await fetch(`${API}/api/stats`);
                const data = await res.json();
                setStats(data);
            } catch {
                /* API not yet available */
            }
        };

        fetchStats();
        const id = setInterval(fetchStats, 2000);
        return () => clearInterval(id);
    }, []);

    if (!stats) {
        return (
            <div className="stat-cards">
                {[1, 2, 3, 4, 5].map((i) => (
                    <div className="stat-card" key={i}>
                        <span className="label">Loading…</span>
                        <span className="value">—</span>
                    </div>
                ))}
            </div>
        );
    }

    const { total_alerts, attack_counts, severity_counts } = stats;

    return (
        <div className="stat-cards">
            <div className="stat-card total">
                <span className="label">Total Alerts</span>
                <span className="value">{total_alerts}</span>
            </div>
            <div className="stat-card danger">
                <span className="label">Port Scans</span>
                <span className="value">{attack_counts["Port Scan"] || 0}</span>
            </div>
            <div className="stat-card warning">
                <span className="label">Brute Force</span>
                <span className="value">{attack_counts["Brute Force"] || 0}</span>
            </div>
            <div className="stat-card info">
                <span className="label">Suspicious Traffic</span>
                <span className="value">{attack_counts["Suspicious Traffic"] || 0}</span>
            </div>
            <div className="stat-card danger">
                <span className="label">DDoS</span>
                <span className="value">{attack_counts["DDoS"] || 0}</span>
            </div>
        </div>
    );
}
