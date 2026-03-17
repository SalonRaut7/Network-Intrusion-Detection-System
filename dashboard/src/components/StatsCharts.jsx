/*
 * StatsCharts.jsx — Chart.js-powered visualisations for the NIDS dashboard.
 *
 * Displays:
 *   • Doughnut — Attack type distribution
 *   • Bar      — Severity distribution
 *   • Line     — Alerts over time (timeline)
 */

import { useEffect, useState } from "react";
import {
    Chart as ChartJS,
    ArcElement,
    BarElement,
    CategoryScale,
    Filler,
    Legend,
    LinearScale,
    LineElement,
    PointElement,
    Tooltip,
} from "chart.js";
import { Bar, Doughnut, Line } from "react-chartjs-2";

// Register Chart.js modules
ChartJS.register(
    ArcElement,
    BarElement,
    CategoryScale,
    Filler,
    Legend,
    LinearScale,
    LineElement,
    PointElement,
    Tooltip
);

const API = "http://localhost:8000";

/* ---- shared chart options ---- */
const commonOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
        legend: { labels: { color: "#94a3b8", font: { family: "Inter", size: 12 } } },
        tooltip: {
            backgroundColor: "rgba(17,24,39,0.9)",
            titleColor: "#f1f5f9",
            bodyColor: "#cbd5e1",
            borderColor: "rgba(99,102,241,0.3)",
            borderWidth: 1,
            cornerRadius: 8,
            padding: 10,
        },
    },
    scales: {
        x: { ticks: { color: "#64748b" }, grid: { color: "rgba(99,102,241,0.07)" } },
        y: { ticks: { color: "#64748b" }, grid: { color: "rgba(99,102,241,0.07)" } },
    },
};

const doughnutOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: commonOptions.plugins,
};

export default function StatsCharts() {
    const [stats, setStats] = useState(null);

    useEffect(() => {
        const load = async () => {
            try {
                const res = await fetch(`${API}/api/stats`);
                setStats(await res.json());
            } catch { /* API unavailable */ }
        };
        load();
        const id = setInterval(load, 2000);
        return () => clearInterval(id);
    }, []);

    if (!stats) {
        return (
            <div className="charts-grid">
                {[1, 2, 3].map((i) => (
                    <div className="chart-card" key={i}>
                        <h3>Loading…</h3>
                        <div style={{ height: 220 }} />
                    </div>
                ))}
            </div>
        );
    }

    /* — Attack type doughnut — */
    const typeLabels = Object.keys(stats.attack_counts);
    const typeData = Object.values(stats.attack_counts);
    const typeColors = ["#6366f1", "#ef4444", "#f59e0b", "#22c55e", "#3b82f6"];

    const doughnutData = {
        labels: typeLabels,
        datasets: [
            {
                data: typeData,
                backgroundColor: typeColors.slice(0, typeLabels.length),
                borderWidth: 0,
                hoverOffset: 8,
            },
        ],
    };

    /* — Severity bar chart — */
    const sevLabels = Object.keys(stats.severity_counts);
    const sevData = Object.values(stats.severity_counts);
    const sevColors = sevLabels.map((s) => {
        const l = s.toLowerCase();
        if (l === "high" || l === "critical") return "#ef4444";
        if (l === "medium") return "#f59e0b";
        return "#3b82f6";
    });

    const barData = {
        labels: sevLabels,
        datasets: [
            {
                label: "Alerts",
                data: sevData,
                backgroundColor: sevColors,
                borderRadius: 6,
                borderSkipped: false,
            },
        ],
    };

    /* — Timeline line chart — */
    const tlLabels = stats.timeline.map((t) => t.date);
    const tlData = stats.timeline.map((t) => t.count);

    const lineData = {
        labels: tlLabels,
        datasets: [
            {
                label: "Alerts",
                data: tlData,
                borderColor: "#818cf8",
                backgroundColor: "rgba(129,140,248,0.15)",
                fill: true,
                tension: 0.4,
                pointRadius: 4,
                pointBackgroundColor: "#818cf8",
            },
        ],
    };

    return (
        <div className="charts-grid">
            <div className="chart-card">
                <h3>📊 Attack Type Distribution</h3>
                <div style={{ height: 220 }}>
                    <Doughnut data={doughnutData} options={doughnutOptions} />
                </div>
            </div>

            <div className="chart-card">
                <h3>📈 Severity Breakdown</h3>
                <div style={{ height: 220 }}>
                    <Bar data={barData} options={commonOptions} />
                </div>
            </div>

            <div className="chart-card">
                <h3>📉 Alerts Over Time</h3>
                <div style={{ height: 220 }}>
                    <Line data={lineData} options={commonOptions} />
                </div>
            </div>
        </div>
    );
}
