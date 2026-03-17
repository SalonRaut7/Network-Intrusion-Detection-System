/*
 * App.jsx — Root layout for the NIDS monitoring dashboard.
 *
 * structure:
 *   Sidebar (brand + nav + live-status indicator)
 *   Main    (stat cards → charts → alerts table → suspicious IPs)
 */

import AlertCounter from "./components/AlertCounter";
import AlertsTable from "./components/AlertsTable";
import StatsCharts from "./components/StatsCharts";
import SuspiciousIPs from "./components/SuspiciousIPs";

export default function App() {
  const now = new Date().toLocaleString();

  return (
    <div className="app">
      {/* ===== Sidebar ===== */}
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="logo">N</div>
          <div>
            <h1>NIDS</h1>
            <span className="version">v1.0.0</span>
          </div>
        </div>

        <ul className="sidebar-nav">
          <li><button className="active">📊&nbsp;&nbsp;Dashboard</button></li>
          <li><a href="http://localhost:8000/api/alerts" target="_blank" rel="noreferrer">🔔&nbsp;&nbsp;Alerts API</a></li>
          <li><a href="http://localhost:8000/api/stats" target="_blank" rel="noreferrer">📈&nbsp;&nbsp;Stats API</a></li>
          <li><a href="http://localhost:8000/api/logs" target="_blank" rel="noreferrer">📝&nbsp;&nbsp;Logs API</a></li>
          <li><a href="http://localhost:8000/docs" target="_blank" rel="noreferrer">📚&nbsp;&nbsp;API Docs</a></li>
        </ul>

        <div className="sidebar-status">
          <span className="pulse"></span>
          System Monitoring
        </div>
      </aside>

      {/* ===== Main content ===== */}
      <main className="main">
        <div className="page-header">
          <h2>Network Intrusion Dashboard</h2>
          <span className="timestamp">Last refresh: {now}</span>
        </div>

        <AlertCounter />
        <StatsCharts />
        <AlertsTable />
        <SuspiciousIPs />
      </main>
    </div>
  );
}
