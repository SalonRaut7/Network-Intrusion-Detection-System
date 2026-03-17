# 🛡️ Network Intrusion Detection System (NIDS)

A modular, real-time Network Intrusion Detection System built with **Python** and **React**. Monitors network traffic, detects suspicious activity, logs attacks to SQLite, and visualises everything on a live dashboard.

---

## Architecture

```
┌──────────────┐    ┌──────────────────┐    ┌──────────────┐
│ Packet       │───▶│ Detection Engine  │───▶│ Alert Manager│
│ Sniffer      │    │ (Rules Pipeline)  │    │ (Console/DB/ │
│ (Scapy)      │    │                   │    │  WebSocket)  │
└──────────────┘    └──────────────────┘    └──────┬───────┘
                                                   │
                         ┌─────────────────────────┤
                         ▼                         ▼
                  ┌─────────────┐         ┌───────────────┐
                  │  SQLite DB  │         │ FastAPI Server │
                  │ (SQLAlchemy)│◀────────│  REST + WS     │
                  └─────────────┘         └───────┬───────┘
                                                  │
                                          ┌───────▼───────┐
                                          │ React + Vite  │
                                          │  Dashboard    │
                                          │  (Chart.js)   │
                                          └───────────────┘
```

## Project Structure

```
nids_project/
├── api/                    # FastAPI backend
│   └── main.py
├── alerts/                 # Alert generation & dispatch
│   └── alert_manager.py
├── config/                 # Central configuration
│   └── settings.py
├── dashboard/              # React + Vite frontend
│   └── src/
│       ├── components/
│       │   ├── AlertCounter.jsx
│       │   ├── AlertsTable.jsx
│       │   ├── StatsCharts.jsx
│       │   └── SuspiciousIPs.jsx
│       ├── App.jsx
│       ├── main.jsx
│       └── index.css
├── database/               # SQLAlchemy models & session
│   ├── db.py
│   └── models.py
├── detection_engine/       # Rule-based detection logic
│   └── rules.py
├── logs/                   # SQLite database (auto-created)
├── packet_capture/         # Scapy packet sniffer
│   └── sniffer.py
├── tests/                  # Attack simulation scripts
│   ├── simulate_port_scan.py
│   ├── simulate_brute_force.py
│   └── simulate_ddos.py
├── requirements.txt
└── README.md
```

## Tech Stack

| Layer           | Technology                  |
| --------------- | --------------------------- |
| Packet Capture  | Scapy                       |
| Detection       | Custom rule engine (Python) |
| Backend API     | FastAPI + Uvicorn           |
| Database        | SQLite + SQLAlchemy (async) |
| Frontend        | React + Vite                |
| Charts          | Chart.js (react-chartjs-2)  |
| Real-time Push  | WebSocket                   |

---

## Setup Instructions

### 1. Clone & enter project

```bash
cd nids_project
```

### 2. Create and activate virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 4. Install frontend dependencies

```bash
cd dashboard
npm install
cd ..
```

---

## Running the System

### Start the API Server (+ Packet Sniffer)

The sniffer starts automatically with the API server. **Root/sudo is required for live packet capture.**

```bash
# From nids_project/ with venv activated
sudo venv/bin/python -m uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload
```

The API is available at `http://localhost:8000`. Interactive docs at `http://localhost:8000/docs`.

### Start the Dashboard

```bash
cd dashboard
npm run dev
```

Open `http://localhost:5173` in your browser.

---

## API Endpoints

| Method | Endpoint            | Description                |
| ------ | ------------------- | -------------------------- |
| GET    | `/api/alerts`       | Recent alerts (limit=100)  |
| GET    | `/api/stats`        | Attack statistics          |
| GET    | `/api/logs`         | Full event log (paged)     |
| GET    | `/api/health`       | System health check        |
| DELETE | `/api/alerts/reset` | Clear all alert records    |
| WS     | `/ws/alerts`        | Real-time alert stream     |

---

## Simulating Attacks

Run these scripts to generate traffic that triggers the IDS:

### Port Scan Simulation

```bash
sudo venv/bin/python tests/simulate_port_scan.py 127.0.0.1
```

Sends TCP SYN packets to 70 different ports — triggers the **Port Scan** rule.

### Brute Force Simulation

```bash
sudo venv/bin/python tests/simulate_brute_force.py 127.0.0.1
```

Sends 15 rapid connections to SSH port 22 — triggers the **Brute Force** rule.

### DDoS Simulation

```bash
sudo venv/bin/python tests/simulate_ddos.py 127.0.0.1
```

Sends a high-volume burst (200 packets from many randomized source IPs)
to one destination — triggers the **DDoS** rule.

---

## Detection Rules

| Rule               | Trigger Condition                              | Severity |
| ------------------ | ---------------------------------------------- | -------- |
| Port Scan          | >10 distinct ports from one IP within 5 sec    | HIGH     |
| Brute Force        | >5 login attempts from one IP within 60 sec    | HIGH     |
| Suspicious Traffic | Packet >15 KB (non-web) or uncommon protocol   | MEDIUM   |
| DDoS               | >100 packets and >10 unique IPs to one host in 5 sec | CRITICAL |

Thresholds are configurable in `config/settings.py`.

### Adding a Custom Rule

1. Create a class extending `BaseRule` in `detection_engine/rules.py`.
2. Implement the `check(pkt: PacketInfo) -> Optional[dict]` method.
3. Register the instance in the `DetectionEngine.__init__` rules list.

---

## Dashboard Features

- **Stat Cards** — Total alerts, port scans, brute force, suspicious traffic counts
- **DDoS Detection** — Critical alerts when many unique sources flood one target
- **Charts** — Attack type doughnut, severity bar chart, alerts-over-time line graph
- **Alerts Table** — Real-time feed of detected events with severity badges
- **Suspicious IPs** — Top 10 source IPs ranked by alert count
- **Live Updates** — WebSocket + 2-second polling pushes new alerts instantly

---

## Utility Scripts

| Script | Purpose |
| --- | --- |
| `python scripts/reset_database.py` | Delete and recreate the SQLite database |
| `python scripts/verify_system.py` | End-to-end system health check |

---

## Quick Demo Instructions

Follow these steps for a clean, predictable demonstration:

### 1. Reset the database

```bash
cd nids_project
source venv/bin/activate
python scripts/reset_database.py
```

### 2. Start the backend (+ sniffer)

```bash
sudo venv/bin/python -m uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload
```

> With `DEMO_MODE = True` in settings, the database is automatically wiped on startup.

### 3. Start the dashboard

```bash
cd dashboard
npm run dev
```

### 4. Simulate attacks (in a separate terminal)

```bash
cd nids_project
source venv/bin/activate
sudo venv/bin/python tests/simulate_port_scan.py 127.0.0.1
sudo venv/bin/python tests/simulate_brute_force.py 127.0.0.1
sudo venv/bin/python tests/simulate_ddos.py 127.0.0.1
```

### 5. Open the dashboard

Open **http://localhost:5173** in your browser.

### Expected results

- ✔ Alerts appear in the terminal console
- ✔ Alerts appear in the React dashboard
- ✔ Stats and charts update automatically every 2 seconds
- ✔ Suspicious IPs list populates

### 6. Verify system health (optional)

```bash
python scripts/verify_system.py
```

---

## License

Academic project — MIT License.

