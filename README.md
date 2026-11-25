# NetSentinel – Intelligent Network Threat Monitoring System

## 1. Project Title
**NetSentinel – Intelligent Network Threat Monitoring System**

## 2. Project Introduction
NetSentinel is a full-stack cybersecurity monitoring and network threat analysis platform designed for Security Operations Center (SOC) workflows. It ingests multi-format network logs, executes deterministic rule-based and statistical anomaly detection, maps host communication graphs, profiles IP telemetry, and generates audit-ready PDF security reports.

## 3. Project Overview
Modern enterprise networks generate heterogeneous telemetry across firewalls, SSH daemons, and HTTP reverse proxies. NetSentinel unifies this telemetry into a normalized relational database and provides analysts with explainable alerts, real-time monitoring, investigation tracking, and exportable incident reports.

## 4. Problem Statement
Small and mid-sized security teams often lack lightweight, explainable tools that combine log parsing, multi-vector threat detection, relationship visualization, and incident workflow management without relying on opaque black-box scoring or expensive proprietary SIEM licenses.

## 5. Objectives
- Parse CSV, JSON/NDJSON, and text-based firewall/SSH/HTTP logs safely with malformed-record isolation.
- Detect brute-force login attempts, multi-port reconnaissance scans, high-frequency volumetric bursts, repeat offender IPs, and statistical baseline anomalies.
- Provide database-backed KPIs, Chart.js analytics, NetworkX host relationship graphs, and deterministic IP classification.
- Enforce role-based access control (`admin` / `analyst`), CSRF protection, password hashing, and audit logging.
- Generate downloadable PDF incident reports directly from live database telemetry.

## 6. Key Features
- **Authentication & RBAC**: Registration, login/logout, `scrypt` password hashing, and role-protected endpoints.
- **SOC Dashboard**: Dynamic database metrics for events, threats, critical/high alerts, suspicious IPs, and traffic volume.
- **Network Log Analyzer**: Validated uploads (`.csv`, `.json`, `.log`, `.txt`, max 5 MB), parsing stats, and downloadable sample datasets.
- **Rule-Based Threat Detection Engine**: Configurable sliding-window and z-score rules with explainable JSON evidence and defensive recommendations.
- **Live Traffic Monitoring & Controlled Simulation**: Real-time stream/polling distinguishing `OBSERVED` records from `SIMULATED` training traffic.
- **IP Intelligence**: IPv4/IPv6 validation, Private/Public/Loopback/Link-Local CIDR classification, frequency analysis, and associated alert history.
- **Alert Center**: Multi-filter search, investigation notes, status transitions (`OPEN` → `INVESTIGATING` → `RESOLVED`), and audit logging.
- **Network Visualization**: Directed source-to-destination graph highlighting suspicious hosts and denied flows.
- **Analytics & PDF Reports**: Six Chart.js visualizations and server-generated PDF incident reports.

## 7. Technology Stack
- **Backend (Python Reference Stack)**: Python 3.12+, Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF, Werkzeug
- **Analysis & Reporting**: Pandas, NetworkX, ReportLab, Python `ipaddress` & `re`, optional Scapy
- **Database**: MySQL 8.0+ with SQLAlchemy ORM (`database/schema.sql`)
- **Frontend**: HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js, Bootstrap Icons
- **Interactive Preview Runtime (Workspace Root)**: Express (`server.ts`), TypeScript, React 19, Tailwind CSS, Chart.js, PDFKit, Node SQLite

## 8. System Architecture
```text
[Log Files / Controlled Simulation]
        │
        ▼
[Upload Validator & Multi-Format Parser] ──► (Malformed Record Diagnostics)
        │
        ▼
[Normalized Relational Database (9 Tables)]
        │
        ├──► [Rule-Based Detection Engine (Sliding Windows + Z-Score)]
        │          └──► [Security Alerts & Suspicious IPs]
        ├──► [NetworkX Directed Graph Builder]
        ├──► [IP Intelligence & CIDR Classifier]
        └──► [Chart.js Analytics & PDF Report Generator]
```

## 9. Project Folder Structure
```text
NetSentinel/
├── app/
│   ├── __init__.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── user.py
│   │   ├── event.py
│   │   ├── alert.py
│   │   └── audit.py
│   ├── routes/
│   │   ├── __init__.py
│   │   ├── auth.py
│   │   ├── main.py
│   │   └── api.py
│   ├── services/
│   │   ├── __init__.py
│   │   ├── log_analyzer.py
│   │   ├── detection_engine.py
│   │   ├── anomaly_detector.py
│   │   ├── ip_analyzer.py
│   │   ├── traffic_processor.py
│   │   ├── graph_analyzer.py
│   │   └── report_generator.py
│   ├── utils/
│   │   ├── __init__.py
│   │   ├── validators.py
│   │   └── decorators.py
│   ├── templates/
│   └── static/
│       ├── css/soc.css
│       └── js/soc.js
├── database/
│   └── schema.sql
├── sample_data/
│   ├── sample_network_logs.csv
│   └── sample_firewall.log
├── tests/
│   └── test_netsentinel.py
├── config.py
├── run.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
└── LICENSE
```

## 10. Database Schema
Nine normalized tables in `database/schema.sql`:
- `users`: Analyst and Administrator credentials and roles.
- `uploaded_files`: File metadata, format, and parsed/malformed counts.
- `network_events`: Timestamped IP, port, protocol, HTTP, byte, direction, action, and `is_simulated` records.
- `detection_rules`: Configurable thresholds, windows, severities, and enablement flags.
- `security_alerts`: Explainable alerts with evidence JSON, recommendations, and resolution timestamps.
- `suspicious_ips`: Aggregated risk scores, CIDR classifications, and block flags.
- `investigation_notes`: Analyst triage notes linked to alerts.
- `audit_logs`: Immutable record of authentication, uploads, rule edits, alert updates, and exports.
- `traffic_statistics`: Per-minute traffic buckets used for baseline anomaly detection.

## 11. Detection Algorithms
1. **Brute Force Detection**: Filters failed authentication events per `source_ip` and scans a sliding window of `W` seconds; triggers when count $\ge T_{bf}$.
2. **Port Scan Detection**: Tracks distinct `destination_port` values per `source_ip` over a sliding window of `W` seconds; triggers when $|P| \ge T_{ps}$.
3. **High-Frequency / DDoS-Like Burst**: Measures request frequency per `source_ip` within `W` seconds and flags potential volumetric spikes with an explicit verification caveat.
4. **Statistical Baseline Anomaly Detection**: Computes population mean ($\mu$) and standard deviation ($\sigma$) over per-minute traffic buckets and flags buckets where $z = (x - \mu)/\sigma \ge z_{\text{threshold}}$.
5. **Repeat Offender Correlation**: Aggregates multi-vector alerts per IP and computes a transparent `0–100` risk score.

## 12. Explanation of DSA Concepts Used
- **Sliding Window (Two-Pointer Queue)**: Achieves $O(n)$ linear time per source IP when evaluating brute-force, port-scan, and burst thresholds over timestamp-sorted events.
- **Hash Maps (`dict` / `defaultdict`)**: Groups events by `source_ip` and aggregates per-minute traffic buckets in $O(1)$ amortized lookup time.
- **Sets (`set`)**: Maintains unique destination ports inside the active port-scan window for rapid distinct-port counting.
- **Directed Graphs (`networkx.DiGraph`)**: Models host-to-host communications as weighted directed edges $(u \to v)$ and computes `in_degree` / `out_degree` centrality.

## 13. Installation Requirements
- Python 3.12 or higher
- MySQL Server 8.0+
- Git (optional, for cloning/pushing)

## 14. Windows CMD Setup Instructions
```cmd
git clone https://github.com/<your-username>/NetSentinel.git
cd NetSentinel
```

## 15. Virtual Environment Creation
```cmd
python -m venv venv
venv\Scripts\activate
```

## 16. Dependency Installation
```cmd
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## 17. MySQL Configuration
Open MySQL CLI and execute the schema script:
```cmd
mysql -u root -p < database\schema.sql
```
Create a dedicated database user (recommended):
```sql
CREATE USER 'netsentinel'@'localhost' IDENTIFIED BY 'your_strong_password';
GRANT ALL PRIVILEGES ON netsentinel_db.* TO 'netsentinel'@'localhost';
FLUSH PRIVILEGES;
```

## 18. Environment Variable Setup
Copy `.env.example` to `.env` and update credentials:
```cmd
copy .env.example .env
notepad .env
```

## 19. Application Execution
```cmd
python run.py
```
Then open `http://127.0.0.1:5000` in your browser. Register the first user account to automatically initialize Administrator privileges.

## 20. Testing Instructions
Run the automated test suite:
```cmd
pytest -v
```
Or using standard `unittest`:
```cmd
python -m unittest discover -s tests -v
```

## 21. Sample Dataset Instructions
Use `sample_data/sample_network_logs.csv` or `sample_data/sample_firewall.log` (or click **Download Sample CSV** inside the Log Analyzer page) to test normal traffic alongside simulated brute-force SSH waves and multi-port scans.

## 22. Screenshots Section
- `docs/screenshots/01_landing_page.png` — Public landing overview
- `docs/screenshots/02_soc_dashboard.png` — SOC KPIs, threat timeline, and recent alerts
- `docs/screenshots/03_log_analyzer.png` — Multi-format upload and malformed record diagnostics
- `docs/screenshots/04_alert_center.png` — Alert filtering, evidence JSON, and investigation notes
- `docs/screenshots/05_network_graph.png` — Directed host relationship graph
- `docs/screenshots/06_analytics_charts.png` — Chart.js protocol, severity, and risk distributions

## 23. Security Considerations
- Passwords hashed with `scrypt` via Werkzeug (`generate_password_hash`).
- CSRF protection enforced via Flask-WTF `CSRFProtect`.
- All SQL queries parameterized through SQLAlchemy ORM.
- Uploaded files strictly extension-checked, size-limited (5 MB), filename-sanitized, and never executed.
- Role-based access control (`@admin_required`) restricts rule modification and administrative user actions.

## 24. Limitations
- Local IP intelligence uses deterministic CIDR classification and observed database telemetry without external commercial threat feeds or GeoIP databases.
- Live packet capture with Scapy requires elevated OS network permissions and explicit operator authorization.

## 25. Future Enhancements
- Optional integration with verified threat intelligence feeds (AbuseIPDB / OTX) with explicit source attribution.
- Automated email/webhook alerting for CRITICAL severity incidents.
- Asynchronous Celery/Redis worker queue for multi-gigabyte log ingestion.

## 26. License
Licensed under the **MIT License**. See `LICENSE` for details.

## 27. Author Section
Developed as an academic and portfolio cybersecurity engineering project (**NetSentinel**).

---

## GitHub Publishing Instructions (Windows CMD)
```cmd
git init
git add .
git commit -m "Initial commit: NetSentinel Network Threat Monitoring System"
git branch -M main
git remote add origin https://github.com/<your-username>/NetSentinel.git
git push -u origin main
```
