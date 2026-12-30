<div align="center">

  # Hyperion Veloce | Mini-SIEM
  ### Security Information and Event Management · Log Analysis & Threat Detection Platform

  <p>
    <strong>A lightweight SIEM platform for centralized security log ingestion, event analysis, threat detection, correlation, and risk-based alert monitoring.</strong>
  </p>

  <!-- Tech Stack Badges -->
  <p>
    <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+" />
    <img src="https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" />
    <img src="https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
    <img src="https://img.shields.io/badge/Frontend-HTML5%20%7C%20CSS3%20%7C%20JS-E34F26?style=for-the-badge&logo=html5&logoColor=white" alt="Frontend" />
    <img src="https://img.shields.io/badge/Chart.js-Analytics-FF6384?style=for-the-badge&logo=chartdotjs&logoColor=white" alt="Chart.js" />
  </p>

  <!-- Security & Status Badges -->
  <p>
    <img src="https://img.shields.io/badge/Domain-Cybersecurity%20%7C%20SOC-0D1117?style=flat-square&logo=shield&logoColor=white" alt="Cybersecurity" />
    <img src="https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-B91C1C?style=flat-square" alt="MITRE ATT&CK Mapped" />
    <img src="https://img.shields.io/badge/Testing-Pytest-0A9EDC?style=flat-square&logo=pytest&logoColor=white" alt="Pytest" />
    <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20Kali%20%7C%20Windows-2F363D?style=flat-square&logo=linux&logoColor=white" alt="Cross Platform" />
    <img src="https://img.shields.io/badge/Status-Active%20Development-2EA44F?style=flat-square" alt="Active Development" />
  </p>

  <!-- Quick Navigation Links -->
  <p>
    <a href="#live-demo">Demo</a> •
    <a href="#1-project-overview">Overview</a> •
    <a href="#3-system-architecture">Architecture</a> •
    <a href="#5-threat-detection-capabilities">Detection</a> •
    <a href="#9-quick-start-installation--sample-run">Quick Start</a> •
    <a href="#screenshots--live-capture">Screenshots</a> •
    <a href="https://github.com/vikashkumarjha-in/mini-siem">Repository</a>
  </p>

</div>

---
## Live Demo
Watch Hyperion Veloce ingest SSH/Apache logs, detect `BRUTE_FORCE` and `WEB_404_SCAN` activity, and update risk scores in real time:


https://github.com/user-attachments/assets/15d8452f-00df-4cbe-b1c9-001e3ef23279


---

## 1. Project Overview

**Hyperion Veloce** is a Python-based Mini-SIEM (Security Information and Event Management) platform for parsing authentication and security logs, detecting suspicious login and network patterns, correlating events, assigning risk scores to potential attacks, and serving results through a lightweight FastAPI dashboard API.

The platform collects security logs from supported sources, parses raw log entries into structured events, identifies suspicious activity through rule-based detection and correlation, calculates risk scores, and presents security alerts through a web-based monitoring dashboard.

The project follows a modular architecture that separates log ingestion, parsing, detection, risk assessment, database management, API services, and dashboard presentation.

### Project Objectives

- Centralize security log ingestion from multiple sources.
- Convert raw log entries into structured security events.
- Identify suspicious authentication and network activity.
- Detect repeated failed login attempts, multi-account attack patterns, and web scanning patterns.
- Correlate security events to identify potential multi-vector activity.
- Calculate transparent risk scores for generated alerts.
- Provide centralized visibility through a security monitoring dashboard.
- Demonstrate practical SIEM architecture and Security Operations Center (SOC) workflows.
---
## 2. Key Features

| Feature | Description |
|---|---|
| Multi-Source Log Processing | Supports multiple security log formats and sources. |
| Log Parsing | Converts raw logs into structured security events, including Linux SSH authentication logs. |
| Parser Identification | Supports parser selection and automatic format detection. |
| Event Deduplication | Uses SHA-256 fingerprints to identify duplicate events. |
| Threat Detection | Identifies repeated failed login attempts, multi-account attack patterns from a single source IP, and suspicious web activity. |
| Event Correlation | Correlates detections associated with the same source IP. |
| Risk Assessment | Scores alerts based on risk factors from 0 to 10. |
| Alert Management | Stores and exposes security alerts with severity information. |
| Log Upload | Allows users to upload supported `.log` and `.txt` files. |
| Live Log Forwarding | Provides a Linux log forwarder (`forwarder/shipper.py`) for SSH authentication and Apache access logs. |
| Security Dashboard | Serves results and monitoring views through a lightweight FastAPI dashboard API. |
| REST API | Provides endpoints for event and alert monitoring. |
---
## 3. System Architecture

Hyperion Veloce follows a modular, layered SIEM architecture.

```mermaid
flowchart TD
    A["Security Log Sources"]
    B["Log Forwarder / Manual Upload"]
    C["Log Ingestion Pipeline"]
    D["Parser Identification & Parsing"]
    E["Structured Security Events"]
    F["Event Deduplication"]
    G["Detection Engine"]
    H["Correlation Engine"]
    I["Risk Scoring Engine"]
    J["Alert Management"]
    K["SQLite / Data Storage"]
    L["FastAPI Backend"]
    M["Web Monitoring Dashboard"]

    A --> B
    B --> C
    C --> D
    D --> E
    E --> F
    F --> G
    G --> H
    H --> I
    I --> J
    F --> K
    J --> K
    K --> L
    L --> M
```

### Architecture Components

**1. Log Collection Layer**

Collects security logs through supported log files, manual uploads, and the Linux log-forwarding utility.

**2. Ingestion and Parsing Layer**

Identifies supported log formats and transforms raw entries into structured security events.

**3. Detection and Correlation Layer**

Applies predefined detection rules and correlates suspicious activity across supported event types.

**4. Risk Assessment Layer**

Evaluates detected activity using multiple risk factors and generates a score between 0 and 10.

**5. Storage Layer**

Maintains processed events, alerts, and alert evidence in SQLite / `data/` storage.

**6. Application Layer**

FastAPI exposes REST endpoints for log ingestion, event retrieval, alert monitoring, and dashboard data.

**7. Presentation Layer**

The web dashboard provides a centralized interface for monitoring security events, alerts, and risk information.
---
## 4. Supported Log Sources

The current parser registry includes the following formats:

| Log Source | Parser |
|---|---|
| Linux SSH Authentication | `linux_auth` |
| Apache / Nginx Access Logs | `apache_access` |
| Windows Security Logs | `windows_security` |
| Generic System Logs | `syslog` |
| Apache ZooKeeper Logs | `zookeeper` |
| Network Firewall / Kernel Logs | `network_firewall` |
| Other Supported Text Logs | `generic` |

**Note:** Parser availability does not mean every native binary log format is supported for direct upload. The current API upload endpoint accepts `.log` and `.txt` files.
---
## 5. Threat Detection Capabilities

The detection architecture combines individual detection rules with event correlation.

### Implemented Detection Rules

| Detection Rule | Description |
|---|---|
| Brute Force Detection | Identifies repeated failed authentication attempts from a source IP. |
| Multi-Account Attack Detection | Identifies multi-account attack patterns originating from a single source IP. |
| Web 404 Scanning | Detects repeated HTTP 404 responses from a source IP. |
| Off-Hours Login | Identifies successful authentication during configured suspicious hours. |
| SYN Flood / Scan Detection | Identifies high-volume TCP SYN activity from a source IP. |
| Multi-Vector Correlation | Correlates multiple detection findings associated with the same IP. |

### Detection Configuration

| Detection | Current Threshold |
|---|---|
| Repeated SSH Authentication Failures | 5 attempts |
| Brute Force Time Window | 10 minutes |
| HTTP 404 Responses | 5 responses |
| HTTP 404 Time Window | 10 minutes |
| Multiple Account Threshold | 3 accounts |
| TCP SYN Activity | 50 packets |
| Suspicious Login Hours | 00:00–05:59 |

Thresholds are defined in the detection modules and correlation engine.
---
## 6. Risk Scoring Framework

Hyperion Veloce implements a factor-based risk assessment engine.

The engine evaluates available security evidence and produces a normalized risk score between **0.0 and 10.0**.

### Risk Assessment Factors

- Detection and correlation evidence.
- Number of failed authentication attempts.
- Number of targeted usernames.
- Source IP activity concentration.
- Successful authentication following failed attempts.

### Risk Classification

| Risk Score | Risk Level |
|---|---|
| 0.0 – 2.9 | Low |
| 3.0 – 4.9 | Moderate |
| 5.0 – 6.9 | High |
| 7.0 – 10.0 | Critical |

Risk scores are calculated using the available evidence factors rather than assigning every alert a fixed severity.
---
## 7. Technology Stack

| Layer / Domain | Technologies & Practices | Role in Hyperion Veloce |
|---|---|---|
| **Backend** | Python, FastAPI, Uvicorn, SQLite, Pydantic | API services, request/schema validation, log ingestion pipeline, and persistent event/alert storage |
| **Frontend** | HTML5, CSS3, JavaScript, Chart.js | Monitoring dashboard, alert tables, MITRE ATT&CK visuals, and live telemetry charts |
| **Security Engineering** | Security Log Analysis, Authentication Monitoring, Rule-Based Threat Detection, Event Correlation, Risk Scoring, SOC Monitoring Concepts | Multi-source parsing, brute-force/404 detection, IP-based correlation, and 0–10 risk classification |
| **Development & Testing** | Git, GitHub, Pytest, Linux / Kali Linux, Windows Development Environment | Version control, collaborative PR workflows, automated detector/risk tests, and dual-OS verification |
---
## 8. Project Directory Structure

```text
mini-siem/
│
├── backend/
│   ├── api/
│   │   ├── main.py
│   │   ├── routes/
│   │   │   ├── events_routes.py
│   │   │   ├── alerts_routes.py
│   │   │   ├── stats_routes.py
│   │   │   ├── upload_routes.py
│   │   │   └── health_routes.py
│   │   │
│   │   ├── services/
│   │   │   ├── event_service.py
│   │   │   ├── alert_service.py
│   │   │   ├── risk_service.py
│   │   │   ├── parser_service.py
│   │   │   └── detection_service.py
│   │
│   ├── database/
│   │   └── db.py
│   │
│   ├── detection/
│   │   ├── brute_force_detector.py
│   │   ├── web_404_detector.py
│   │   ├── time_based_detector.py
│   │   ├── correlation_engine.py
│   │   └── detection_engine.py
│   │
│   ├── parser/
│   │   ├── auth_parser.py
│   │   ├── apache_parser.py
│   │   ├── windows_parser.py
│   │   ├── syslog_parser.py
│   │   ├── zookeeper_parser.py
│   │   ├── firewall_parser.py
│   │   └── generic_parser.py
│   │
│   ├── risk/
│   │   └── risk_engine.py
│   │
│   └── ingestion.py
│
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── app.js
│
├── forwarder/
│   └── shipper.py
│
├── sample_logs/
│   ├── linux/
│   ├── apache/
│   ├── syslog/
│   ├── windows/
│   └── zookeeper/
│
├── tests/
│   ├── test_detection.py
│   ├── test_risk.py
│   └── test_api.py
│
├── docs/
│   ├── api/
│   │   ├── endpoints.md
│   │   └── request_response_examples.md
│   │
│   ├── architecture/
│   │   ├── system_architecture.md
│   │   ├── data_flow.md
│   │   └── module_interactions.md
│   │
│   ├── detection/
│   │   ├── detection_rules.md
│   │   ├── correlation_logic.md
│   │   └── thresholds.md
│   │
│   ├── screenshots/
│   │   ├── dashboard.png
│   │   ├── alerts_view.png
│   │   └── risk_distribution.png
│   │
│   ├── testing/
│   │   ├── pytest_guide.md
│   │   └── test_coverage.md
│   │
│   ├── backend_setup_and_api.md
│   └── ufw_siem_setup_guide.md
│
├── siem_data/
│
├── uploaded_logs/
│
├── data/
│
├── .github/
│   ├── ISSUE_TEMPLATE/
│   ├── workflows/
│   └── .gitkeep
│
├── .gitignore
├── app.py
├── config.py
├── mini_siem.db
├── pyproject.toml
├── requirements.txt
├── run_services.py
├── start.sh
├── UFW_SIEM_Setup_Guide.md
├── CONTRIBUTING.md
├── LICENSE
└── README.md
```
---
## 9. Quick Start, Installation & Sample Run

### Prerequisites

- Python 3.11 or newer
- Git
- Windows, Linux, or Kali Linux
- `pip` package manager

### Quick Start

1. Give executable permission to `start.sh`, `run_services.py`, and `forwarder/shipper.py`:

   ```bash
   chmod +x start.sh run_services.py forwarder/shipper.py
   ```

2. Start the Apache server and SSH service:

   ```bash
   python3 run_services.py
   ```

3. Start the log shipper/forwarder to forward logs from the server to the SIEM tool:

   ```bash
   python forwarder/shipper.py
   ```

4. Run the tool:

   ```bash
   ./start.sh
   ```

### Manual Start

1. Clone the repository and navigate to the project root (if optional virtual environment is desired, create and activate it first):

   ```bash
   git clone [https://github.com/vikashkumarjha-in/mini-siem.git](https://github.com/vikashkumarjha-in/mini-siem.git)
   cd mini-siem
   python -m venv venv
   source venv/bin/activate   # On Windows: venv\Scripts\activate
   ```

2. Install dependencies:

   ```bash
   python -m pip install -r requirements.txt
   python -m pip install requests
   ```

3. Run the test suite:

   ```bash
   python -m pytest -v
   ```

4. Start the API locally:

   ```bash
   uvicorn backend.api.main:app --reload --host 127.0.0.1 --port 8001
   ```

5. Access the interfaces:
   - Dashboard: `http://127.0.0.1:8001/dashboard`
   - API Docs: `http://127.0.0.1:8001/docs`
   - Live Attack Monitor: `http://127.0.0.1:8001/live`

### Sample Run

```bash
python backend/api/main.py
```

This processes the sample Linux authentication log and prints the generated security alerts.
---
## 10. API Reference

The backend provides REST API endpoints for monitoring and managing SIEM data.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Backend health status |
| GET | `/api/stats` | Security statistics |
| GET | `/api/events` | Retrieve recent security events |
| GET | `/api/alerts` | Retrieve security alerts |
| GET | `/api/alerts/{alert_id}` | Retrieve a specific alert |
| GET | `/api/top-ips` | Identify top source IPs |
| GET | `/api/risk-distribution` | Retrieve risk distribution |
| GET | `/api/parsers` | List available parsers |
| POST | `/api/logs/upload` | Upload and process log files |
| GET | `/api/logs/uploads` | List uploaded log files |
| POST | `/api/reset` | Reset stored SIEM data |
| POST | `/api/v1/logs` | Receive forwarded log batches |

### Example Health Check

```bash
curl [http://127.0.0.1:8001/api/health](http://127.0.0.1:8001/api/health)
```

### Example Statistics

```bash
curl [http://127.0.0.1:8001/api/stats](http://127.0.0.1:8001/api/stats)
```

### Example Log Upload

```bash
curl -X POST [http://127.0.0.1:8001/api/logs/upload](http://127.0.0.1:8001/api/logs/upload) \
  -F "file=@sample_logs/linux/auth.log"
```
---
## 11. Testing

The repository includes automated tests for parsing, detection, correlation, and risk assessment.

Run the test suite:

```bash
python -m pytest -v
```

Test modules:

- `tests/test_detection.py`
- `tests/test_risk.py`

These tests provide a foundation for validating detection logic, correlation behavior, and risk calculations during development.

## Screenshots & Live Capture

Captures from a local Kali Linux verification run (`127.0.0.1:8001`) showing the baseline dashboard, service/shipper execution with live `hydra` and `dirb` attack traffic, and resulting alerts.

### 1. Baseline Dashboard (Before Traffic)

| Dashboard Overview | Charts & Threat Log |
|---|---|
| ![Hyperion Dashboard Idle Top](docs/screenshots/dashboard_idle_top.png) | ![Hyperion Dashboard Idle Bottom](docs/screenshots/dashboard_idle_bottom.png) |

### 2. Services, Log Shipper & Live Attack Execution

![Kali Services, Log Shipper, Hydra and Dirb](docs/screenshots/kali_services_and_attacks.png)

- Started the SIEM API (`./start.sh`), services (`python3 run_services.py`), and multi-source shipper (`python apache2_shipper.py` tailing `apache2/access.log`, `ssh`, and `kern`).
- Executed live test attacks against `127.0.0.1` using `hydra` (SSH) and `dirb` (HTTP).

### 3. Detection & Alerting Results

| Post-Attack Overview & MITRE ATT&CK | Threat Log & Severity Breakdown |
|---|---|
| ![Hyperion Dashboard Alerts Top](docs/screenshots/dashboard_alerts_top.png) | ![Hyperion Dashboard Alerts Bottom](docs/screenshots/dashboard_alerts_bottom.png) |

- **Summary:** `494` events, `2` threats, `1` high-severity alert, and `1` suspicious IP (`127.0.0.1`).
- **Triggered Rules:** `WEB_404_SCAN` (`T1046`, score `5.5`, `HIGH` — `459` HTTP 404 responses in 10 minutes) and `BRUTE_FORCE` (`T1110`, score `4.5`, `MODERATE` — `6` failed login attempts in 10 minutes).

### 4. Capture Suites

Additional verification captures exported from the Hyperion Veloce live test runs.

#### Multi-Vector Capture Set

| Case | Preview |
|---|---|
| Brute Force Wave | ![01 Brute Force Wave](docs/screenshots/scenarios/01-brute-force-wave.png) |
| Web Recon | ![02 Web Recon](docs/screenshots/scenarios/02-web-recon.png) |
| Mixed Attack | ![03 Mixed Attack](docs/screenshots/scenarios/03-mixed-attack.png) |
| API Abuse | ![04 API Abuse](docs/screenshots/scenarios/04-api-abuse.png) |
| Insider Anomaly | ![05 Insider Anomaly](docs/screenshots/scenarios/05-insider-anomaly.png) |
| Low-Risk Baseline | ![06 Low-Risk Baseline](docs/screenshots/scenarios/06-low-risk-baseline.png) |
| Critical Spike | ![07 Critical Spike](docs/screenshots/scenarios/07-critical-spike.png) |

#### Randomized Attack Runs

| Capture Run | Preview |
|---|---|
| Authentication Heavy | ![01 Authentication Heavy](docs/screenshots/simulations/01-authentication-heavy.png) |
| Web Recon Heavy | ![02 Web Recon Heavy](docs/screenshots/simulations/02-web-recon-heavy.png) |
| Endpoint Anomaly | ![03 Endpoint Anomaly](docs/screenshots/simulations/03-endpoint-anomaly.png) |
| Network Anomaly | ![04 Network Anomaly](docs/screenshots/simulations/04-network-anomaly.png) |
| Mixed Attack | ![05 Mixed Attack](docs/screenshots/simulations/05-mixed-attack.png) |
| Critical Surge | ![06 Critical Surge](docs/screenshots/simulations/06-critical-surge.png) |
---
## 12. Development Roadmap

The following items represent potential future development, not claims of completed functionality.

| Area | Planned Enhancement |
|---|---|
| Log Ingestion | Expand log source integrations |
| Detection Engineering | Add more configurable detection rules |
| Threat Intelligence | Integrate external threat intelligence feeds |
| Dashboard | Improve visual analytics and filtering |
| Alert Management | Add investigation and acknowledgement workflows |
| Authentication | Introduce role-based access control |
| Database | Evaluate scalable database options |
| Deployment | Add containerized deployment support |
| Testing | Expand automated and integration testing |
---
## 13. Security Considerations

Hyperion Veloce is an academic and development-oriented Mini-SIEM project.

Before using it in a production environment:

- Implement authentication and authorization.
- Restrict API access and configure appropriate CORS origins.
- Protect administrative endpoints, particularly the database reset endpoint.
- Validate uploaded files and apply upload size limits.
- Protect sensitive logs and stored security information.
- Avoid exposing the development server directly to the public internet.
- Review logging, retention, and access-control policies.

Use only authorized systems and logs for testing and security monitoring.
---
## 14. Project Team & Credits

**Developed as a collaborative B.Tech Computer Science and Engineering project with Cyber Security specialization.**

| Team Member | Role | Responsibility |
|---|---|---|
| Vikash Kumar Jha | SIEM Integration & Security Operations Engineer | System integration, detection validation, security testing, quality assurance and deployment coordination. |
| Abhay Kumar | Backend Engineering | Backend structure, application architecture and database integration, API route design, and service-layer implementation. |
| Bhanu Pratap | Frontend Engineering | Dashboard interface, frontend components and visualization. |
| Aditya Srivastava | Threat Intelligence & Detection Engineering | Threat identification, detection logic, attack classification and risk assessment. |
| Shivani Kashyap | Security Log Analysis & Data Engineering | Real-time log forwarding, Log ingestion, parsing, normalization, event extraction and data preprocessing. |

### Project Leadership & Integration

**Vikash Kumar Jha** — SIEM Integration & Security Operations

Responsible for coordinating system-level integration, validating detection workflows, evaluating the overall system, and maintaining consistency across project components.
---
## 15. Acknowledgement

Hyperion Veloce represents the collaborative effort of its development team, combining cybersecurity concepts, backend engineering, frontend development, log analysis, and security operations.

The project is intended to provide practical exposure to SIEM architecture, security event management, threat detection, and SOC-oriented workflows.

**Credit belongs to the entire Hyperion Veloce development team.**
---
## 16. Repository

**GitHub:**  
https://github.com/vikashkumarjha-in/mini-siem

**Project:** Hyperion Veloce – Mini-SIEM

**Category:** Cybersecurity | Security Information and Event Management

**Academic Domain:** B.Tech CSE – Cyber Security

---

<p align="center">
  <strong>HYPERION VELOCE</strong>
  <br/>
  <em>Collect. Analyze. Detect. Assess.</em>
  <br/><br/>
  Built with a focus on practical cybersecurity engineering.
</p>
