
# Hyperion Veloce | Mini-SIEM

### Security Information and Event Management | Log Analysis & Threat Detection Platform

<p align="center">
  <strong>A lightweight SIEM platform for centralized security log ingestion, event analysis, threat detection, correlation, and risk-based alert monitoring.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/SQLite-Database-003B57?logo=sqlite&logoColor=white" />
  <img src="https://img.shields.io/badge/Frontend-HTML%20%7C%20CSS%20%7C%20JavaScript-orange" />
  <img src="https://img.shields.io/badge/Project-Academic%20%7C%20Development-blue" />
</p>

---

## 1. Project Overview

**Hyperion Veloce** is a Mini-SIEM (Security Information and Event Management) platform developed to demonstrate practical security monitoring, centralized log management, event processing, threat detection, and security risk assessment.

The platform collects security logs from supported sources, parses raw log entries into structured events, identifies suspicious activity through rule-based detection and correlation, calculates risk scores, and presents security alerts through a web-based monitoring dashboard.

The project follows a modular architecture that separates log ingestion, parsing, detection, risk assessment, database management, API services, and dashboard presentation.

### Project Objectives

- Centralize security log ingestion from multiple sources.
- Convert raw log entries into structured security events.
- Identify suspicious authentication and network activity.
- Detect repeated failed login attempts and web scanning patterns.
- Correlate security events to identify potential multi-vector activity.
- Calculate transparent risk scores for generated alerts.
- Provide centralized visibility through a security monitoring dashboard.
- Demonstrate practical SIEM architecture and Security Operations Center (SOC) workflows.

---

## 2. Key Features

| Feature | Description |
|---|---|
| Multi-Source Log Processing | Supports multiple security log formats and sources. |
| Log Parsing | Converts raw logs into structured security events. |
| Parser Identification | Supports parser selection and automatic format detection. |
| Event Deduplication | Uses SHA-256 fingerprints to identify duplicate events. |
| Threat Detection | Identifies suspicious authentication and web activity. |
| Event Correlation | Correlates detections associated with the same source IP. |
| Risk Assessment | Calculates risk scores from 0 to 10. |
| Alert Management | Stores and exposes security alerts with severity information. |
| Log Upload | Allows users to upload supported `.log` and `.txt` files. |
| Live Log Forwarding | Provides a Linux log forwarder for SSH authentication and Apache access logs. |
| Security Dashboard | Displays events, alerts, risk statistics, and monitoring information. |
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
    K["SQLite Database"]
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

Uses SQLite to maintain security events, alerts, and alert evidence.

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

### Backend
- Python
- FastAPI
- Uvicorn
- SQLite
- Pydantic

### Frontend
- HTML5
- CSS3
- JavaScript
- Chart.js

### Security Engineering
- Security Log Analysis
- Authentication Monitoring
- Rule-Based Threat Detection
- Event Correlation
- Risk Scoring
- SOC Monitoring Concepts

### Development and Testing
- Git
- GitHub
- Pytest
- Linux / Kali Linux
- Windows Development Environment

---

## 8. Project Directory Structure

```text
mini-siem/
│
├── backend/
│   ├── api/
│   │   └── main.py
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
│   └── test_risk.py
│
├── siem_data/
├── uploaded_logs/
├── data/
│
├── requirements.txt
├── pyproject.toml
├── start.sh
├── run_services.py
├── UFW_SIEM_Setup_Guide.md
├── .gitignore
└── README.md
```

---

## 9. Installation and Setup

### Prerequisites

- Python 3.11 or newer
- Git
- Windows, Linux, or Kali Linux
- pip package manager

### Step 1: Clone the Repository

```bash
git clone https://github.com/vikashkumarjha-in/mini-siem.git
```

```bash
cd mini-siem
```

If the project is stored inside a subdirectory, navigate into the directory containing `backend`, `frontend`, and `requirements.txt`.

### Step 2: Create a Virtual Environment

**Windows:**

```powershell
python -m venv venv
venv\Scripts\activate
```

**Linux / Kali Linux:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install Dependencies

```bash
python -m pip install -r requirements.txt
```

Install the additional HTTP client used by the project:

```bash
python -m pip install requests
```

### Step 4: Start the Backend

```bash
python -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8001
```

### Step 5: Access the Dashboard

Open:

```text
http://127.0.0.1:8001/dashboard
```

API documentation:

```text
http://127.0.0.1:8001/docs
```

Live attack monitor:

```text
http://127.0.0.1:8001/live
```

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
curl http://127.0.0.1:8001/api/health
```

### Example Statistics

```bash
curl http://127.0.0.1:8001/api/stats
```

### Example Log Upload

```bash
curl -X POST http://127.0.0.1:8001/api/logs/upload \
  -F "file=@sample_logs/linux/auth.log"
```

---

## 11. Testing

The repository includes automated tests for detection and risk assessment.

Run the test suite:

```bash
python -m pytest -v
```

Test modules:

- `tests/test_detection.py`
- `tests/test_risk.py`

These tests provide a foundation for validating detection logic and risk calculations during development.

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
| Abhay Kumar | Backend Engineering | Backend structure, application architecture and database integration. |
| Bhanu | Frontend Engineering | Dashboard interface, frontend components and visualization. |
| Aditya | Threat Intelligence & Detection Engineering | Threat identification, detection logic, attack classification and risk assessment. |
| Shivani Kashyap | Security Log Analysis & Data Engineering | Log ingestion, parsing, normalization, event extraction and data preprocessing. |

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
