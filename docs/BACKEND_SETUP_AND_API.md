# Backend Setup & API Documentation

## Hyperion Veloce – Mini SIEM

| Field | Details |

|---|---|

| Project | Hyperion Veloce – Mini SIEM |

| Module | Backend Engineering & Database Integration |

| Contributor | Abhay Kumar |

| Technology | Python, FastAPI, SQLite |

| Repository | [mini-siem](https://github.com/vikashkumarjha-in/mini-siem) |

---

## 1. Overview

The backend is the core processing component of Hyperion Veloce. It provides REST API services, handles security log ingestion, communicates with the database, and supplies processed information to the frontend dashboard.

The backend is developed using Python and FastAPI, with SQLite for database storage.

### Key Responsibilities

- Backend API development and management.

- Security log ingestion and processing.

- Database connectivity and data storage.

- Security event and alert retrieval.

- Dashboard data integration.

- Backend testing and validation.

## 2. Technology Stack

| Technology | Purpose |

|---|---|

| Python 3.11+ | Backend programming |

| FastAPI | REST API development |

| Uvicorn | Application server |

| SQLite | Database management |

| Pydantic | Data validation |

| Pytest | Application testing |

| Requests | HTTP communication |

## 3. Backend Project Structure

```text

hyperion2/
│
├── backend/
│ ├── api/
│ │ └── main.py
│ │
│ ├── database/
│ │ └── db.py
│ │
│ ├── detection/
│ ├── parser/
│ └── ingestion.py
│
├── data/
├── uploaded_logs/
├── sample_logs/
├── frontend/
├── forwarder/
├── tests/
│
├── requirements.txt
├── pyproject.toml
└── README.md

```

## 4. Backend Environment Setup

### Prerequisites

- Python 3.11 or newer

- Git

- pip

- Python virtual environment support

### Step 1: Clone the Repository

```bash

git clone https://github.com/vikashkumarjha-in/mini-siem.git

cd mini-siem

```

If the application is inside the `hyperion2` directory:

```bash

cd hyperion2

```

### Step 2: Create a Virtual Environment

```bash

python3 -m venv venv

```

Activate the environment:

```bash

source venv/bin/activate

```

### Step 3: Install Dependencies

```bash

python -m pip install --upgrade pip

pip install -r requirements.txt

pip install requests

```

### Step 4: Start the Backend Server

Run this command from the directory containing the `backend` folder:

```bash

python -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8001

```

The backend server will run at:

`http://127.0.0.1:8001`

## 5. REST API Documentation

### Base URL

```text

http://127.0.0.1:8001

```

### API Endpoint Reference

| Method | Endpoint | Description |

|---|---|---|

| GET | `/api/health` | Backend health check |

| GET | `/api/stats` | Retrieve system statistics |

| GET | `/api/events` | Retrieve security events |

| GET | `/api/alerts` | Retrieve security alerts |

| GET | `/api/alerts/{alert_id}` | Retrieve a specific alert |

| GET | `/api/top-ips` | Retrieve top IP information |

| GET | `/api/risk-distribution` | Retrieve risk distribution |

| GET | `/api/parsers` | Retrieve available parsers |

| POST | `/api/logs/upload` | Upload security log files |

| GET | `/api/logs/uploads` | Retrieve uploaded log information |

| POST | `/api/reset` | Reset application data |

### 5.1 Health Check

**Endpoint:** `GET /api/health`

Checks whether the backend API is responding.

```bash

curl http://127.0.0.1:8001/api/health

```

### 5.2 System Statistics

**Endpoint:** `GET /api/stats`

Retrieves system statistics for dashboard visualization.

```bash

curl http://127.0.0.1:8001/api/stats

```

### 5.3 Security Events

**Endpoint:** `GET /api/events?limit=100`

Retrieves security events from the application.

The `limit` parameter supports values from 1 to 1000.

```bash

curl "http://127.0.0.1:8001/api/events?limit=100"

```

### 5.4 Security Alerts

**Endpoint:** `GET /api/alerts?limit=100`

Retrieves generated security alerts.

```bash

curl "http://127.0.0.1:8001/api/alerts?limit=100"

```

### 5.5 Retrieve a Specific Alert

**Endpoint:** `GET /api/alerts/{alert_id}`

Retrieves an alert using its unique identifier.

```bash

curl http://127.0.0.1:8001/api/alerts/1

```

### 5.6 Top IP Information

**Endpoint:** `GET /api/top-ips`

Retrieves top IP-related information.

```bash

curl http://127.0.0.1:8001/api/top-ips

```

### 5.7 Risk Distribution

**Endpoint:** `GET /api/risk-distribution`

Retrieves risk distribution data for the dashboard.

```bash

curl http://127.0.0.1:8001/api/risk-distribution

```

### 5.8 Available Parsers

**Endpoint:** `GET /api/parsers`

Retrieves information about available log parsers.

```bash

curl http://127.0.0.1:8001/api/parsers

```

### 5.9 Upload Security Logs

**Endpoint:** `POST /api/logs/upload`

Accepts `.log` and `.txt` files for ingestion and processing.

Example:

```bash

curl -X POST \

http://127.0.0.1:8001/api/logs/upload \

-F "file=@sample_logs/linux/auth.log"

```

An optional `parser_id` form field can be supplied.

### 5.10 Retrieve Uploaded Logs

**Endpoint:** `GET /api/logs/uploads`

Retrieves information about uploaded log files.

```bash

curl http://127.0.0.1:8001/api/logs/uploads

```

### 5.11 Reset Application Data

**Endpoint:** `POST /api/reset`

Resets stored application data.

> **Warning:** This operation is destructive. Use it only when intentionally clearing test data.

## 6. Database Integration

The project uses SQLite for local database storage.

### Database Module

```text

backend/database/db.py

```

### Database Location

```text

data/hyperion_veloce.db

```

### Database Responsibilities

- Database initialization.

- Application data storage.

- Security event retrieval.

- Alert-related data operations.

- Backend database access.

The database is initialized when the backend application starts.

## 7. Backend Testing and Validation

Run the available test suite:

```bash

python -m pytest -v

```

Check API health:

```bash

curl http://127.0.0.1:8001/api/health

```

### Interactive API Documentation

FastAPI provides an interactive API interface at:

**Swagger UI:**

`http://127.0.0.1:8001/docs`

**ReDoc:**

`http://127.0.0.1:8001/redoc`

### Dashboard

`http://127.0.0.1:8001/dashboard/`

## 8. Backend Integration Workflow

The general application workflow is:

```text

Security Log Files
|
v
Log Upload API
|
v
Log Ingestion
|
v
Log Parser
|
v
Event Processing
|
v
Threat Detection
|
v
Database Storage
|
v
REST API Services
|
v
Frontend Dashboard

```

This workflow connects log ingestion, event processing, threat detection, database storage, and dashboard data retrieval.

## 9. Operational and Security Notes

- Run backend commands from the directory containing the `backend` package.

- Activate the virtual environment before starting the application.

- Keep database and uploaded-log directories accessible.

- Use authorized or sample log files for testing.

- Do not expose the development server publicly without suitable security configuration.

- Avoid resetting data that needs to be retained.

- Update dependency documentation when adding new packages.

## 10. Contribution Scope

**Contributor:** Abhay Kumar

**Role:** Backend Engineering & Database Integration

Contribution documentation covers:

1. Backend application structure.

2. REST API documentation.

3. Database integration workflow.

4. Backend environment setup.

5. API testing and validation.

6. Backend and frontend integration documentation.

---

**Project:** Hyperion Veloce – Mini SIEM

**Repository:** https://github.com/vikashkumarjha-in/mini-siem

**Module:** Backend Engineering & Database Integration

````
