# Hyperion Veloce

Hyperion Veloce is a Python-based security analytics project for parsing Linux authentication logs, detecting suspicious login patterns, and assigning risk scores to potential attacks.

## Features

- Parse Linux SSH authentication logs
- Detect repeated failed login attempts
- Detect multi-account attack patterns from a single source IP
- Score alerts based on risk factors
- Serve results through a lightweight FastAPI dashboard API

## Project structure

- `backend/` - parsing, detection, risk, ingestion, and API code
- `frontend/` - dashboard assets served by the FastAPI app
- `sample_logs/` - sample authentication logs for local testing
- `tests/` - unit tests for parser and correlation logic
- `data/` - SQLite database output for processed events and alerts

## Quick start

1. Create and activate a virtual environment (optional but recommended).
2. Install dependencies:

   ```bash
   python -m pip install -r requirements.txt
   ```

3. Run the test suite:

   ```bash
   python -m pytest
   ```

4. Start the API locally:

   ```bash
   uvicorn backend.api.main:app --reload
   ```

5. Open the dashboard at `http://localhost:8000/dashboard`.

## Sample run

```bash
python backend/api/main.py
```

This processes the sample Linux auth log and prints the generated security alerts.
