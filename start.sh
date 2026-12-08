#!/bin/bash
# Hyperion-Veloce SIEM - Linux Startup Script
set -e

cd "$(dirname "$0")"

if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

source venv/bin/activate
pip install -q fastapi uvicorn

echo "Starting Hyperion-Veloce on 127.0.0.1:8001..."
python -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8001
