import re
from pathlib import Path


IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
USER_PATTERN = re.compile(
    r'(?:user|username|account|login|for|from)\s*[:=]\s*(\S+)',
    re.IGNORECASE
)
TIMESTAMP_PATTERN = re.compile(
    r'(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)'
    r'|(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'
)
FAIL_KEYWORDS = [
    "failed", "failure", "denied", "rejected", "invalid", "error",
    "unauthorized", "refused", "critical", "fatal", "exception",
    "traceback", "panic", "segfault", "aborted"
]
SUCCESS_KEYWORDS = [
    "accepted", "success", "allowed", "authorized", "granted",
    "logged in", "established", "connected"
]
WARN_KEYWORDS = [
    "warn", "warning", "slow", "latency", "exceeded", "retry",
    "timeout", "degraded"
]


def _safe_get_match(pattern, text, group=1):
    try:
        match = pattern.search(text)
        if match:
            return match.group(group)
    except Exception:
        pass
    return None


def parse_generic_line(line: str):
    try:
        line = line.strip()
    except Exception:
        line = ""

    if line is None or not line:
        return None

    try:
        timestamp = _safe_get_match(TIMESTAMP_PATTERN, line)
    except Exception:
        timestamp = None

    try:
        source_ip = _safe_get_match(IP_PATTERN, line)
    except Exception:
        source_ip = None

    try:
        username = _safe_get_match(USER_PATTERN, line)
    except Exception:
        username = None

    message = line

    try:
        msg_lower = message.lower()
    except Exception:
        msg_lower = ""

    try:
        if any(kw in msg_lower for kw in FAIL_KEYWORDS):
            result = "failure"
            action = "security_failure"
        elif any(kw in msg_lower for kw in SUCCESS_KEYWORDS):
            result = "success"
            action = "security_success"
        elif any(kw in msg_lower for kw in WARN_KEYWORDS):
            result = "warning"
            action = "warning_event"
        else:
            result = "info"
            action = "log_entry"
    except Exception:
        result = "info"
        action = "log_entry"

    event = {
        "timestamp": timestamp,
        "host": None,
        "username": username,
        "source_ip": source_ip,
        "source": "generic",
        "event_type": "generic_log",
        "action": action,
        "result": result,
        "raw_log": line
    }
    return event


def parse_generic_file(file_path: str):
    events = []
    path = Path(file_path)

    try:
        if not path.exists():
            return events
    except Exception:
        return events

    try:
        with path.open("r", encoding="utf-8", errors="ignore") as log_file:
            for line in log_file:
                try:
                    event = parse_generic_line(line)
                except Exception:
                    event = None
                if event:
                    events.append(event)
    except Exception:
        pass

    return events


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        log_file = Path(sys.argv[1])
    else:
        log_file = Path(__file__).resolve().parents[2] / "sample_logs" / "linux" / "auth.log"

    events = parse_generic_file(log_file)
    print(f"Events parsed: {len(events)}")
    for event in events[:5]:
        print(event)
