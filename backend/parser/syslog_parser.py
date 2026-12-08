import re
from pathlib import Path


RFC3164_PATTERN = re.compile(
    r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'
    r'\s+(?P<host>\S+)'
    r'\s+(?P<process>\S+?)'
    r'(?:\[(?P<pid>\d+)\])?'
    r':\s*(?P<message>.+)$'
)

RFC5424_PATTERN = re.compile(
    r'^(?P<priority><\d+>)?'
    r'(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)'
    r'\s+(?P<host>\S+)'
    r'\s+(?P<app_name>\S+)'
    r'\s+(?P<procid>\S+)'
    r'\s+(?P<msgid>\S+)'
    r'\s+(?P<structured_data>[^ ]*)'
    r'\s+(?P<message>.*)$'
)

GENERIC_SYSLOG_PATTERN = re.compile(
    r'^(?P<timestamp>\S+\s+\S+)'
    r'\s+(?P<host>\S+)'
    r'\s+(?P<message>.+)$'
)


IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
USER_PATTERN = re.compile(r'(?:user|username|account|login|failed for)\s*[:=]\s*(\S+)', re.IGNORECASE)
FAIL_KEYWORDS = ["failed", "failure", "denied", "rejected", "invalid", "error", "unauthorized", "refused"]
SUCCESS_KEYWORDS = ["accepted", "success", "allowed", "authorized", "granted", "logged in"]


def parse_syslog_line(line: str):
    line = line.strip()
    if not line:
        return None

    for pattern in [RFC5424_PATTERN, RFC3164_PATTERN, GENERIC_SYSLOG_PATTERN]:
        match = pattern.match(line)
        if match:
            event = match.groupdict()
            message = event.get("message", "")
            event["raw_log"] = line

            ips = IP_PATTERN.findall(message)
            if ips:
                event["source_ip"] = ips[0]

            user_match = USER_PATTERN.search(message)
            if user_match:
                event["username"] = user_match.group(1)

            msg_lower = message.lower()
            if any(kw in msg_lower for kw in FAIL_KEYWORDS):
                event["result"] = "failure"
                event["action"] = "login_failed" if "login" in msg_lower or "auth" in msg_lower else "security_failure"
            elif any(kw in msg_lower for kw in SUCCESS_KEYWORDS):
                event["result"] = "success"
                event["action"] = "login_success" if "login" in msg_lower or "auth" in msg_lower else "security_success"
            else:
                event["result"] = "info"
                event["action"] = "log_entry"

            event["source"] = "syslog"
            event["event_type"] = "syslog"
            return event

    return None


def parse_syslog_file(file_path: str):
    events = []
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    with path.open("r", encoding="utf-8", errors="ignore") as log_file:
        for line in log_file:
            event = parse_syslog_line(line)
            if event:
                events.append(event)
    return events


if __name__ == "__main__":
    log_file = Path(__file__).resolve().parents[2] / "sample_logs" / "syslog" / "syslog.log"
    events = parse_syslog_file(log_file)
    print(f"Events parsed: {len(events)}")
    for event in events[:5]:
        print(event)