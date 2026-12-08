import re
from pathlib import Path


WINDOWS_SECURITY_PATTERN = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})'
    r'\s+(?P<log_name>\S+)'
    r'\s+(?P<event_id>\d+)'
    r'\s+(?P<source>\S+)'
    r'\s+(?P<level>\w+)'
    r'\s+(?P<category>\w+)'
    r'\s+(?P<message>.+)$'
)

WINDOWS_EVTX_PATTERN = re.compile(
    r'(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2})'
    r'.*?(?:EventID[:\s]+)(?P<event_id>\d+)'
    r'.*?(?:Source[:\s]+)(?P<source>\w+)'
    r'.*?(?:Level[:\s]+)(?P<level>\w+)'
    r'.*?(?:Message[:\s]+)(?P<message>.+)'
)


FAILED_LOGON_IDS = {"4625", "4771", "4776", "529", "530", "531", "532", "533", "534", "535", "537", "539"}
SUCCESS_LOGON_IDS = {"4624", "4770", "528", "540"}
ACCOUNT_LOCKOUT_IDS = {"4740"}
PRIVILEGE_USE_IDS = {"4672", "4673", "4674"}


def parse_windows_line(line: str):
    line = line.strip()
    if not line:
        return None

    for pattern in [WINDOWS_SECURITY_PATTERN, WINDOWS_EVTX_PATTERN]:
        match = pattern.match(line)
        if match:
            event = match.groupdict()
            event_id = event.get("event_id", "")
            source = event.get("source", "")
            message = event.get("message", "")

            if event_id in FAILED_LOGON_IDS:
                event["event_type"] = "authentication"
                event["action"] = "logon_failure"
                event["result"] = "failure"
            elif event_id in SUCCESS_LOGON_IDS:
                event["event_type"] = "authentication"
                event["action"] = "logon_success"
                event["result"] = "success"
            elif event_id in ACCOUNT_LOCKOUT_IDS:
                event["event_type"] = "authentication"
                event["action"] = "account_lockout"
                event["result"] = "failure"
            elif event_id in PRIVILEGE_USE_IDS:
                event["event_type"] = "privilege_use"
                event["action"] = "privilege_escalation"
                event["result"] = "warning"
            else:
                event["event_type"] = "security"
                event["action"] = "security_event"
                event["result"] = "info"

            ip_match = re.search(r'(?:from|Source Network Address|IpAddress|Client Address)\s*:?\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', message)
            if ip_match:
                event["source_ip"] = ip_match.group(1)

            user_match = re.search(r'(?:Account Name|Target User Name|User|TargetUserName)\s*:?\s*(\S+)', message)
            if user_match:
                event["username"] = user_match.group(1)

            event["source"] = "windows_security"
            event["raw_log"] = line
            return event

    return None


def parse_windows_file(file_path: str):
    events = []
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    with path.open("r", encoding="utf-8", errors="ignore") as log_file:
        for line in log_file:
            event = parse_windows_line(line)
            if event:
                events.append(event)
    return events


if __name__ == "__main__":
    log_file = Path(__file__).resolve().parents[2] / "sample_logs" / "windows" / "security.log"
    events = parse_windows_file(log_file)
    print(f"Events parsed: {len(events)}")
    for event in events[:5]:
        print(event)