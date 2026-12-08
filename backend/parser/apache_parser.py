import re
from pathlib import Path


APACHE_COMBINED_PATTERN = re.compile(
    r'^(?P<source_ip>\S+)'
    r'\s+(?P<ident>\S+)'
    r'\s+(?P<auth>\S+)'
    r'\s+\[(?P<timestamp>[^\]]+)\]'
    r'\s+"(?P<method>\S+)\s+(?P<url>\S+)\s+(?P<protocol>\S+)"'
    r'\s+(?P<status>\d{3})'
    r'\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"'
    r'\s+"(?P<user_agent>[^"]*)")?$'
)

APACHE_COMMON_PATTERN = re.compile(
    r'^(?P<source_ip>\S+)'
    r'\s+(?P<ident>\S+)'
    r'\s+(?P<auth>\S+)'
    r'\s+\[(?P<timestamp>[^\]]+)\]'
    r'\s+"(?P<method>\S+)\s+(?P<url>\S+)\s+(?P<protocol>\S+)"'
    r'\s+(?P<status>\d{3})'
    r'\s+(?P<size>\S+)$'
)

NGINX_PATTERN = re.compile(
    r'^(?P<source_ip>\S+)'
    r'\s+(?P<remote_user>\S+)'
    r'\s+\[(?P<timestamp>[^\]]+)\]'
    r'\s+"(?P<method>\S+)\s+(?P<url>\S+)\s+(?P<protocol>\S+)"'
    r'\s+(?P<status>\d{3})'
    r'\s+(?P<size>\d+)'
    r'\s+"(?P<referer>[^"]*)"'
    r'\s+"(?P<user_agent>[^"]*)"'
)


def parse_apache_line(line: str):
    line = line.strip()
    if not line:
        return None

    for pattern in [APACHE_COMBINED_PATTERN, APACHE_COMMON_PATTERN, NGINX_PATTERN]:
        match = pattern.match(line)
        if match:
            event = match.groupdict()
            event["source"] = "web_access"
            event["event_type"] = "http_request"
            event["action"] = "http_request"
            status_code = event.get("status", "")
            event["result"] = "success" if status_code.startswith("2") else "failure"
            try:
                event["http_status"] = int(status_code)
            except (ValueError, TypeError):
                event["http_status"] = None
            event["raw_log"] = line
            return event

    return None


def parse_apache_file(file_path: str):
    events = []
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    with path.open("r", encoding="utf-8", errors="ignore") as log_file:
        for line in log_file:
            event = parse_apache_line(line)
            if event:
                events.append(event)
    return events


if __name__ == "__main__":
    log_file = Path(__file__).resolve().parents[2] / "sample_logs" / "apache" / "access.log"
    events = parse_apache_file(log_file)
    print(f"Events parsed: {len(events)}")
    for event in events[:5]:
        print(event)