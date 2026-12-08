import re
from pathlib import Path


FAILED_LOGIN_PATTERN = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)"
    r"\s+(?P<host>\S+)"
    r"\s+sshd(?:-session)?\[\d+\]:\s+"
    r"Failed password for "
    r"(?:invalid user )?"
    r"(?P<username>\S+)"
    r"\s+from\s+"
    r"(?P<source_ip>\d+\.\d+\.\d+\.\d+)"
)

SUCCESSFUL_LOGIN_PATTERN = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)"
    r"\s+(?P<host>\S+)"
    r"\s+sshd(?:-session)?\[\d+\]:\s+"
    r"Accepted password for "
    r"(?P<username>\S+)"
    r"\s+from\s+"
    r"(?P<source_ip>\d+\.\d+\.\d+\.\d+)"
)


def parse_auth_line(line: str):
    line = line.strip()

    if not line:
        return None

    match = FAILED_LOGIN_PATTERN.search(line)

    if match:
        event = match.groupdict()
        event["source"] = "linux_auth"
        event["event_type"] = "authentication"
        event["action"] = "login_failed"
        event["result"] = "failure"
        event["raw_log"] = line
        return event

    match = SUCCESSFUL_LOGIN_PATTERN.search(line)

    if match:
        event = match.groupdict()
        event["source"] = "linux_auth"
        event["event_type"] = "authentication"
        event["action"] = "login_success"
        event["result"] = "success"
        event["raw_log"] = line
        return event

    return None


def parse_auth_file(file_path: str):
    events = []

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    with path.open("r", encoding="utf-8") as log_file:
        for line in log_file:
            event = parse_auth_line(line)

            if event:
                events.append(event)

    return events


if __name__ == "__main__":
    log_file = Path(__file__).resolve().parents[2] / "sample_logs" / "linux" / "auth.log"

    events = parse_auth_file(log_file)

    print("=" * 60)
    print("HYPERION VELOCE - LINUX AUTH LOG PARSER")
    print("=" * 60)

    print(f"\nEvents parsed: {len(events)}\n")

    for number, event in enumerate(events, start=1):
        print(f"Event #{number}")
        print(f"  Timestamp : {event['timestamp']}")
        print(f"  Host      : {event['host']}")
        print(f"  Username  : {event['username']}")
        print(f"  Source IP : {event['source_ip']}")
        print(f"  Action    : {event['action']}")
        print(f"  Result    : {event['result']}")
        print("-" * 60)