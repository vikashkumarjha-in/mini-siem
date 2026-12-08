import re
from pathlib import Path


ZOOKEEPER_PATTERN = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d{3})'
    r'\s*-\s*(?P<level>\w+)'
    r'\s+\[(?P<thread>.+?)\]'
    r'\s*-\s*(?P<message>.+)$'
)

ZOOKEEPER_ALT_PATTERN = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z?)'
    r'\s+(?P<level>\w+)'
    r'\s+(?P<logger>\S+)'
    r'\s*-\s*(?P<message>.+)$'
)


CONNECTION_KEYWORDS = ["connection", "connect", "disconnect", "session", "client"]
LEADER_ELECTION_KEYWORDS = ["election", "leader", "quorum", "vote", "notification", "looking", "following", "leading"]
ERROR_KEYWORDS = ["error", "exception", "failed", "timeout", "broken", "interrupt", "unexpected"]
WARN_KEYWORDS = ["warn", "warning", "slow", "latency", "exceeded"]


def parse_zookeeper_line(line: str):
    line = line.strip()
    if not line:
        return None

    for pattern in [ZOOKEEPER_PATTERN, ZOOKEEPER_ALT_PATTERN]:
        match = pattern.match(line)
        if match:
            event = match.groupdict()
            message = event.get("message", "")
            level = event.get("level", "INFO").upper()
            event["raw_log"] = line

            msg_lower = message.lower()

            if any(kw in msg_lower for kw in LEADER_ELECTION_KEYWORDS):
                event["event_type"] = "leader_election"
                event["action"] = "leader_election_event"
            elif any(kw in msg_lower for kw in CONNECTION_KEYWORDS):
                event["event_type"] = "connection"
                event["action"] = "connection_event"
            elif any(kw in msg_lower for kw in ERROR_KEYWORDS):
                event["event_type"] = "error"
                event["action"] = "error_event"
            elif any(kw in msg_lower for kw in WARN_KEYWORDS):
                event["event_type"] = "warning"
                event["action"] = "warning_event"
            else:
                event["event_type"] = "zookeeper"
                event["action"] = "info_event"

            if level in ("ERROR", "FATAL"):
                event["result"] = "failure"
            elif level == "WARN":
                event["result"] = "warning"
            else:
                event["result"] = "success"

            ip_match = re.search(r'/(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):', message)
            if ip_match:
                event["source_ip"] = ip_match.group("ip")

            event["source"] = "zookeeper"
            return event

    return None


def parse_zookeeper_file(file_path: str):
    events = []
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    with path.open("r", encoding="utf-8", errors="ignore") as log_file:
        for line in log_file:
            event = parse_zookeeper_line(line)
            if event:
                events.append(event)
    return events


if __name__ == "__main__":
    log_file = Path(__file__).resolve().parents[2] / "sample_logs" / "zookeeper" / "zookeeper.log"
    events = parse_zookeeper_file(log_file)
    print(f"Events parsed: {len(events)}")
    for event in events[:5]:
        print(event)