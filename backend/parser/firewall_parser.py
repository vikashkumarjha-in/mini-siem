import re
from pathlib import Path

# Matches standard iptables log format in kern.log / syslog
# Example: May 12 10:21:01 server kernel: [12345.678] IPTables-Dropped: IN=eth0 OUT= SRC=192.168.1.50 DST=10.0.0.1 PROTO=TCP SPT=44122 DPT=80 SYN
IPTABLES_PATTERN = re.compile(
    r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'
    r'\s+(?P<host>\S+)'
    r'\s+(?P<process>kernel|iptables\S*):'
    r'.*?SRC=(?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    r'.*?DST=(?P<dest_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    r'(?:.*?PROTO=(?P<proto>\w+))?'
    r'(?:.*?SPT=(?P<spt>\d+))?'
    r'(?:.*?DPT=(?P<dpt>\d+))?'
    r'(?:.*?\s(?P<flags>SYN|ACK|FIN|RST|PSH|URG))?'
)

def parse_firewall_line(line: str):
    line = line.strip()
    if not line:
        return None

    match = IPTABLES_PATTERN.search(line)
    if match:
        event = match.groupdict()
        proto = (event.get("proto") or "UNKNOWN").upper()
        flags = (event.get("flags") or "").upper()
        
        event["source"] = "network_firewall"
        event["event_type"] = "network_packet"
        event["action"] = "packet_filter"
        event["result"] = "blocked" if "DROP" in line or "REJECT" in line else "logged"
        event["proto"] = proto
        event["flags"] = flags
        event["raw_log"] = line
        return event

    return None


def parse_firewall_file(file_path: str):
    events = []
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    with path.open("r", encoding="utf-8", errors="ignore") as log_file:
        for line in log_file:
            event = parse_firewall_line(line)
            if event:
                events.append(event)
    return events
