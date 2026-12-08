from .auth_parser import parse_auth_file, parse_auth_line
from .apache_parser import parse_apache_file, parse_apache_line
from .windows_parser import parse_windows_file, parse_windows_line
from .syslog_parser import parse_syslog_file, parse_syslog_line
from .zookeeper_parser import parse_zookeeper_file, parse_zookeeper_line
from .generic_parser import parse_generic_file, parse_generic_line

PARSERS = {
    "linux_auth": {
        "name": "Linux SSH Auth Log",
        "extensions": [".log", ".txt"],
        "parse_file": parse_auth_file,
        "parse_line": parse_auth_line,
        "sample_pattern": "Aug 17 10:21:01 server sshd[2101]: Failed password for admin from 192.168.1.50",
    },
    "apache_access": {
        "name": "Apache/Nginx Access Log",
        "extensions": [".log", ".txt", ".access"],
        "parse_file": parse_apache_file,
        "parse_line": parse_apache_line,
        "sample_pattern": '192.168.1.1 - - [17/Aug/2024:10:21:01 +0000] "GET / HTTP/1.1" 200 1234',
    },
    "windows_security": {
        "name": "Windows Security Event Log",
        "extensions": [".log", ".txt", ".evtx"],
        "parse_file": parse_windows_file,
        "parse_line": parse_windows_line,
        "sample_pattern": "2024-08-17 10:21:01 Security 4625 Microsoft-Windows-Security-Auditing Failure Audit",
    },
    "syslog": {
        "name": "Generic Syslog (RFC3164/RFC5424)",
        "extensions": [".log", ".txt", ".syslog"],
        "parse_file": parse_syslog_file,
        "parse_line": parse_syslog_line,
        "sample_pattern": "Aug 17 10:21:01 hostname app[123]: User login failed from 192.168.1.50",
    },
    "zookeeper": {
        "name": "Apache Zookeeper Log",
        "extensions": [".log", ".txt"],
        "parse_file": parse_zookeeper_file,
        "parse_line": parse_zookeeper_line,
        "sample_pattern": "2015-07-29 17:41:44,747 - INFO  [QuorumPeer[myid=1]/0:0:0:0:0:0:0:0:2181:FastLeaderElection@774] - Notification time out: 3200",
    },
    "network_firewall": {
        "name": "Network Firewall / Kernel Log",
        "extensions": [".log", ".txt", ".kern"],
        "parse_file": parse_syslog_file,
        "parse_line": parse_syslog_line,
        "sample_pattern": "kernel: [12345.678] Firewall: *TCP_IN Blocked* IN=eth0 OUT= MAC=... SRC=192.168.1.50 DST=10.0.0.1 ...",
    },
    "generic": {
        "name": "Generic / Any Log Format",
        "extensions": [".log", ".txt", "", ".csv", ".json", ".xml", ".out", ".err"],
        "parse_file": parse_generic_file,
        "parse_line": parse_generic_line,
        "sample_pattern": "any log line of any format",
    },
}

def get_parser(parser_id: str):
    return PARSERS.get(parser_id)

def list_parsers():
    return {k: {"name": v["name"], "extensions": v["extensions"], "sample": v["sample_pattern"]} for k, v in PARSERS.items()}

def detect_parser(file_path: str, content_sample: str = None):
    from pathlib import Path
    ext = Path(file_path).suffix.lower()
    candidates = [pid for pid, p in PARSERS.items() if ext in p["extensions"]]
    if not content_sample:
        return "generic"
    if len(candidates) <= 1:
        return candidates[0] if candidates else "generic"

    # Split sample into individual non-empty lines for line-by-line testing
    sample_lines = [
        line for line in content_sample.splitlines() if line.strip()
    ]
    if not sample_lines:
        return "generic"

    # Priority order: more specific parsers first
    priority_order = ["zookeeper", "windows_security", "apache_access", "linux_auth", "syslog", "network_firewall"]
    candidates = sorted(candidates, key=lambda x: priority_order.index(x) if x in priority_order else 999)

    for pid in candidates:
        parser = PARSERS[pid]
        try:
            parse_line = parser["parse_line"]
        except Exception:
            continue
        # A parser matches if it successfully parses at least one sample line
        matched = 0
        for line in sample_lines[:20]:
            try:
                if parse_line(line):
                    matched += 1
            except Exception:
                pass
        if matched > 0:
            return pid
    return candidates[0] if candidates else "generic"