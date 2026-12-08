from collections import defaultdict
from datetime import datetime, timedelta


class CorrelationEngine:
    """
    Hyperion Veloce correlation engine for multi-source security events
    (Apache, SSH, Firewall, SYN Flood, ICMP/Ping).
    """

    def __init__(
        self,
        failed_login_threshold=5,
        multi_account_threshold=3,
        web_404_threshold=5,
        syn_flood_threshold=50,
        time_window_minutes=10
    ):
        self.failed_login_threshold = failed_login_threshold
        self.multi_account_threshold = multi_account_threshold
        self.web_404_threshold = web_404_threshold
        self.syn_flood_threshold = syn_flood_threshold
        self.time_window_minutes = time_window_minutes

    def detect_repeated_failed_logins(self, events):
        """Detects repeated authentication failures (Brute Force)."""
        failed_attempts = defaultdict(list)
        for event in events:
            # Skip non-authentication events (e.g., web 404s)
            if event.get("source") == "web_access" or event.get("event_type") == "http_request":
                continue

            status = str(event.get("status") or event.get("result") or "").lower()
            action = str(event.get("action", "")).lower()
            
            is_failure = any(term in status or term in action for term in [
                "failed", "failure", "fail", "login_failed", "authentication_failed"
            ])
            if not is_failure:
                continue

            source_ip = event.get("source_ip") or event.get("ip")
            if not source_ip:
                continue
            failed_attempts[source_ip].append(event)

        alerts = []
        for source_ip, attempts in failed_attempts.items():
            if len(attempts) >= self.failed_login_threshold:
                usernames = sorted(set(e.get("username") for e in attempts if e.get("username")))
                alerts.append({
                    "rule_id": "HV-AUTH-001",
                    "rule_name": "BRUTE_FORCE",
                    "severity": "HIGH",
                    "source_ip": source_ip,
                    "ip": source_ip,
                    "event_count": len(attempts),
                    "username": usernames[0] if len(usernames) == 1 else None,
                    "description": f"{len(attempts)} failed login attempts detected from {source_ip}.",
                    "evidence": attempts
                })
        return alerts

    def detect_syn_flood(self, events):
        """Detects TCP SYN flood or port scanning activity from firewall/kernel logs."""
        syn_counts = defaultdict(int)
        for event in events:
            proto = str(event.get("proto", "")).upper()
            flags = str(event.get("flags", "")).upper()
            if proto == "TCP" and "SYN" in flags:
                source_ip = event.get("source_ip") or event.get("ip")
                if source_ip:
                    syn_counts[source_ip] += 1

        alerts = []
        for source_ip, count in syn_counts.items():
            if count >= self.syn_flood_threshold:
                alerts.append({
                    "rule_id": "HV-NET-001",
                    "rule_name": "SYN_FLOOD_OR_SCAN",
                    "severity": "CRITICAL",
                    "source_ip": source_ip,
                    "ip": source_ip,
                    "event_count": count,
                    "description": f"High volume of TCP SYN packets ({count}) detected from {source_ip}.",
                    "evidence": f"SYN packet count: {count}"
                })
        return alerts

    def correlate_detections(self, detections):
        """
        Correlates multiple detection rules triggered by the same IP
        to flag advanced multi-vector attacks.
        """
        ip_detections = defaultdict(list)
        for det in detections:
            ip = det.get("source_ip") or det.get("ip")
            if ip:
                ip_detections[ip].append(det)

        correlated_results = []
        for ip, dets in ip_detections.items():
            if len(dets) > 1:
                rule_names = [d.get("rule_name") for d in dets]
                primary = dets[0].copy()
                primary["correlated"] = True
                primary["correlated_rules"] = rule_names
                primary["rule_name"] = "ADVANCED_MULTI_VECTOR_ATTACK"
                primary["severity"] = "CRITICAL"
                primary["description"] = f"Multiple attack vectors correlated from IP {ip}: {', '.join(rule_names)}"
                correlated_results.append(primary)
            else:
                det = dets[0].copy()
                det["correlated"] = False
                det["correlated_rules"] = [det.get("rule_name")]
                correlated_results.append(det)

        return correlated_results

    def analyze(self, events):
        """Execute all correlation rules and cross-correlate findings."""
        detections = []
        detections.extend(self.detect_repeated_failed_logins(events))
        detections.extend(self.detect_syn_flood(events))
        
        # Apply cross-rule correlation
        return self.correlate_detections(detections)
