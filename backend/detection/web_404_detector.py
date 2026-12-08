from collections import defaultdict
from datetime import datetime, timedelta

WEB_404_THRESHOLD = 5
TIME_WINDOW_MINUTES = 10


def parse_time(value):
    if isinstance(value, datetime):
        return value
    if not value:
        return None

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%d/%b/%Y:%H:%M:%S %z",
        "%b %d %H:%M:%S",
    ]
    for fmt in formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def detect_404_scan(events):
    """
    Detect repeated HTTP 404 responses from the same IP within a time window.
    """
    not_found_by_ip = defaultdict(list)

    for event in events:
        # Support both 'status' and 'http_status' fields
        raw_status = event.get("status") or event.get("http_status")
        try:
            status_code = int(raw_status)
        except (ValueError, TypeError):
            continue

        if status_code != 404:
            continue

        # Support both 'source_ip' and 'ip' fields
        ip = event.get("source_ip") or event.get("ip")
        if not ip:
            continue

        # Support both 'timestamp' and 'event_time' fields
        time_val = event.get("timestamp") or event.get("event_time")
        event_time = parse_time(time_val)
        if not event_time:
            continue

        not_found_by_ip[ip].append(event)

    detections = []

    for ip, ip_events in not_found_by_ip.items():
        ip_events.sort(key=lambda x: parse_time(x.get("timestamp") or x.get("event_time")))

        for index in range(len(ip_events)):
            start_time = parse_time(ip_events[index].get("timestamp") or ip_events[index].get("event_time"))
            if not start_time:
                continue

            end_time = start_time + timedelta(minutes=TIME_WINDOW_MINUTES)
            window_events = []

            for event in ip_events[index:]:
                ev_time = parse_time(event.get("timestamp") or event.get("event_time"))
                if ev_time and ev_time <= end_time:
                    window_events.append(event)
                else:
                    break

            if len(window_events) >= WEB_404_THRESHOLD:
                paths = list({
                    (event.get("url") or event.get("path"))
                    for event in window_events
                    if (event.get("url") or event.get("path"))
                })

                detections.append({
                    "rule_name": "WEB_404_SCAN",
                    "ip": ip,
                    "source_ip": ip,
                    "event_count": len(window_events),
                    "paths": paths,
                    "first_event": start_time.strftime("%Y-%m-%d %H:%M:%S"),
                    "evidence": f"{len(window_events)} HTTP 404 responses from {ip} within {TIME_WINDOW_MINUTES} minutes"
                })
                break

    return detections