from collections import defaultdict
from datetime import datetime, timedelta


# Detection configuration
BRUTE_FORCE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 10


def parse_time(value):
    """
    Convert event_time into datetime.
    """

    if isinstance(value, datetime):
        return value

    if not value:
        return None

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%b %d %H:%M:%S",
    ]

    for fmt in formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue

    return None


def detect_brute_force(events):
    """
    Detect multiple failed login attempts
    from the same IP within a time window.

    Expected event format:

    {
        "event_time": "2026-09-30 10:01:00",
        "ip": "192.168.1.10",
        "username": "admin",
        "status": "failed"
    }
    """

    failed_by_ip = defaultdict(list)

    # -----------------------------------------
    # Group failed logins by IP
    # -----------------------------------------

    for event in events:

        # Skip non-authentication events (e.g., web 404s)
        if event.get("source") == "web_access" or event.get("event_type") == "http_request":
            continue

        status = str(
            event.get("status") or event.get("result") or ""
        ).lower()

        if status not in (
            "failed",
            "failure",
            "fail",
            "login_failed",
            "authentication_failed"
        ):
            continue

        ip = event.get("ip") or event.get("source_ip")

        if not ip:
            continue

        event_time = parse_time(
            event.get("event_time") or event.get("timestamp")
        )

        if not event_time:
            continue

        failed_by_ip[ip].append(event)

    detections = []

    # -----------------------------------------
    # Analyze each IP
    # -----------------------------------------

    for ip, ip_events in failed_by_ip.items():

        ip_events.sort(
            key=lambda x: parse_time(
                x.get("event_time") or x.get("timestamp")
            )
        )

        for index in range(len(ip_events)):

            start_time = parse_time(
                ip_events[index].get("event_time") or ip_events[index].get("timestamp")
            )

            end_time = (
                start_time
                + timedelta(
                    minutes=TIME_WINDOW_MINUTES
                )
            )

            window_events = []

            for event in ip_events[index:]:

                event_time = parse_time(
                    event.get("event_time") or event.get("timestamp")
                )

                if event_time <= end_time:
                    window_events.append(event)
                else:
                    break

            if len(window_events) >= BRUTE_FORCE_THRESHOLD:

                usernames = list({
                    event.get("username")
                    for event in window_events
                    if event.get("username")
                })

                detections.append({
                    "rule_name": "BRUTE_FORCE",
                    "ip": ip,
                    "source_ip": ip,
                    "username": (
                        usernames[0]
                        if len(usernames) == 1
                        else None
                    ),
                    "event_count": len(window_events),
                    "first_event": (
                        start_time.strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                    ),
                    "evidence": (
                        f"{len(window_events)} failed "
                        f"login attempts from {ip} "
                        f"within "
                        f"{TIME_WINDOW_MINUTES} minutes"
                    )
                })

                # One detection per IP
                break

    return detections