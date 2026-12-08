from datetime import datetime


# 00:00 - 05:59
SUSPICIOUS_START_HOUR = 0
SUSPICIOUS_END_HOUR = 5


def parse_time(value):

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


def detect_off_hours(events):
    """
    Detect successful logins occurring
    during suspicious hours.
    """

    detections = []

    for event in events:

        status = str(
            event.get("status") or event.get("result") or ""
        ).lower()

        # Only successful logins
        if status not in (
            "success",
            "successful",
            "login_success",
            "authentication_success"
        ):
            continue

        event_time = parse_time(
            event.get("event_time") or event.get("timestamp")
        )

        if not event_time:
            continue

        hour = event_time.hour

        if (
            SUSPICIOUS_START_HOUR
            <= hour
            <= SUSPICIOUS_END_HOUR
        ):

            detections.append({
                "rule_name": "OFF_HOURS_LOGIN",
                "ip": event.get("ip") or event.get("source_ip"),
                "username": event.get("username"),
                "event_count": 1,
                "first_event": (
                    event_time.strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                ),
                "evidence": (
                    f"Successful login at "
                    f"{event_time.strftime('%H:%M:%S')} "
                    f"during suspicious hours"
                )
            })

    return detections