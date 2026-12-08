from datetime import datetime, timedelta

from detection_engine import run_detection


def create_test_events():

    base = datetime(
        2026,
        9,
        30,
        10,
        0,
        0
    )

    events = []

    # ========================================================
    # BRUTE FORCE
    # ========================================================

    for i in range(5):

        events.append({

            "event_time": (
                base +
                timedelta(minutes=i)
            ).strftime(
                "%Y-%m-%d %H:%M:%S"
            ),

            "source": "SSH",

            "ip": "192.168.1.50",

            "username": "admin",

            "status": "failed",

            "http_status": None,

            "method": None,

            "path": None
        })


    # ========================================================
    # 404 SCAN
    # Same IP as brute-force
    # This should trigger correlation.
    # ========================================================

    paths = [

        "/admin",

        "/login",

        "/wp-admin",

        "/phpmyadmin",

        "/backup",

        "/config"

    ]

    for i, path in enumerate(paths):

        events.append({

            "event_time": (
                base +
                timedelta(
                    minutes=i
                )
            ).strftime(
                "%Y-%m-%d %H:%M:%S"
            ),

            "source": "APACHE",

            "ip": "192.168.1.50",

            "username": None,

            "status": None,

            "http_status": 404,

            "method": "GET",

            "path": path
        })


    # ========================================================
    # OFF-HOURS LOGIN
    # ========================================================

    events.append({

        "event_time":
            "2026-09-30 03:30:00",

        "source":
            "SSH",

        "ip":
            "192.168.1.70",

        "username":
            "administrator",

        "status":
            "success",

        "http_status":
            None,

        "method":
            None,

        "path":
            None
    })


    return events


def main():

    events = create_test_events()

    alerts = run_detection(events)


    print("\n")
    print("=" * 60)
    print("MINI-SIEM DETECTION ENGINE TEST")
    print("=" * 60)


    print(
        f"\nEvents tested: {len(events)}"
    )

    print(
        f"Alerts generated: {len(alerts)}"
    )


    for index, alert in enumerate(
        alerts,
        start=1
    ):

        print("\n" + "-" * 60)

        print(
            f"ALERT #{index}"
        )

        print(
            "Rule:",
            alert["rule_name"]
        )

        print(
            "IP:",
            alert["ip"]
        )

        print(
            "Evidence:",
            alert["evidence"]
        )

        print(
            "Correlated:",
            alert["correlated"]
        )

        print(
            "Rules:",
            alert["correlated_rules"]
        )

        print(
            "Risk Score:",
            alert["score"]
        )

        print(
            "Severity:",
            alert["severity"]
        )


if __name__ == "__main__":

    main()