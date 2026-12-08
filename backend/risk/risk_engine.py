class RiskEngine:
    """
    Hyperion Veloce risk scoring engine.

    Produces a transparent risk score from 0.0 to 10.0.

    The score is based on documented evidence factors rather
    than a single hard-coded severity value.
    """

    def calculate_score(self, alert, all_events):
        score = 0.0
        factors = []

        failed_attempts = alert.get("event_count", alert.get("failed_attempts", 0))
        source_ip = alert.get("source_ip")
        targeted_users = alert.get("targeted_usernames", [])

        # ---------------------------------------------------------
        # Factor 1: Correlation confidence
        # ---------------------------------------------------------

        score += 2.0

        factors.append({
            "factor": "Confirmed correlation rule",
            "points": 2.0,
            "reason": (
                "A defined Hyperion Veloce correlation rule "
                "detected repeated authentication failures."
            )
        })

        # ---------------------------------------------------------
        # Factor 2: Number of failed login attempts
        # ---------------------------------------------------------

        if failed_attempts >= 10:
            points = 2.5
        elif failed_attempts >= 8:
            points = 2.0
        elif failed_attempts >= 5:
            points = 1.5
        else:
            points = 0.5

        score += points

        factors.append({
            "factor": "Failed login volume",
            "points": points,
            "reason": (
                f"{failed_attempts} failed authentication "
                "attempts were observed."
            )
        })

        # ---------------------------------------------------------
        # Factor 3: Multiple usernames targeted
        # ---------------------------------------------------------

        username_count = len(targeted_users)

        if username_count >= 4:
            points = 1.5
        elif username_count >= 2:
            points = 1.0
        else:
            points = 0.0

        score += points

        if points > 0:
            factors.append({
                "factor": "Multiple accounts targeted",
                "points": points,
                "reason": (
                    f"The source targeted {username_count} "
                    "different usernames."
                )
            })

        # ---------------------------------------------------------
        # Factor 4: Same source IP repeatedly involved
        # ---------------------------------------------------------

        source_events = [
            event
            for event in all_events
            if event.get("source_ip") == source_ip
        ]

        if len(source_events) >= 8:
            points = 1.0
        elif len(source_events) >= 5:
            points = 0.5
        else:
            points = 0.0

        score += points

        if points > 0:
            factors.append({
                "factor": "Source IP activity concentration",
                "points": points,
                "reason": (
                    f"{len(source_events)} authentication events "
                    f"were associated with {source_ip}."
                )
            })

        # ---------------------------------------------------------
        # Factor 5: Successful login after failed attempts
        # ---------------------------------------------------------

        source_events_sorted = sorted(
            source_events,
            key=lambda event: event.get("timestamp", "")
        )

        failed_seen = False
        success_after_failure = False

        for event in source_events_sorted:

            if event.get("action") == "login_failed":
                failed_seen = True

            elif (
                event.get("action") == "login_success"
                and failed_seen
            ):
                success_after_failure = True
                break

        if success_after_failure:
            points = 2.0
            score += points

            factors.append({
                "factor": "Successful login after failures",
                "points": points,
                "reason": (
                    "A successful authentication occurred after "
                    "previous failed authentication attempts "
                    "from the same source."
                )
            })

        # ---------------------------------------------------------
        # Normalize to 0–10
        # ---------------------------------------------------------

        score = min(score, 10.0)

        score = round(score, 1)

        # ---------------------------------------------------------
        # Risk band
        # ---------------------------------------------------------

        if score < 3.0:
            risk_level = "Low"
        elif score < 5.0:
            risk_level = "Moderate"
        elif score < 7.0:
            risk_level = "High"
        else:
            risk_level = "Critical"

        return {
            "risk_score": score,
            "risk_level": risk_level,
            "factors": factors
        }