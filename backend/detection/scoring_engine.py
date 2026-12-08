# ============================================================
# RISK SCORING ENGINE
# ============================================================


# -----------------------------------------
# Individual detection scores
# -----------------------------------------

BRUTE_FORCE_SCORE = 40

WEB_404_SCORE = 30

OFF_HOURS_SCORE = 20

USERNAME_ATTACK_SCORE = 25

CORRELATION_BONUS = 15


# -----------------------------------------
# Severity thresholds
# -----------------------------------------

LOW_MAX = 39

MEDIUM_MAX = 69

HIGH_MIN = 70


def calculate_score(
    detections,
    correlated=False
):
    """
    Calculate total risk score.

    detections:
        list of detection dictionaries
    """

    score = 0

    rule_scores = {

        "BRUTE_FORCE":
            BRUTE_FORCE_SCORE,

        "WEB_404_SCAN":
            WEB_404_SCORE,

        "OFF_HOURS_LOGIN":
            OFF_HOURS_SCORE,

        "USERNAME_ATTACK":
            USERNAME_ATTACK_SCORE
    }

    # -----------------------------------------
    # Add scores
    # -----------------------------------------

    detected_rules = set()

    for detection in detections:

        rule_name = detection.get(
            "rule_name"
        )

        if rule_name in rule_scores:

            detected_rules.add(rule_name)

    for rule_name in detected_rules:

        score += rule_scores[rule_name]

    # -----------------------------------------
    # Correlation bonus
    # -----------------------------------------

    if correlated:

        score += CORRELATION_BONUS

    # -----------------------------------------
    # Maximum = 100
    # -----------------------------------------

    score = min(score, 100)

    return score


def classify_severity(score):
    """
    Convert risk score into severity.
    """

    if score >= HIGH_MIN:

        return "HIGH"

    if score >= 40:

        return "MEDIUM"

    return "LOW"