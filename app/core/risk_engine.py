
SEVERITY_POINTS = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1
}


def calculate_risk(findings):

    score = sum(
        SEVERITY_POINTS.get(item["severity"], 0)
        for item in findings
    )

    score = min(score, 100)

    if score >= 20:
        level = "CRITICAL"
    elif score >= 10:
        level = "HIGH"
    elif score >= 5:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "SAFE"

    security_score = 100 - score

    if security_score >= 90:
        grade = "A"
    elif security_score >= 80:
        grade = "B"
    elif security_score >= 70:
        grade = "C"
    elif security_score >= 60:
        grade = "D"
    else:
        grade = "F"

    # Confidence Analytics

    confidence_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for item in findings:

        confidence = item.get("confidence", "LOW").upper()

        if confidence in confidence_counts:
            confidence_counts[confidence] += 1

    recommendations = []

    if any(item["severity"] == "CRITICAL" for item in findings):
        recommendations.append(
            "Review critical findings and rotate exposed credentials."
        )

    if any(item["severity"] == "HIGH" for item in findings):
        recommendations.append(
            "Investigate high-risk findings and remove exposed secrets."
        )

    if any(item["severity"] == "MEDIUM" for item in findings):
        recommendations.append(
            "Review medium-severity findings."
        )

    if any(item["severity"] == "LOW" for item in findings):
        recommendations.append(
            "Review low-severity findings."
        )

    if confidence_counts["MEDIUM"] > 0 or confidence_counts["LOW"] > 0:
        recommendations.append(
            "Manually review medium- and low-confidence findings."
        )

    if not findings:
        recommendations.append(
            "No secrets detected. Continue regular security scanning."
        )

    return {
        "risk_score": score,
        "risk_level": level,
        "security_score": security_score,
        "security_grade": grade,
        "confidence_counts": confidence_counts,
        "recommendations": recommendations
    }
