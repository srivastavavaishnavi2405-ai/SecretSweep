from app.core.risk_engine import calculate_risk


def test_critical_risk():
    findings = [
        {"severity": "CRITICAL"},
        {"severity": "HIGH"}
    ]

    result = calculate_risk(findings)

    assert result["risk_score"] == 17
    assert result["risk_level"] == "HIGH"


def test_safe_repository():
    result = calculate_risk([])

    assert result["risk_score"] == 0
    assert result["risk_level"] == "SAFE"


def test_medium_risk():
    findings = [
        {"severity": "MEDIUM"},
        {"severity": "LOW"}
    ]

    result = calculate_risk(findings)

    assert result["risk_score"] == 5
    assert result["risk_level"] == "MEDIUM"


def test_score_limit():
    findings = [
        {"severity": "CRITICAL"}
        for _ in range(15)
    ]

    result = calculate_risk(findings)

    assert result["risk_score"] == 100
    assert result["risk_level"] == "CRITICAL"