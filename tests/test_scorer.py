import pytest
from src.models import Finding, Severity
from src.scorer import calculate_score, risk_level


def test_no_findings_low_score():
    findings = []
    score = calculate_score(findings, signature_valid=True)
    assert score <= 20


def test_critical_finding_high_score():
    findings = [
        Finding(
            id="TEST-001",
            severity=Severity.CRITICAL,
            message="Critical issue",
            recommendation="Fix it",
        )
    ]
    score = calculate_score(findings, signature_valid=True)
    assert score >= 40


def test_invalid_signature_adds_50():
    findings = []
    score = calculate_score(findings, signature_valid=False)
    assert score >= 50


def test_unverified_signature_adds_15():
    findings = []
    score = calculate_score(findings, signature_valid=None)
    assert score >= 15


def test_score_capped_at_100():
    findings = [
        Finding(
            id=f"TEST-{i:03d}",
            severity=Severity.CRITICAL,
            message=f"Critical issue {i}",
            recommendation="Fix it",
        )
        for i in range(10)
    ]
    score = calculate_score(findings, signature_valid=True)
    assert score == 100


def test_risk_level_mapping():
    assert risk_level(10) == "BAJO"
    assert risk_level(60) == "ALTO"
