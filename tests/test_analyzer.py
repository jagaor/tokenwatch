import pytest
from datetime import datetime, timedelta, UTC
from src.models import TokenHeader, TokenPayload, Finding, Severity
from src.analyzer import HeaderAnalyzer, ClaimsAnalyzer, SecurityLinter


# ----------------------------------------------------------------------
# HeaderAnalyzer
# ----------------------------------------------------------------------

def test_alg_none_produces_critical_finding():
    header = TokenHeader(alg="none", typ="JWT", kid="key1")
    analyzer = HeaderAnalyzer()
    findings = analyzer.analyze(header)
    assert any(f.id == "alg_none" and f.severity == Severity.CRITICAL for f in findings)


def test_alg_rs256_no_alg_finding():
    header = TokenHeader(alg="RS256", typ="JWT", kid="key1")
    analyzer = HeaderAnalyzer()
    findings = analyzer.analyze(header)
    assert not any("alg" in f.id for f in findings)


def test_missing_kid_produces_warn():
    header = TokenHeader(alg="RS256", typ="JWT", kid=None)
    analyzer = HeaderAnalyzer()
    findings = analyzer.analyze(header)
    assert any(f.id == "missing_kid" and f.severity == Severity.WARN for f in findings)


# ----------------------------------------------------------------------
# ClaimsAnalyzer
# ----------------------------------------------------------------------

def _make_payload(**overrides):
    now = datetime.now(UTC)
    defaults = dict(
        iss="https://example.com",
        sub="user123",
        aud="myapp",
        jti="abc-123",
        iat=int(now.timestamp()),
        exp=int((now + timedelta(hours=1)).timestamp()),
        nbf=int(now.timestamp()),
    )
    defaults.update(overrides)
    return TokenPayload(**defaults)


def test_expired_token_produces_critical():
    now = datetime.now(UTC)
    payload = _make_payload(exp=int((now - timedelta(hours=1)).timestamp()))
    analyzer = ClaimsAnalyzer()
    findings = analyzer.analyze(payload)
    assert any(f.id == "expired" and f.severity == Severity.CRITICAL for f in findings)


def test_valid_token_no_exp_finding():
    now = datetime.now(UTC)
    payload = _make_payload(exp=int((now + timedelta(hours=1)).timestamp()))
    analyzer = ClaimsAnalyzer()
    findings = analyzer.analyze(payload)
    assert not any(f.id == "expired" for f in findings)


def test_long_lived_token_produces_warn():
    now = datetime.now(UTC)
    iat = int(now.timestamp())
    exp = int((now + timedelta(hours=9)).timestamp())  # > 8 h
    payload = _make_payload(iat=iat, exp=exp)
    analyzer = ClaimsAnalyzer()
    findings = analyzer.analyze(payload)
    assert any(f.id == "long_lived" and f.severity == Severity.WARN for f in findings)


def test_missing_iss_produces_high():
    payload = _make_payload(iss=None)
    analyzer = ClaimsAnalyzer()
    findings = analyzer.analyze(payload)
    assert any(f.id == "missing_iss" and f.severity == Severity.HIGH for f in findings)


def test_missing_jti_produces_warn():
    payload = _make_payload(jti=None)
    analyzer = ClaimsAnalyzer()
    findings = analyzer.analyze(payload)
    assert any(f.id == "missing_jti" and f.severity == Severity.WARN for f in findings)


# ----------------------------------------------------------------------
# SecurityLinter
# ----------------------------------------------------------------------

def test_password_in_claim_produces_high():
    payload = _make_payload(user_password="secret123")
    linter = SecurityLinter()
    findings = linter.analyze(payload)
    assert any(f.id == "sensitive_claim" and f.severity == Severity.HIGH for f in findings)
