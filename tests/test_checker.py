"""
Unit tests for the pure parsing/scoring logic in app.checker.

These use a fake resolver double instead of real DNS lookups, so the
suite runs fast, offline, and deterministically. Network-dependent
checks (blacklist reverse-DNS lookups, real MX resolution) are covered
by manual/integration testing against real domains, not here.
"""

import dns.resolver
import pytest

from app.checker import DomainReport, CheckResult, check_dmarc, check_spf, check_dkim


class FakeRdata:
    def __init__(self, text: str):
        self.strings = [text.encode("utf-8")]


class FakeResolver:
    """Stands in for dns.resolver.Resolver. answers maps
    (name, rdtype) -> list[str] of TXT record bodies, or None to raise NXDOMAIN."""

    def __init__(self, answers: dict):
        self.answers = answers

    def resolve(self, name: str, rdtype: str):
        key = (name, rdtype)
        if key not in self.answers or self.answers[key] is None:
            raise dns.resolver.NXDOMAIN()
        return [FakeRdata(text) for text in self.answers[key]]


def test_check_spf_missing():
    resolver = FakeResolver({("example.com", "TXT"): None})
    result = check_spf("example.com", resolver)
    assert result.passed is False
    assert "No SPF record" in result.detail


def test_check_spf_hard_fail_passes():
    resolver = FakeResolver({("example.com", "TXT"): ["v=spf1 include:_spf.google.com -all"]})
    result = check_spf("example.com", resolver)
    assert result.passed is True
    assert "hard fail" in result.detail


def test_check_spf_plus_all_fails_even_though_present():
    resolver = FakeResolver({("example.com", "TXT"): ["v=spf1 include:_spf.google.com +all"]})
    result = check_spf("example.com", resolver)
    assert result.passed is False
    assert "misconfigured" in result.detail


def test_check_spf_multiple_records_fails():
    resolver = FakeResolver(
        {("example.com", "TXT"): ["v=spf1 -all", "v=spf1 include:other.com ~all"]}
    )
    result = check_spf("example.com", resolver)
    assert result.passed is False
    assert "Multiple SPF" in result.detail


def test_check_dmarc_reject_passes():
    resolver = FakeResolver({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:x@example.com"]})
    result = check_dmarc("example.com", resolver)
    assert result.passed is True
    assert "p=reject" in result.detail


def test_check_dmarc_none_policy_fails():
    resolver = FakeResolver({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"]})
    result = check_dmarc("example.com", resolver)
    assert result.passed is False
    assert "monitoring only" in result.detail


def test_check_dmarc_missing():
    resolver = FakeResolver({("_dmarc.example.com", "TXT"): None})
    result = check_dmarc("example.com", resolver)
    assert result.passed is False


def test_check_dkim_found_under_specified_selector():
    resolver = FakeResolver(
        {("google._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=MIGfMA0GCSq..."]}
    )
    result = check_dkim("example.com", selector="google", resolver=resolver)
    assert result.passed is True
    assert "google" in result.detail


def test_check_dkim_not_found_under_specified_selector():
    resolver = FakeResolver({("google._domainkey.example.com", "TXT"): None})
    result = check_dkim("example.com", selector="google", resolver=resolver)
    assert result.passed is False


def test_domain_report_scoring_all_pass():
    passing = CheckResult(True, "ok")
    report = DomainReport(
        domain="example.com", spf=passing, dmarc=passing, dkim=passing, mx=passing, blacklist=passing
    )
    assert report.score == 100
    assert report.grade == "A"


def test_domain_report_scoring_all_fail():
    failing = CheckResult(False, "not ok")
    report = DomainReport(
        domain="example.com", spf=failing, dmarc=failing, dkim=failing, mx=failing, blacklist=failing
    )
    assert report.score == 0
    assert report.grade == "F"


def test_domain_report_scoring_partial():
    passing = CheckResult(True, "ok")
    failing = CheckResult(False, "not ok")
    report = DomainReport(
        domain="example.com", spf=passing, dmarc=passing, dkim=failing, mx=passing, blacklist=failing
    )
    assert report.score == 60
    assert report.grade == "C"
