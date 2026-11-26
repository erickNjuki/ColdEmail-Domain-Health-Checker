"""
Unit tests for the pure parsing/scoring logic in app.checker.

These use a fake resolver double instead of real DNS lookups, so the
suite runs fast, offline, and deterministically. Network-dependent
checks (blacklist reverse-DNS lookups, real MX resolution) are covered
by manual/integration testing against real domains, not here.
"""

import dns.resolver
import pytest

from app.checker import (
    DomainReport,
    CheckResult,
    check_blacklist,
    check_dkim,
    check_dmarc,
    check_mx,
    check_spf,
)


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


# --- MX and blacklist checks -------------------------------------------------


class FakeMX:
    def __init__(self, exchange: str, preference: int):
        self.exchange = exchange
        self.preference = preference


class FakeA:
    def __init__(self, address: str):
        self.address = address


class FakeDNS:
    """Resolver double for MX/A lookups. answers maps (name, rdtype) to a list
    of rdata objects, or to an exception instance to raise. Missing keys raise
    NXDOMAIN, which for a DNSBL query means "not listed"."""

    def __init__(self, answers: dict):
        self.answers = answers

    def resolve(self, name: str, rdtype: str):
        answer = self.answers.get((name, rdtype))
        if answer is None:
            raise dns.resolver.NXDOMAIN()
        if isinstance(answer, Exception):
            raise answer
        return answer


MAIL_HOST = {
    ("example.com", "MX"): [FakeMX("mx.example.com.", 10)],
    ("mx.example.com", "A"): [FakeA("192.0.2.1")],
}


def test_check_mx_null_mx_fails():
    resolver = FakeDNS({("example.com", "MX"): [FakeMX(".", 0)]})
    result = check_mx("example.com", resolver)
    assert result.passed is False
    assert "null MX" in result.detail


def test_check_blacklist_null_mx_is_not_reported_as_listed():
    # Regression: "." used to become hostname "", which resolved to 0.0.0.0
    # and was then reported as listed on Spamhaus.
    resolver = FakeDNS({("example.com", "MX"): [FakeMX(".", 0)]})
    result = check_blacklist("example.com", resolver)
    assert result.passed is False
    assert "null MX" in result.detail
    assert "found on" not in result.detail


def test_check_blacklist_clean_passes():
    result = check_blacklist("example.com", FakeDNS(MAIL_HOST))
    assert result.passed is True
    assert "No listings" in result.detail
    assert "Could not" not in result.detail


def test_check_blacklist_real_listing_fails():
    resolver = FakeDNS({**MAIL_HOST, ("1.2.0.192.zen.spamhaus.org", "A"): [FakeA("127.0.0.2")]})
    result = check_blacklist("example.com", resolver)
    assert result.passed is False
    assert "192.0.2.1 on zen.spamhaus.org" in result.detail


def test_check_blacklist_spamhaus_public_resolver_refusal_is_not_a_listing():
    # Regression: Spamhaus answers 127.255.255.254 to queries from public
    # resolvers. That used to be counted as a listing.
    resolver = FakeDNS({**MAIL_HOST, ("1.2.0.192.zen.spamhaus.org", "A"): [FakeA("127.255.255.254")]})
    result = check_blacklist("example.com", resolver)
    assert result.passed is True
    assert "found on" not in result.detail
    assert "public DNS resolver" in result.detail
    assert "1 DNSBL(s) (bl.spamcop.net)" in result.detail


def test_check_blacklist_fails_when_no_zone_could_be_checked():
    resolver = FakeDNS({
        **MAIL_HOST,
        ("1.2.0.192.zen.spamhaus.org", "A"): [FakeA("127.255.255.254")],
        ("1.2.0.192.bl.spamcop.net", "A"): dns.exception.Timeout(),
    })
    result = check_blacklist("example.com", resolver)
    assert result.passed is False
    assert "Could not verify" in result.detail
