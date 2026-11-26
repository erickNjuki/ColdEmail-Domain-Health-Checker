"""
Core deliverability-check engine.

Pure functions only, no Flask, no CLI, no I/O beyond DNS lookups.
Both the web app and the CLI import this module so the checking logic
is written once and tested once.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

import dns.exception
import dns.resolver
import dns.reversename

logger = logging.getLogger(__name__)

DNS_TIMEOUT_SECONDS = 5.0

# "The record doesn't exist" is a normal answer and only worth a debug line.
# "We couldn't get an answer" (timeout, dead nameservers) is a real failure:
# the check result may be wrong, so it is logged as a warning.
NO_RECORD_ERRORS = (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer)
LOOKUP_FAILURE_ERRORS = (dns.resolver.NoNameservers, dns.exception.Timeout)

# Common DKIM selectors to probe when the caller doesn't supply one.
# DKIM has no discovery mechanism: the selector lives in the signed
# email header, not in a well-known DNS name, so a real audit either
# knows the selector already or guesses from this list.
COMMON_DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "s1", "s2",
    "k1", "k2", "dkim", "mail", "smtp", "email",
]

# DNSBL zones checked via reverse-IP lookup against each mail server's A record.
# Spamhaus ZEN and SpamCop are the two most commonly enforced by receiving MTAs.
DNSBL_ZONES = [
    "zen.spamhaus.org",
    "bl.spamcop.net",
]


@dataclass
class CheckResult:
    passed: bool
    detail: str
    raw: str | None = None


@dataclass
class DomainReport:
    domain: str
    spf: CheckResult
    dmarc: CheckResult
    dkim: CheckResult
    mx: CheckResult
    blacklist: CheckResult
    score: int = field(init=False)
    grade: str = field(init=False)

    def __post_init__(self) -> None:
        checks = [self.spf, self.dmarc, self.dkim, self.mx, self.blacklist]
        passed_count = sum(1 for c in checks if c.passed)
        self.score = round(100 * passed_count / len(checks))
        self.grade = _score_to_grade(self.score)


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def _resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.lifetime = DNS_TIMEOUT_SECONDS
    r.timeout = DNS_TIMEOUT_SECONDS
    return r


def _query_txt(resolver: dns.resolver.Resolver, name: str) -> list[str]:
    try:
        answers = resolver.resolve(name, "TXT")
    except NO_RECORD_ERRORS as e:
        logger.debug("No TXT record at %s: %s", name, e)
        return []
    except LOOKUP_FAILURE_ERRORS as e:
        logger.warning("TXT lookup failed for %s: %s", name, e)
        return []
    records = []
    for rdata in answers:
        # TXT records can be split into multiple quoted strings; join them.
        joined = b"".join(rdata.strings).decode("utf-8", errors="replace")
        records.append(joined)
    return records


def check_spf(domain: str, resolver: dns.resolver.Resolver | None = None) -> CheckResult:
    resolver = resolver or _resolver()
    records = _query_txt(resolver, domain)
    spf_records = [r for r in records if r.strip().lower().startswith("v=spf1")]

    if not spf_records:
        return CheckResult(False, "No SPF record found at the domain apex.")

    if len(spf_records) > 1:
        return CheckResult(
            False,
            f"Multiple SPF records found ({len(spf_records)}). RFC 7208 allows only one, "
            "and mail servers may reject or ignore all of them as a result.",
            raw=" | ".join(spf_records),
        )

    record = spf_records[0]
    if "-all" in record:
        strength = "hard fail (-all), strictest, recommended"
    elif "~all" in record:
        strength = "soft fail (~all), acceptable"
    elif "?all" in record:
        strength = "neutral (?all), weak, provides little protection"
    elif "+all" in record:
        strength = "pass-all (+all), misconfigured, allows anyone to spoof this domain"
    else:
        strength = "no 'all' mechanism found, incomplete policy"

    passed = "-all" in record or "~all" in record
    return CheckResult(passed, f"SPF record found. Policy: {strength}.", raw=record)


def check_dmarc(domain: str, resolver: dns.resolver.Resolver | None = None) -> CheckResult:
    resolver = resolver or _resolver()
    records = _query_txt(resolver, f"_dmarc.{domain}")
    dmarc_records = [r for r in records if r.strip().lower().startswith("v=dmarc1")]

    if not dmarc_records:
        return CheckResult(False, "No DMARC record found at _dmarc subdomain.")

    record = dmarc_records[0]
    policy_match = re.search(r"p=(\w+)", record, re.IGNORECASE)
    policy = policy_match.group(1).lower() if policy_match else "unknown"

    policy_notes = {
        "none": "monitoring only, spoofed mail is not rejected or quarantined",
        "quarantine": "spoofed mail is sent to spam, solid baseline",
        "reject": "spoofed mail is blocked outright, strongest policy",
    }
    note = policy_notes.get(policy, "unrecognized policy value")
    passed = policy in ("quarantine", "reject")
    return CheckResult(passed, f"DMARC record found. Policy: p={policy} ({note}).", raw=record)


def check_dkim(
    domain: str,
    selector: str | None = None,
    resolver: dns.resolver.Resolver | None = None,
) -> CheckResult:
    resolver = resolver or _resolver()
    selectors_to_try = [selector] if selector else COMMON_DKIM_SELECTORS

    for s in selectors_to_try:
        records = _query_txt(resolver, f"{s}._domainkey.{domain}")
        dkim_records = [r for r in records if "v=dkim1" in r.lower() or "p=" in r.lower()]
        if dkim_records:
            return CheckResult(
                True,
                f"DKIM record found under selector '{s}'.",
                raw=dkim_records[0],
            )

    if selector:
        return CheckResult(False, f"No DKIM record found under the specified selector '{selector}'.")
    return CheckResult(
        False,
        "No DKIM record found under any common selector. DKIM has no DNS discovery "
        "mechanism: the real selector is in the signed email's header, so this checks "
        f"{len(COMMON_DKIM_SELECTORS)} common names ({', '.join(COMMON_DKIM_SELECTORS)}) "
        "as a heuristic only, not a definitive absence.",
    )


def _mx_hosts(domain: str, resolver: dns.resolver.Resolver, purpose: str) -> list[tuple[str, int]]:
    """Return (host, preference) pairs sorted by preference, or [] if none.

    A null MX (RFC 7505, exchange ".") comes back as host "" so callers can
    tell "this domain explicitly accepts no mail" apart from "no MX at all".
    """
    try:
        answers = resolver.resolve(domain, "MX")
    except NO_RECORD_ERRORS as e:
        logger.debug("No MX record for %s (%s): %s", domain, purpose, e)
        return []
    except LOOKUP_FAILURE_ERRORS as e:
        logger.warning("MX lookup failed for %s (%s): %s", domain, purpose, e)
        return []
    return sorted(
        ((str(r.exchange).rstrip("."), r.preference) for r in answers),
        key=lambda hp: (hp[1], hp[0]),
    )


def _is_null_mx(hosts: list[tuple[str, int]]) -> bool:
    return bool(hosts) and all(host == "" for host, _ in hosts)


NULL_MX_DETAIL = (
    "Domain publishes a null MX record (RFC 7505): it explicitly accepts no mail, "
    "so replies to cold email sent from it will bounce."
)


def check_mx(domain: str, resolver: dns.resolver.Resolver | None = None) -> CheckResult:
    resolver = resolver or _resolver()
    hosts = _mx_hosts(domain, resolver, "MX check")

    if not hosts:
        return CheckResult(False, "No MX records found. This domain cannot receive mail.")
    if _is_null_mx(hosts):
        return CheckResult(False, NULL_MX_DETAIL, raw=".")

    hosts = [(host, pref) for host, pref in hosts if host]
    summary = ", ".join(f"{host} (pref {pref})" for host, pref in hosts)
    return CheckResult(True, f"{len(hosts)} MX record(s) found: {summary}.", raw=summary)


def _resolve_ips(host: str, resolver: dns.resolver.Resolver) -> list[str]:
    try:
        answers = resolver.resolve(host, "A")
    except NO_RECORD_ERRORS as e:
        logger.warning("MX host %s has no A record: %s", host, e)
        return []
    except LOOKUP_FAILURE_ERRORS as e:
        logger.warning("A lookup failed for MX host %s: %s", host, e)
        return []
    return [r.address for r in answers]


# A DNSBL "listed" answer is 127.0.0.x with x >= 2. Spamhaus also answers
# in 127.255.255.0/24 when it refuses a query, most often because it came
# through a public resolver (8.8.8.8, 1.1.1.1, most cloud hosts). Those are
# errors, not listings: counting them as listings was the original bug.
DNSBL_ERROR_CODES = {
    "127.255.255.252": "query rejected as malformed",
    "127.255.255.254": "query refused because it came through a public DNS resolver",
    "127.255.255.255": "query refused for exceeding the rate limit",
}


def _interpret_dnsbl_answer(addresses: list[str]) -> tuple[bool, str | None]:
    """Return (listed, error). error is set when the zone answered but refused."""
    for address in addresses:
        octets = address.split(".")
        if len(octets) == 4 and octets[:3] == ["127", "0", "0"] and int(octets[3]) >= 2:
            return True, None
    first = addresses[0] if addresses else "empty answer"
    return False, DNSBL_ERROR_CODES.get(first, f"unexpected response {first}")


def check_blacklist(domain: str, resolver: dns.resolver.Resolver | None = None) -> CheckResult:
    resolver = resolver or _resolver()
    hosts = _mx_hosts(domain, resolver, "blacklist check")

    if _is_null_mx(hosts):
        return CheckResult(False, f"No mail servers to check. {NULL_MX_DETAIL}")

    ips: list[str] = []
    for host, _ in hosts:
        if not host:
            continue
        for ip in _resolve_ips(host, resolver):
            if ip not in ips:
                ips.append(ip)

    if not ips:
        return CheckResult(False, "Could not resolve mail server IPs to check against blacklists.")

    listed_on: list[str] = []
    unchecked: dict[str, str] = {}  # zone -> reason it could not be checked
    answered_zones: set[str] = set()
    for ip in ips:
        reversed_ip = ".".join(reversed(ip.split(".")))
        for zone in DNSBL_ZONES:
            query = f"{reversed_ip}.{zone}"
            try:
                answers = resolver.resolve(query, "A")
            except NO_RECORD_ERRORS:
                # NXDOMAIN from a DNSBL means "not listed", the normal case.
                answered_zones.add(zone)
                continue
            except LOOKUP_FAILURE_ERRORS as e:
                logger.warning("DNSBL query %s failed: %s", query, e)
                unchecked.setdefault(zone, "lookup timed out or nameservers failed")
                continue

            listed, error = _interpret_dnsbl_answer([r.address for r in answers])
            if listed:
                logger.info("%s (MX of %s) is listed on %s", ip, domain, zone)
                answered_zones.add(zone)
                listed_on.append(f"{ip} on {zone}")
            else:
                logger.warning("DNSBL %s did not give a usable answer for %s: %s", zone, ip, error)
                unchecked.setdefault(zone, error)

    # A zone that answered for one IP but failed for another still counts as unchecked.
    caveat = ""
    if unchecked:
        reasons = "; ".join(f"{zone}: {reason}" for zone, reason in unchecked.items())
        caveat = f" Could not fully check {len(unchecked)} blacklist(s) ({reasons})."

    if listed_on:
        return CheckResult(
            False,
            f"Mail server IP(s) found on {len(listed_on)} blacklist(s): {', '.join(listed_on)}.{caveat}",
        )

    checked_zones = [zone for zone in DNSBL_ZONES if zone in answered_zones and zone not in unchecked]
    if not checked_zones:
        return CheckResult(False, f"Could not verify blacklist status.{caveat}")

    return CheckResult(
        True,
        f"No listings found across {len(ips)} mail server IP(s) against {len(checked_zones)} DNSBL(s) "
        f"({', '.join(checked_zones)}).{caveat}",
    )


def run_full_check(domain: str, dkim_selector: str | None = None) -> DomainReport:
    domain = domain.strip().lower().rstrip(".")
    resolver = _resolver()
    logger.info("Running full check for %s (dkim selector: %s)", domain, dkim_selector or "auto")

    return DomainReport(
        domain=domain,
        spf=check_spf(domain, resolver),
        dmarc=check_dmarc(domain, resolver),
        dkim=check_dkim(domain, dkim_selector, resolver),
        mx=check_mx(domain, resolver),
        blacklist=check_blacklist(domain, resolver),
    )
