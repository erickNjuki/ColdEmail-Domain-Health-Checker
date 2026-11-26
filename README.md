# Cold Email Domain Health Checker

**Live demo:** https://cold-email-domain-health-checker.vercel.app

A deliverability audit tool for cold-email sending domains: SPF, DKIM, DMARC,
MX, and DNSBL blacklist status, rolled into a single scored report.

Built to replace a manual step I used to do by hand across dozens of domains
per campaign: checking each domain's DNS records one at a time via `dig` and
a handful of free web tools, then eyeballing whether the SPF policy was strict
enough or the DMARC policy was actually enforcing anything. This does the
same checks programmatically and scores the result.

## Why this exists

Running cold email at volume (70+ inboxes across 35+ domains in my day job)
means deliverability is a DNS configuration problem as much as a copywriting
one. A domain with a missing DMARC record, a soft-fail SPF policy, or a
blacklisted mail server IP will tank inbox placement no matter how good the
email copy is, and these misconfigurations are common, easy to miss by hand,
and cheap to check for automatically.

## What it checks

| Check | What it verifies |
|---|---|
| **SPF** | Record exists, there's exactly one (multiple SPF records is a real, common misconfiguration that gets records silently ignored), and the policy ends in `-all` (hard fail) rather than `~all`/`?all`/`+all` |
| **DMARC** | Record exists at `_dmarc.<domain>`, and the policy is `quarantine` or `reject` rather than `none` (monitoring-only, does nothing to stop spoofing) |
| **DKIM** | Probes a list of common selectors (`google`, `default`, `s1`, `k1`, etc.) since DKIM has no DNS discovery mechanism: the real selector lives in the signed email header, not a well-known DNS name. Absence here is a heuristic, not proof, and the tool says so in its own output |
| **MX** | Mail server records resolve at all |
| **Blacklist** | Each MX host's IP is checked via reverse-DNS lookup against Spamhaus ZEN and SpamCop, the two DNSBLs most commonly enforced by receiving mail servers |

Each check returns pass/fail plus a plain-English explanation of *why*, not
just a checkmark. For example, it'll tell you SPF passed but with a `~all` soft-fail
policy that's "acceptable" rather than "strong," so the number alone doesn't
hide the nuance.

## Architecture

```
app/
  checker.py    : pure DNS-checking logic, no Flask or CLI dependencies
  server.py     : thin Flask layer, one route renders the page, one route calls checker.py
  cli.py        : thin CLI layer over the same checker.py, for batch-checking a list of domains
  templates/    : single-page UI
  static/       : vanilla JS + CSS, no frontend framework
tests/
  test_checker.py : unit tests against a fake DNS resolver (fast, offline, deterministic)
```

The checking logic is deliberately isolated from both interfaces. Same core,
two front ends: a web UI for a quick one-off look, a CLI for batch-auditing
a domain list from a file (`python -m app.cli --file domains.txt`), which is
the actual workflow for auditing an entire sending infrastructure at once.

## Running it

```bash
python -m venv .venv
.venv/Scripts/activate        # .venv/bin/activate on macOS/Linux
pip install -r requirements.txt

# Web UI
python -m flask --app app.server run --port 5050
# then open http://127.0.0.1:5050

# CLI, single domain
python -m app.cli example.com

# CLI, batch from a file (one domain per line)
python -m app.cli --file domains.txt
```

## Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

12 unit tests cover the SPF/DMARC/DKIM parsing logic and the scoring model
against a fake DNS resolver double, with no real network calls in the test suite,
so it runs in well under a second and doesn't depend on live DNS being up.

## Known limitations

- DKIM checking is selector-guessing, not authoritative. A real audit needs
  the selector from an actual signed email's header, which this tool doesn't
  have access to.
- Blacklist coverage is two DNSBLs (Spamhaus ZEN, SpamCop). There are dozens
  of others; this covers the two most commonly enforced, not an exhaustive list.
- No persistence/history. Each check is a point-in-time snapshot, not a
  monitor. Re-run it on a schedule (cron, Task Scheduler) if you want trend
  tracking over time.
