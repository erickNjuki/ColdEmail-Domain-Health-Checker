# Cold Email Domain Health Checker

**Live demo:** https://cold-email-domain-health-checker-eight.vercel.app/

A deliverability audit tool for cold-email sending domains. It checks a
domain's SPF, DKIM, DMARC, MX and blacklist status and rolls the results into
one scored report, with a plain-English explanation for every result.

New to email deliverability? The [glossary](#glossary) at the bottom explains
every term used here.

## Why this exists

I used to do this by hand across dozens of domains per campaign: look up each
domain's DNS records one at a time with `dig` and a handful of free web tools,
then judge whether the SPF policy was strict enough or the DMARC policy
actually enforced anything. This tool runs the same checks automatically and
scores the result.

Running cold email at volume (70+ inboxes across 35+ domains in my day job)
means deliverability is as much a DNS configuration problem as a copywriting
one. A domain with a missing DMARC record, a weak SPF policy or a blacklisted
mail server will land in spam no matter how good the email is. These mistakes
are common, easy to miss by hand and cheap to check for automatically.

## What it checks

| Check | Passes when | Fails when |
|---|---|---|
| **SPF** | Exactly one SPF record exists and it ends in `-all` (hard fail) or `~all` (soft fail) | There's no record, more than one record, or the record ends in `?all`, `+all` or nothing |
| **DMARC** | A record exists at `_dmarc.<domain>` with policy `p=quarantine` or `p=reject` | There's no record, or the policy is `p=none` (monitoring only, stops nothing) |
| **DKIM** | A DKIM public key is found under the selector you gave, or under one of 12 common selectors (`default`, `google`, `selector1`, `s1`, `k1`, ...) | No key is found. Without a known selector this is a guess, not proof, and the report says so |
| **MX** | The domain has at least one real mail server | There are no MX records, or the domain publishes a null MX (it explicitly accepts no mail, so replies bounce) |
| **Blacklist** | Each mail server's IP is checked against Spamhaus ZEN and SpamCop, and none is listed | Any IP is listed, or no blacklist could be checked at all |

Each result comes with a plain-English explanation of *why*, not just a
checkmark. For example, an SPF record ending in `~all` passes, but the report
calls it "acceptable" rather than "strictest", so the score alone doesn't hide
the nuance.

### Scoring

Each of the 5 checks is worth 20 points, for a score out of 100:

| Score | Grade |
|---|---|
| 90-100 | A |
| 70-89 | B |
| 50-69 | C |
| 30-49 | D |
| 0-29 | F |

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

# CLI, with a known DKIM selector (more reliable than guessing)
python -m app.cli example.com --selector google

# CLI, batch from a file (one domain per line)
python -m app.cli --file domains.txt

# CLI, show debug logs for every DNS lookup
python -m app.cli example.com --verbose
```

**Finding your DKIM selector:** open an email sent from the domain, view the
original message or headers, and find the `DKIM-Signature` header. The value
after `s=` is the selector. Google Workspace usually uses `google`, and
Microsoft 365 uses `selector1` / `selector2`.

**CLI exit codes**, useful in scripts and scheduled jobs:

| Code | Meaning |
|---|---|
| `0` | Every domain scored 60 or higher |
| `1` | At least one domain scored below 60, or a check crashed for one domain (the batch keeps going) |
| `2` | The `--file` couldn't be read |

## Logging

Logs go to stderr, so they never mix with the report on stdout
(`python -m app.cli --file domains.txt > report.txt` gives a clean report).

- **CLI:** shows warnings and errors only, such as DNS timeouts or a blacklist
  refusing a query. Add `--verbose` to also see debug lines, such as each
  lookup that found no record.
- **Web app:** logs at INFO level. Locally they print in the terminal running
  the server. On Vercel they appear in the project's **Logs** tab.

A "record not found" answer is normal and only logged at debug level. A
timeout or failed nameserver is logged as a warning, because it means that
check's result may be wrong.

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

The checking logic is deliberately kept separate from both interfaces: one
core, two front ends. The web UI is for a quick one-off look. The CLI is for
batch-auditing a list of domains from a file, which is the real workflow for
auditing a whole sending setup at once.

## Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

18 unit tests cover SPF, DMARC and DKIM parsing, MX and blacklist handling
(including null MX and Spamhaus query refusals) and the scoring model. They
run against a fake DNS resolver with no real network calls, so the suite runs
in under a second and doesn't depend on live DNS.

## Known limitations

- **Spamhaus usually can't be checked from public DNS.** Spamhaus refuses
  queries sent through public resolvers (Google `8.8.8.8`, Cloudflare
  `1.1.1.1`, most home ISPs and cloud hosts, including Vercel). The tool
  detects the refusal and reports Spamhaus as "could not check" instead of
  pretending it's clean. In practice that leaves SpamCop as the only blacklist
  checked. Fixing this needs a free Spamhaus
  [Data Query Service](https://www.spamhaus.com/free-trial/free-data-query-service/)
  key, which isn't supported yet.
- **DKIM checking guesses selectors.** A definitive check needs the selector
  from a real signed email's headers. Pass it with `--selector` (CLI) or the
  selector field (web UI) when you know it.
- **Two blacklists only.** There are dozens of DNSBLs. This checks the two
  most widely used by receiving mail servers, not an exhaustive list.
- **Mail servers are checked on IPv4 only.** IPv6 addresses aren't checked
  against blacklists.
- **No history.** Each run is a point-in-time snapshot, not a monitor. Run it
  on a schedule (cron, Task Scheduler) if you want to track changes over time.

## Glossary

### The basics

**Deliverability**
Whether your email reaches the recipient's inbox, rather than the spam folder
or nowhere at all. It's different from "delivery": an email can be *delivered*
(accepted by the receiving server) and still land in spam.

**Sending domain**
The domain in your From address (`you@yourcompany.com` -> `yourcompany.com`).
Cold emailers usually send from separate secondary domains (like
`getyourcompany.com`) so a deliverability problem can't damage the main
company domain.

**DNS (Domain Name System)**
The internet's public directory. Besides mapping names to IP addresses, it
holds public records about a domain that anyone can look up, including all
the email-authentication records this tool checks. You set them in your
domain registrar's or DNS host's control panel (Cloudflare, GoDaddy,
Namecheap and so on).

**DNS record types used here**
- **TXT:** a free-text record. SPF, DKIM and DMARC are all stored as TXT records.
- **MX:** "mail exchanger". Names the servers that receive mail for the domain.
- **A:** maps a hostname to an IPv4 address. Used to find each mail server's IP.

**Spoofing**
Sending email that pretends to come from a domain you don't control. SPF, DKIM
and DMARC exist mainly to stop it, and mailbox providers like Gmail and Outlook
trust domains that have them set up properly far more than domains that don't.

### Email authentication

**SPF (Sender Policy Framework)**
A TXT record listing the servers allowed to send email for your domain.
Receiving servers compare the sending server against that list. Example:
```
v=spf1 include:_spf.google.com -all
```
This means "Google's servers may send for this domain; reject everyone else".
A domain must have **exactly one** SPF record. Having two is a common mistake
that makes receiving servers treat SPF as broken.

**SPF `all` mechanism**
The ending of an SPF record says what to do with mail from servers *not* on
the list:
- `-all` **hard fail:** reject it. Strictest, recommended.
- `~all` **soft fail:** accept it but mark it suspicious. Acceptable, and
  common while you're still setting things up.
- `?all` **neutral:** no opinion. Gives almost no protection.
- `+all` **pass all:** anyone may send as this domain. Always a mistake.

**DKIM (DomainKeys Identified Mail)**
A digital signature added to every outgoing email. Your mail provider signs
each message with a private key, and publishes the matching public key in DNS
so receivers can verify the email really came from you and wasn't altered.

**DKIM selector**
The name that says where the DKIM public key lives in DNS:
`<selector>._domainkey.<domain>`, for example `google._domainkey.example.com`.
There's no way to list a domain's selectors, so the tool either uses the one
you give it or tries common names. See [Finding your DKIM selector](#running-it).

**DMARC (Domain-based Message Authentication, Reporting and Conformance)**
A TXT record at `_dmarc.<domain>` that tells receiving servers what to do when
an email fails SPF and DKIM checks, and where to send reports about it.
Example:
```
v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com
```

**DMARC policy (`p=`)**
- `p=none` **monitoring only:** failing mail is still delivered, and you just
  get reports. Useful as a first step, but it stops nothing.
- `p=quarantine`: failing mail goes to spam. A solid baseline.
- `p=reject`: failing mail is blocked outright. Strongest.

### Mail servers and blacklists

**MX record**
Names the servers that receive email for a domain, each with a **preference**
number (lower is tried first). A cold-email domain needs working MX records so
prospects' replies arrive, and mailbox providers treat domains that can't
receive mail as suspicious.

**Null MX**
An MX record pointing to `.` (defined in RFC 7505). It's a deliberate
statement that the domain accepts no email at all. Fine for parked domains,
but wrong for a sending domain, because every reply will bounce.

**Blacklist / DNSBL (DNS-based Blackhole List)**
A list of IP addresses known to send spam, published through DNS so mail
servers can check it quickly. If your mail server's IP is listed, many
receivers will reject or spam-folder your email.

**Reverse-IP lookup**
How DNSBLs are queried. The IP's four numbers are reversed and the blacklist's
domain is added: to check `192.0.2.1` against Spamhaus, you look up
`1.2.0.192.zen.spamhaus.org`. "No such name" means not listed. An answer of
`127.0.0.x` means listed.

**Spamhaus ZEN**
The most widely used blacklist, combining several Spamhaus lists into one
lookup. It answers queries from public DNS resolvers with a special
"refused" code (`127.255.255.254`). This tool treats that as "could not
check", not as a listing.

**SpamCop**
A blacklist built from spam reports sent in by users. Entries expire
automatically once the reports stop.

**Public DNS resolver**
A free, shared DNS service such as Google (`8.8.8.8`) or Cloudflare
(`1.1.1.1`). Most computers and cloud hosts use one. Because huge numbers of
people share them, Spamhaus doesn't answer queries that come through them for
free.

**RFC**
"Request for Comments": the official numbered standards for internet
protocols. RFC 7208 defines SPF, RFC 6376 DKIM, RFC 7489 DMARC and RFC 7505
null MX.
