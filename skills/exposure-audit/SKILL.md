---
name: exposure-audit
description: "Invoke this skill to audit the external exposure of an approved target for a defensive assessment: TLS configuration and certificates (testssl.sh, sslyze), mail-domain authentication (SPF, DMARC, DNSSEC with checkdmarc), web server misconfiguration (nikto), and leaked secrets in repositories or files (gitleaks, trufflehog). All tools are preinstalled and work offline except against the target itself."
---

# exposure-audit: what an approved target exposes

Defensive audit of a customer asset. The goal is a list of weaknesses the
customer should fix, each with evidence and a remediation, not exploitation.

## Hard gates (read before running anything)

1. **Approved targets only.** Every host you contact must already be an
   approved target of this task (the target gate asks a human the first
   time). Agent processes are behind a kernel egress firewall: an
   unapproved address fails at once with "No route to host". Do not retry it
   by IP, through another tool, or via the proxy. Request approval instead.
2. **Government, military, education and intergovernmental domains are
   never targets** (.gov, .mil, .edu, .int, gov.uk, ac.uk, europa.eu, ...).
   They are blocked in code; do not try.
3. **Passive before active.** checkdmarc and certificate checks only need DNS
   and one TLS handshake. Run nikto only when active scanning is allowed for
   this engagement, and rate-limit it (`-Pause 1`).
4. **Secrets stay secret.** gitleaks and trufflehog may print live
   credentials. Record the type, file, line and commit; redact the value
   (first 4 characters at most). Never use a found credential.
5. trufflehog: run with `--no-verification` unless the task explicitly
   allows verifying credentials against their issuer (verification contacts
   third-party APIs, which the firewall blocks unless approved).

## Recipes

TLS (one host, port 443 unless told otherwise):

    testssl.sh --quiet --color 0 --jsonfile /tmp/tls.json https://host.example
    sslyze --json_out=/tmp/sslyze.json host.example:443

Report: protocol versions below TLS 1.2, weak ciphers, missing HSTS,
certificate expiry under 30 days, hostname mismatch, missing OCSP stapling.

Mail domain (pure DNS; good for SES sending domains):

    checkdmarc example.com -f json

Report: missing or `p=none` DMARC, SPF `+all`/`?all` or more than 10 lookups,
no DNSSEC, missing MTA-STS/TLS-RPT where mail is received.

Web server (active):

    nikto -h https://host.example -Pause 1 -Format json -o /tmp/nikto.json -nointeractive

Treat nikto output as leads: confirm each item with one targeted request
before reporting it.

Secrets in a repository or directory the task provides:

    gitleaks detect --source /path/to/repo --report-format json --report-path /tmp/gitleaks.json --redact
    gitleaks dir /path/to/files --redact
    trufflehog filesystem /path --no-verification --json

## Output

One finding per weakness: asset, evidence (command and the relevant output
lines), impact, and a concrete fix (config line, DNS record, rotation step).
