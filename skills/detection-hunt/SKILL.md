---
name: detection-hunt
description: "Invoke this skill to hunt through Windows event logs (EVTX) for attacker activity and to work with Sigma detection rules: chainsaw (Sigma + built-in rules), hayabusa (timeline and rule-based detection), and sigma-cli (rule validation and listing). Works offline on log files the task provides."
---

# detection-hunt: Windows event logs and Sigma

## Hard gates

1. **Files only.** These tools read EVTX/JSON log files the task provides
   (an upload, a collected archive). They do not contact any host. Never
   collect logs from a machine yourself.
2. **Offline rule sets.** Rules are baked into the image: SigmaHQ core at
   `/opt/sigma`, chainsaw mappings at `/opt/chainsaw/mappings`, hayabusa
   rules at `/opt/hayabusa/rules`. Do not run `hayabusa update-rules` or
   download rules: the egress firewall blocks it.
3. Logs may contain personal data (user names, hosts, command lines). Quote
   only what a finding needs.

## Recipes

hayabusa timeline (start here; level medium and above):

    hayabusa csv-timeline -d /path/to/evtx -o /tmp/timeline.csv -m medium -w -q -r /opt/hayabusa/rules
    hayabusa logon-summary -d /path/to/evtx -o /tmp/logons -q

chainsaw with the SigmaHQ rules:

    chainsaw hunt /path/to/evtx -s /opt/sigma/rules --mapping /opt/chainsaw/mappings/sigma-event-logs-all.yml --json -o /tmp/chainsaw.json
    chainsaw search mimikatz -i /path/to/evtx

Sigma rules (validation and listing; no SIEM backends are installed, so
`sigma convert` is not available):

    sigma check /path/to/rules
    sigma list targets

## Output

A timeline of the suspicious activity (UTC), each event with host, user,
rule title and level, and the evidence line. Separate confirmed malicious
activity from noisy rule hits, and say which rules produced false positives.
