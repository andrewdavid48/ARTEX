---
name: metasploit
description: "Invoke this skill when a task needs Metasploit against an approved target — finding a module by CVE or product, verifying a service or version with a scanner, or exploiting a confirmed weakness. Metasploit is reached only through the platform's `metasploit` tool, whose every call is target-checked, recorded and approval-gated by module class: read-only scanners run directly, denial-of-service modules are refused, and everything else (exploits, post-exploitation, fuzzers, evasion, scanners that log in, write or execute, session commands) waits for a human the first time per target, then is remembered for 7 days."
---

# metasploit: modules under the platform's gates

Run Metasploit modules (search, verify, exploit, post-exploit) against
approved targets through the `metasploit` tool. The tool appears in your tool
list only when the Metasploit service is configured; if it is missing,
Metasploit is not part of this deployment. Every call is target-checked and
recorded, and the intercept rules decide per module whether it runs, asks or
is refused.

## Hard gates (read before any call)

1. **Targets.** `RHOSTS`/`RHOST` must name approved targets or recorded
   assets.
   - The platform reads every entry — names, IPs, CIDR ranges and URLs,
     separated by spaces, commas or tabs — and gates each one.
   - A bare hostname in `RHOSTS` counts as a target (unlike a shell
     command).
   - An unapproved target makes the call wait for a human approval.
   - Government, military, education and intergovernmental domains are
     always refused (.gov, .mil, .edu, .int, and national forms such as
     gov.uk, ac.uk, europa.eu). They are blocked in code.
   - Do not work around a refusal by using the IP, another name or another
     module. Request approval instead.
2. **Tool only.** Metasploit is reachable only through the `metasploit`
   tool. Agent processes do not have the RPC password and cannot log in to
   `msfrpcd`, and `msfconsole` is not installed where agents run. Do not
   try either.
3. **Proxy is fixed.** The tool sets `Proxies` on every run itself. Passing
   `Proxies` or `ReverseAllowProxy` yourself is rejected.
4. **Approval tiers.** The seeded rules gate each call:

   | Tier | What |
   |-|-|
   | Runs directly (still target-checked) | `search`, `info`, `sessions`, `jobs`, `stop_job`; read-only `auxiliary/scanner/*` and `auxiliary/gather/*` modules |
   | Waits for human approval the first time per target, then remembered for 7 days | `exploit/*`, `post/*`, `payload/*`; `auxiliary/fuzzers/*`; `evasion/*` (remembered per module); `auxiliary/admin\|server\|spoof\|sqli\|client\|voip\|cloud\|bnat\|vsploit\|docx\|fileformat\|pdf/*`; scanners whose name says they log in, brute-force, write, upload, delete or execute; `session_cmd` (remembered per session) |
   | Refused | `auxiliary/dos/*` |

   A remembered approval covers the same rule on the same target: the next
   run of that kind against that host goes straight through, a new target
   asks again. Needing an approval is not a reason to avoid a module: when it
   is the right tool for the test, run it and let the operator decide. An
   operator can change these rules in the rules UI; an "Always allow" adds an
   allow rule for that pattern.
5. **Pending or denied means stop.** While a call is pending, tell the
   operator what is waiting and why, then wait or move on to other approved
   work. A denial is a decision: record it and do not retry the same action
   in another form.
6. **Engagement constraints win.** The task's operation constraints (no
   brute forcing, no exploitation, time windows, ...) override anything in
   this skill.
7. **Least impact.** Prefer detection over exploitation, and a module's
   `check` over running it. Never run anything meant to degrade the target's
   availability.

## The `metasploit` tool

| Action | Fields | Notes |
|-|-|-|
| `search` | `query` (one line) | Searches the module database; returns up to 50 modules. Query shapes: `cve:<id>`, `type:auxiliary name:<word>` |
| `info` | `module` | Module description, options, required settings, supported targets, references. Always run before `run` |
| `run` | `module`, `options` (string → string), `record_http` (bool), `timeout_seconds` | Runs in a fresh console; returns the commands sent, the output (last 60 KB), `truncated`, `timed_out`. Default timeout 300 s, max 1800 s |
| `sessions` | — | Lists open sessions |
| `session_cmd` | `session_id`, `command` (one line) | Needs approval the first time per session; returns the session's output |
| `jobs` | — | Lists background jobs |
| `stop_job` | `job_id` | Stops one job |

Validation rules — match them and save the calls:

- **Module paths:** `type/path`, lowercase letters, digits and `_ . / -`
  only, and no `..`.
- **Option names:** a letter, then letters, digits or `_`, at most 64
  characters.
- **Option values:** one line, at most 1024 characters. A value cannot
  contain a line break, so it cannot start another console command.
- **Runnable types:** only `exploit`, `auxiliary` and `post` modules can be
  run. A payload is set as an option on an exploit (e.g. `PAYLOAD`),
  never run on its own.
- **Exploits** start with `-z`, so any session goes into the background
  instead of taking over the console.

## Workflow

1. Confirm the target is an approved target or a recorded asset. If it is
   not, raise it with the operator first.
2. `search` for candidate modules — by CVE, product or service.
3. `info` on the chosen module: read the required options, supported
   targets, side effects and references.
4. Detection first: a scanner or version module, or the module's `check`
   capability if it has one.
5. Exploitation only when all of these hold:
   - the engagement allows it,
   - detection points to the vulnerability,
   - the expected impact is acceptable.

   Expect the first run against a target to wait for approval.
6. One target per run where possible, so each approval is clear.
7. Use `jobs` and `stop_job` to clean up anything left running.

## Network, recording and evidence

- **Default route:** every run goes through ARTEX's SOCKS5 listener
  (127.0.0.1:1080). It applies the same egress policy as the HTTP proxy and
  records each TCP connection, with its bytes, in the traffic index
  (`raw_tcp_streams`).
- **`record_http: true`** sends the run through the recording HTTP proxy
  (127.0.0.1:8788) instead. Use it for HTTP(S) modules: it captures full
  request/response exchanges that can be searched and bound to findings.
- **Packet capture:** UDP, raw traffic and anything outside the proxies
  appears only in the pcap of the Metasploit and agent users
  (`/app/data/pcap`, readable by the operator only).
- **Callbacks:** reverse payloads cannot connect back into the platform.
  Prefer bind payloads, or stop at `check`. The firewall also rejects an
  unapproved destination instantly ("No route to host"); do not retry it.
- **Encryption:** encrypted protocols show only connection details in the
  recordings.

## Sessions

- Opening a session is proof of compromise. Collect minimal proof — identity
  and host — then stop.
- The first `session_cmd` in a session needs approval; later commands in that
  session run on the remembered approval. Keep every command short,
  read-only and explained.
- Do not change, persist on, move further into, or remove data on the
  target unless the engagement explicitly allows it.
- When done, stop the session's job, and say in the report that the
  session was closed.

## Reporting

A `report_finding` built from Metasploit contains:

- the target (host, port), the module path and the exact options used
  (leave out any secrets);
- the output lines that prove the issue, copied verbatim;
- an evidence reference: for HTTP runs, the recorded exchange (bind it with
  `bind_finding_traffic`); otherwise the SOCKS recording or the time window
  in the pcap;
- whether a session was opened, what was run in it, and that it was
  closed;
- impact, the CVE and references from `info`, and a concrete remediation.

## Limits

- Metasploit runs as an unprivileged user (uid 10002): modules needing
  root, raw sockets or privileged ports do not work.
- It runs under amd64 emulation on the Mac, so it is slow. Use longer
  `timeout_seconds` and expect slow `search` and `info`.
- It can only reach approved targets, recorded assets and its own database;
  anything else fails at once.
- Output over 60 KB is cut to the last 60 KB (`truncated: true`).
