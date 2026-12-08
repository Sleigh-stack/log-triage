<div align="center">
  <img src="assets/banner.svg" alt="log-triage" width="100%">
</div>

<div align="center">

[![CI](https://github.com/Sleigh-stack/log-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/Sleigh-stack/log-triage/actions/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-28%20passing-2dd4bf)](tests)
[![Python](https://img.shields.io/badge/python-3.10%2B-4f8ef7)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-none-38bdf8)](#design-notes)
[![License](https://img.shields.io/badge/license-MIT-22c55e)](LICENSE)

</div>

## What this is

A single SSH host writes thousands of authentication lines a day. Almost all of them are noise, and the few that
matter are spread across hours of scrolling.

`log-triage` reads `auth.log`, `journalctl` output or anything with the same shape, and answers one question:
**did someone try to get in, and did they succeed?**

```console
$ log-triage /var/log/auth.log

Authentication triage
=====================
  events       7 (1 successful, 6 failed)
  accounts     4
  sources      1
  lines read   7 (0 not auth events)

Findings: 2 (CRITICAL 1, MEDIUM 1)

[CRITICAL] Successful login after 6 failures from 203.0.113.9
  rule      success_after_failures
  when      2026-12-08 10:00:01 -> 10:00:30 (29s)
  detail    'deploy' authenticated with password after 6 failures from the same address in
            30 minutes. Treat as suspected compromise until proven otherwise.

[MEDIUM] 6 failed logins from 203.0.113.9
  rule      brute_force
  when      2026-12-08 10:00:01 -> 10:00:06 (5s)
  detail    6 failures against 3 account(s) within 10 minutes.
```

## The five rules

| Rule | Detects | Severity |
|---|---|---|
| `brute_force` | Many failures from one address inside a sliding window | Medium -> Critical with volume |
| `distributed_spray` | Many addresses, each staying under a per-address rate, against one account | High |
| `success_after_failures` | A successful login from an address that was failing moments before | Critical |
| `user_enumeration` | One address probing many account names | Medium |
| `off_hours_success` | Successful logins inside a configured quiet window, including one that wraps midnight | Low |

`distributed_spray` exists because it defeats the most common defence: if you rate-limit a single IP, an attacker
with a /24 will never trip your threshold. The rule looks at the *account* across sources instead.

## Honest scope

This is **triage, not detection engineering**. It reads one log format, it has no threat intelligence, and it does
not know what is normal for your estate. `success_after_failures` raises a hypothesis — a shared NAT address or a
user who forgot a password produces the same shape — and the report says so rather than claiming a breach.

What it does guarantee: every finding is reproducible from the lines in the file, and every threshold is a flag
you can see and change.

## Install

```bash
pip install git+https://github.com/Sleigh-stack/log-triage.git
```

Python 3.10+. No third-party packages.

## Usage

```bash
log-triage /var/log/auth.log
log-triage /var/log/auth.log.1 auth.log --top 10
journalctl -u ssh --no-pager | log-triage -
log-triage auth.log --json --fail-on high    # CI gate: exit 3 on high findings
```

| Flag | Meaning |
|---|---|
| `--fail-threshold`, `--window` | Failures that make a burst, and the burst window in minutes |
| `--spray-min-ips`, `--min-users` | Thresholds for spray and enumeration |
| `--quiet-start`, `--quiet-end` | The quiet hours window (a window like `22`–`2` wraps midnight) |
| `--reference` | ISO timestamp used to infer the year on syslog lines (default: now) |
| `--fail-on never\|any\|high` | Exit code policy for pipelines |
| `--json` | Machine-readable report |

Exit codes: `0` clean, `3` findings under the requested policy, `2` usage or input error.

## Architecture

```mermaid
flowchart LR
  A["auth.log<br/>journald · stdin"] --> B["parsers.py<br/>syslog + ISO -> Event"]
  B --> C["models.py<br/>Event · Finding · Severity"]
  C --> D["rules.py<br/>5 pure rule functions"]
  D --> E["report.py<br/>text + JSON"]
  E --> F["cli.py<br/>thresholds · exit codes"]
```

Parsing is separated from detection on purpose: the parser is the part that meets real, messy input, so it is
tested directly, and rules are tested with constructed events where every timestamp is known.

## Tests

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

```
28 passed in 0.09s
```

Coverage includes syslog year inference (including the December/January boundary), ISO timestamps with `Z`,
malformed lines, burst separation across hours, the midnight-wrapping quiet window, and all CLI exit codes.

## Design notes

- **No dependencies.** It should run on the compromised host, not near it.
- **Unknown lines are counted, not guessed.** The report tells you how many lines it could not read.
- **Findings carry their evidence.** Each one keeps the events that produced it, so a reviewer can check the claim.
- **Thresholds are policy.** Defaults are a starting point, not a standard.
- **No live tailing.** Deliberate: reading a finished file is reproducible, and `--json` composes with whatever
  ships your logs.

## Licence

MIT — see [LICENSE](LICENSE).
