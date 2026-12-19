# AutomatedLogParser — SOC Authentication Log Triage

A small, dependency-free Python CLI that reads SSH/auth-style logs and flags
the login-attack patterns a SOC analyst actually triages: brute force,
password spraying, account enumeration, high-velocity bursts, and the one
that matters most — a **successful login after repeated failures**.

Every finding shows its evidence (counts, window, first/last seen) and its
MITRE ATT&CK mapping, so you can verify the alert instead of trusting a score.

> This project started as a one-file script that counted "Failed password"
> lines per IP. It has been grown into a tested triage tool; `parse_logs()`
> is still the entry point, it just returns a structured report now.

## Demo

Against the bundled sample (`samples/auth-sample.log` — synthetic log using
documentation IP ranges, with one brute-force source, one password sprayer,
one success-after-failures, and normal user typos that should *not* alert):

```text
$ python3 automatedlogparser.py samples/auth-sample.log
--- SOC ALERT REPORT: AUTHENTICATION LOG TRIAGE ---
Events parsed: 24 (20 failed, 4 successful) | sources: 5 | users: 10
Findings: 3 | highest severity: HIGH

[HIGH] 84/100 success_after_failures (T1078 Valid Accounts)
  'bob' logged in from 192.0.2.77 after 4 failed attempts — verify this was the user
  first: 2026-12-19T10:08:01  last: 2026-12-19T10:09:30
  evidence: {"failures_before_success": 4, "window_minutes": 30}
[HIGH] 67/100 brute_force (T1110.001 Brute Force: Password Guessing)
  8 failed logins for 'root' from 203.0.113.50 within 10 minutes
  first: 2026-12-19T10:01:01  last: 2026-12-19T10:01:22
  evidence: {"failures_in_window": 8, "threshold": 5, "total_failures": 8, "window_minutes": 10}
[MEDIUM] 55/100 password_spraying (T1110.003 Brute Force: Password Spraying)
  198.51.100.23 tried 6 different accounts (6 failures, max 1 per account)
  first: 2026-12-19T10:03:40  last: 2026-12-19T10:06:22
  evidence: {"distinct_users": 6, "max_failures_per_user": 1, "total_failures": 6, "users": ["admin", "git", "oracle", "postgres", "test", "ubuntu"]}
```

Note what is *not* in the report: `alice` mistyped her password twice and
then logged in. That is a normal morning, not an incident — the thresholds
are tuned so routine typos stay quiet.

## Usage

```bash
python3 automatedlogparser.py /var/log/auth.log          # text report
python3 automatedlogparser.py /var/log/auth.log --format json
cat auth.log | python3 automatedlogparser.py             # stdin
python3 automatedlogparser.py auth.log --threshold 8 --window-minutes 15
python3 automatedlogparser.py auth.log --min-severity HIGH
python3 automatedlogparser.py auth.log --fail-on HIGH    # exit 2 → cron/CI alerting
```

Requires Python 3.10+. No third-party packages.

As a library:

```python
from automatedlogparser import parse_logs, format_text

report = parse_logs(open("auth.log").read())
print(format_text(report))
```

## Detections

| Detection | Logic (defaults) | MITRE ATT&CK |
|---|---|---|
| `brute_force` | ≥5 failures, one source → one account, within 10 min; privileged accounts (`root`/`admin`) score higher | T1110.001 Password Guessing |
| `password_spraying` | ≥5 distinct accounts from one source, each below the brute-force threshold — the shape that dodges per-account lockouts | T1110.003 Password Spraying |
| `invalid_user_enumeration` | ≥5 non-existent accounts probed from one source | T1087 Account Discovery |
| `high_velocity_burst` | ≥20 failures from one source within 60 s — automated pace, whatever the target | T1110 Brute Force |
| `success_after_failures` | A success for an account/source with ≥3 failures in the prior 30 min | T1078 Valid Accounts |

Severity is a 0–100 heuristic score (LOW / MEDIUM / HIGH / CRITICAL) driven
by volume over threshold and account privilege. It is a triage ordering,
not a probability — the evidence block is there so an analyst can disagree.

## Input formats

- OpenSSH `sshd` syslog lines (`Failed`/`Accepted password for …`, including
  `invalid user` variants), syslog or ISO-8601 timestamps
- PAM `authentication failure; … rhost=… user=…` lines
- Generic `login failed|success user=… src=…` key=value lines

Unrecognised lines are ignored, not guessed at.

## Tests

```bash
python3 -m unittest discover -s tests
```

26 tests: each detection, its false-positive neighbours (typos, slow-drip
failures spread over hours, success from a different IP, stale failures),
parsing variants, and the CLI contract (JSON output, `--fail-on` exit code,
missing-file handling). CI runs the suite on Python 3.10–3.12
(`.github/workflows/tests.yml`; the workflow activates once pushed).

## Limitations — read before trusting it

- **Heuristic thresholds, not learned detection.** A patient attacker under
  the thresholds, or distributed across many IPs, will not alert. Tune
  `--threshold`/`--window-minutes` to your environment's baseline.
- **No geo/ASN/reputation enrichment.** "Impossible travel" needs location
  data this tool deliberately does not fetch; burst rate is the offline
  proxy included here.
- **Syslog timestamps carry no year**; the current year is assumed, so a
  December log analysed in January will misorder across the boundary.
  ISO-8601 timestamps are handled exactly.
- **Success-after-failures is a verify-me alert**, not proof of compromise:
  users do eventually remember their passwords.
- Single-host, single-file analysis. For fleet-wide correlation, feed the
  JSON output into your SIEM or use a real log pipeline (Wazuh, Sigma
  rules over your indexer) — this tool is for fast triage and learning
  how the detections work.

## Roadmap

- [ ] Windows Event Log (4625/4624) XML/JSON input
- [ ] Per-source baseline mode: alert on deviation from a source's own history
- [ ] Sigma rule export of the five detections for SIEM use
- [ ] Optional GeoIP enrichment behind a flag (off by default, no network calls otherwise)
