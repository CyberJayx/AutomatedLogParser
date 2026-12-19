# Security Policy

## Reporting a vulnerability

If you find a security issue in this project — for example a log line that
crashes the parser, or input that makes it misreport a finding — please open
a GitHub issue describing the input and the observed behaviour, or use
GitHub's private vulnerability reporting on this repository if it is enabled.

Please do not include real credentials, private keys, or production log data
containing personal information in a report. A redacted sample line that
reproduces the problem is enough.

## Scope notes

- This is a defensive triage tool. It reads log files you give it; it makes
  no network connections and sends no data anywhere.
- Detection thresholds are heuristics. A clean report means no known pattern
  crossed a threshold — it is not a guarantee that a log contains no attack.
- Sample logs in this repository are synthetic and use documentation IP
  ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
