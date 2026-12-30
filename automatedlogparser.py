#!/usr/bin/env python3
"""AutomatedLogParser: SOC authentication-log triage.

Parses SSH/auth-style logs (syslog ``sshd`` lines plus a few common generic
auth formats), then runs six explainable detections over the events:

* brute force           : many failures for one account from one source
* password spraying     : few failures each across many accounts, one source
* distributed credential stuffing: few failures each across many accounts
  from many sources at once, the botnet shape per-source rules miss
* invalid-user enumeration: probing which accounts exist
* success after failures: a login that succeeds shortly after repeated failures
* high-velocity burst   : failure rate no human typist produces

Every finding carries a severity score, the evidence counts behind it, and a
MITRE ATT&CK mapping, so an analyst can verify the alert instead of trusting
a black box. Standard library only.

This grew out of the original one-file script in this repository, which
counted "Failed password" lines per IP. ``parse_logs()`` is kept as the
entry point; it now returns a structured report instead of only printing.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+)"
USER = r"(?P<user>[A-Za-z0-9._\-]+)"

# sshd: "Failed password for root from 192.0.2.10 port 22 ssh2"
#       "Failed password for invalid user oracle from 192.0.2.10 port 22"
#       "Accepted password for admin from 10.0.0.5 port 22 ssh2"
SSHD_RE = re.compile(
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?" + USER +
    r" from " + IP + r" port \d+"
)
# Generic key=value auth lines, e.g.
# "auth: login failed user=alice src=192.0.2.10" / "login success user=bob ip=..."
GENERIC_RE = re.compile(
    r"login (?P<result>failed|failure|success|succeeded)\b[^ \n]*"
    r"(?:[^\n]*?\buser=" + USER + r")?"
    r"(?:[^\n]*?\b(?:src|ip|from)=" + IP + r")?",
    re.IGNORECASE,
)
# PAM style: "authentication failure; ... user=root rhost=192.0.2.10"
PAM_RE = re.compile(
    r"authentication failure\b[^\n]*?(?:\brhost=" + IP + r")?[^\n]*?(?:\buser=" + USER + r")?",
    re.IGNORECASE,
)
INVALID_USER_RE = re.compile(r"invalid user " + USER + r" from " + IP)

SYSLOG_TS_RE = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
)
ISO_TS_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


@dataclass
class Event:
    timestamp: datetime | None
    user: str | None
    ip: str | None
    success: bool
    invalid_user: bool = False
    raw: str = field(default="", repr=False)

    def sort_key(self):
        # Undated events keep file order relative to each other (stable sort
        # on a constant) and sort before dated ones.
        return self.timestamp or datetime.min


def _parse_timestamp(line: str, year: int) -> datetime | None:
    m = ISO_TS_RE.search(line)
    if m:
        text = m.group("ts").replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(text).replace(tzinfo=None)
        except ValueError:
            pass
    m = SYSLOG_TS_RE.search(line)
    if m:
        try:
            return datetime(year, MONTHS[m.group("mon")], int(m.group("day")),
                            int(m.group("h")), int(m.group("m")),
                            int(m.group("s")))
        except ValueError:
            return None
    return None


def parse_line(line: str, year: int | None = None) -> Event | None:
    """Parse one log line into an Event, or None if it is not an auth event."""
    year = year or datetime.now().year
    ts = _parse_timestamp(line, year)

    m = SSHD_RE.search(line)
    if m:
        return Event(ts, m.group("user"), m.group("ip"),
                     success=m.group("result") == "Accepted",
                     invalid_user="invalid user" in line, raw=line.strip())

    m = INVALID_USER_RE.search(line)
    if m and "Failed" not in line:
        # "Invalid user oracle from 192.0.2.10 port 22": sshd logs this
        # alongside the Failed line, so only count it standalone to avoid
        # double-counting one attempt.
        return Event(ts, m.group("user"), m.group("ip"), success=False,
                     invalid_user=True, raw=line.strip())

    m = PAM_RE.search(line)
    if m and (m.group("ip") or m.group("user")):
        return Event(ts, m.group("user"), m.group("ip"), success=False,
                     raw=line.strip())

    m = GENERIC_RE.search(line)
    if m and (m.group("ip") or m.group("user")):
        return Event(ts, m.group("user"), m.group("ip"),
                     success=m.group("result").lower() in ("success", "succeeded"),
                     raw=line.strip())
    return None


def parse_events(data: str, year: int | None = None) -> list[Event]:
    events = [e for line in data.splitlines()
              if (e := parse_line(line, year)) is not None]
    events.sort(key=Event.sort_key)
    return events


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------

MITRE = {
    "brute_force": ("T1110.001", "Brute Force: Password Guessing"),
    "password_spraying": ("T1110.003", "Brute Force: Password Spraying"),
    "distributed_credential_stuffing": (
        "T1110.004", "Brute Force: Credential Stuffing"),
    "success_after_failures": ("T1078", "Valid Accounts"),
    "high_velocity_burst": ("T1110", "Brute Force"),
    "invalid_user_enumeration": ("T1087", "Account Discovery"),
}


@dataclass
class Finding:
    detection: str
    severity: str            # LOW / MEDIUM / HIGH / CRITICAL
    score: int               # 0-100
    source_ip: str | None
    user: str | None
    summary: str
    evidence: dict
    mitre_technique: str
    mitre_name: str
    first_seen: str | None = None
    last_seen: str | None = None


def _severity(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def _finding(detection, score, ip, user, summary, evidence, events):
    score = max(0, min(100, int(score)))
    tech, name = MITRE[detection]
    stamps = [e.timestamp for e in events if e.timestamp]
    return Finding(
        detection=detection, severity=_severity(score), score=score,
        source_ip=ip, user=user, summary=summary, evidence=evidence,
        mitre_technique=tech, mitre_name=name,
        first_seen=min(stamps).isoformat() if stamps else None,
        last_seen=max(stamps).isoformat() if stamps else None,
    )


def _within(events, window: timedelta):
    """Yield (start_index, count) of the densest window in sorted events.

    Undated events cannot be windowed; they are treated as one window so
    small hand-pasted logs still analyse sensibly.
    """
    if not events:
        return 0, 0
    if any(e.timestamp is None for e in events):
        return 0, len(events)
    best_start, best_count, left = 0, 0, 0
    for right, event in enumerate(events):
        while event.timestamp - events[left].timestamp > window:
            left += 1
        if right - left + 1 > best_count:
            best_start, best_count = left, right - left + 1
    return best_start, best_count


def detect(events: list[Event], *, brute_threshold: int = 5,
           window_minutes: int = 10, spray_users: int = 5,
           burst_threshold: int = 20, burst_seconds: int = 60,
           success_failures: int = 3,
           success_window_minutes: int = 30,
           stuffing_window_minutes: int = 30,
           stuffing_sources: int = 5,
           stuffing_users: int = 10,
           stuffing_max_per_user: int = 3) -> list[Finding]:
    failures = [e for e in events if not e.success]
    successes = [e for e in events if e.success]
    window = timedelta(minutes=window_minutes)
    findings: list[Finding] = []

    by_ip_user: dict[tuple, list[Event]] = defaultdict(list)
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in failures:
        if e.ip:
            by_ip[e.ip].append(e)
            by_ip_user[(e.ip, e.user)].append(e)

    # 1. Brute force: many failures, one source, one account.
    for (ip, user), evs in sorted(by_ip_user.items()):
        start, count = _within(evs, window)
        if count >= brute_threshold:
            score = 45 + min(40, (count - brute_threshold) * 4)
            if user in ("root", "admin", "administrator"):
                score += 10
            findings.append(_finding(
                "brute_force", score, ip, user,
                f"{count} failed logins for '{user}' from {ip} "
                f"within {window_minutes} minutes",
                {"failures_in_window": count, "total_failures": len(evs),
                 "window_minutes": window_minutes,
                 "threshold": brute_threshold},
                evs[start:start + count]))

    # 2. Password spraying: one source, many accounts, few tries each:
    #    the shape that stays under per-account lockout thresholds.
    for ip, evs in sorted(by_ip.items()):
        per_user: dict[str, int] = defaultdict(int)
        for e in evs:
            if e.user:
                per_user[e.user] += 1
        distinct = len(per_user)
        max_per_user = max(per_user.values(), default=0)
        if distinct >= spray_users and max_per_user < brute_threshold:
            score = 50 + min(35, (distinct - spray_users) * 5)
            findings.append(_finding(
                "password_spraying", score, ip, None,
                f"{ip} tried {distinct} different accounts "
                f"({len(evs)} failures, max {max_per_user} per account)",
                {"distinct_users": distinct, "total_failures": len(evs),
                 "max_failures_per_user": max_per_user,
                 "users": sorted(per_user)},
                evs))

    # 3. High-velocity burst: rate no human produces, whatever the target.
    for ip, evs in sorted(by_ip.items()):
        start, count = _within(evs, timedelta(seconds=burst_seconds))
        dated = all(e.timestamp for e in evs)
        if dated and count >= burst_threshold:
            findings.append(_finding(
                "high_velocity_burst", 70 + min(25, count - burst_threshold),
                ip, None,
                f"{count} failed logins from {ip} within "
                f"{burst_seconds} seconds: automated tooling pace",
                {"failures_in_window": count,
                 "window_seconds": burst_seconds,
                 "threshold": burst_threshold},
                evs[start:start + count]))

    # 4. Invalid-user enumeration: probing which accounts exist.
    for ip, evs in sorted(by_ip.items()):
        invalid = [e for e in evs if e.invalid_user]
        users = sorted({e.user for e in invalid if e.user})
        if len(users) >= spray_users:
            findings.append(_finding(
                "invalid_user_enumeration", 40 + min(30, len(users) * 3),
                ip, None,
                f"{ip} probed {len(users)} non-existent accounts",
                {"invalid_users": users, "attempts": len(invalid)},
                invalid))

    # 5. Success after failures: the one that pages somebody. A success for
    #    the same account from the same source shortly after repeated
    #    failures may be the guess that worked: or a user who finally
    #    remembered their password, which is why evidence is attached.
    for ok in successes:
        prior = [e for e in by_ip_user.get((ok.ip, ok.user), [])
                 if ok.timestamp is None or e.timestamp is None
                 or ok.timestamp - timedelta(
                     minutes=success_window_minutes)
                 <= e.timestamp <= ok.timestamp]
        if len(prior) >= success_failures:
            findings.append(_finding(
                "success_after_failures", 80 + min(15, len(prior)),
                ok.ip, ok.user,
                f"'{ok.user}' logged in from {ok.ip} after "
                f"{len(prior)} failed attempts: verify this was the user",
                {"failures_before_success": len(prior),
                 "window_minutes": success_window_minutes},
                prior + [ok]))

    # 6. Distributed credential stuffing: many sources, many accounts, a
    #    low failure rate per account. Each source stays under per-source
    #    spraying thresholds and each account stays under lockout, so the
    #    shape is only visible aggregated across all sources. The
    #    per-account cap keeps classic brute force from double-firing
    #    here, and the distinct-source floor keeps single-source spraying
    #    in its own detection. An occasional success for a targeted
    #    account inside the window is the stuffed credential that worked,
    #    so it boosts the score.
    stuffing_failures = [e for e in failures if e.ip and e.user]
    if stuffing_failures:
        stuffing_window = timedelta(minutes=stuffing_window_minutes)
        if any(e.timestamp is None for e in stuffing_failures):
            # Undated events cannot be windowed; treat as one window,
            # same convention as _within().
            candidate_windows = [stuffing_failures]
        else:
            candidate_windows = [
                [e for e in stuffing_failures
                 if anchor.timestamp <= e.timestamp
                 <= anchor.timestamp + stuffing_window]
                for anchor in stuffing_failures
            ]
        best = None  # (sort key, window events, metrics, per_user, hot)
        for raw_window in candidate_windows:
            # High-rate guard: an account hammered just outside a
            # sub-window must not launder brute force into stuffing.
            # Accounts over the per-account cap in the surrounding
            # horizon (one window either side; the whole log when
            # undated) are excluded, and the remaining low-rate
            # accounts must still clear every floor on their own.
            stamps = [e.timestamp for e in raw_window if e.timestamp]
            if stamps:
                horizon = [e for e in stuffing_failures
                           if e.timestamp is not None
                           and min(stamps) - stuffing_window <= e.timestamp
                           <= max(stamps) + stuffing_window]
            else:
                horizon = stuffing_failures
            horizon_per_user: dict[str, int] = defaultdict(int)
            for e in horizon:
                horizon_per_user[e.user] += 1
            hot_users = sorted(
                u for u, c in horizon_per_user.items()
                if c > stuffing_max_per_user
                and any(e.user == u for e in raw_window))
            window_events = [e for e in raw_window
                             if horizon_per_user[e.user]
                             <= stuffing_max_per_user]
            per_user: dict[str, int] = defaultdict(int)
            for e in window_events:
                per_user[e.user] += 1
            metrics = {
                "distinct_sources": len({e.ip for e in window_events}),
                "distinct_users": len(per_user),
                "failures_in_window": len(window_events),
                "max_failures_per_user": max(per_user.values(), default=0),
            }
            if (metrics["distinct_sources"] >= stuffing_sources
                    and metrics["distinct_users"] >= stuffing_users
                    and metrics["max_failures_per_user"]
                    <= stuffing_max_per_user):
                key = (metrics["distinct_users"],
                       metrics["distinct_sources"],
                       metrics["failures_in_window"])
                if best is None or key > best[0]:
                    best = (key, window_events, metrics, per_user, hot_users)
        if best is not None:
            _, window_events, metrics, per_user, hot_users = best
            targeted = set(per_user)
            stamps = [e.timestamp for e in window_events if e.timestamp]
            window_successes = [
                e for e in successes if e.user in targeted and (
                    e.timestamp is None or not stamps
                    or min(stamps) <= e.timestamp
                    <= min(stamps) + stuffing_window)
            ]
            invalid_share = (
                sum(1 for e in window_events if e.invalid_user)
                / len(window_events))
            score = 55
            factors = ["base 55: distributed low-rate shape"]
            extra_sources = metrics["distinct_sources"] - stuffing_sources
            if extra_sources:
                points = min(15, extra_sources * 2)
                score += points
                factors.append(f"+{points}: {extra_sources} sources over "
                               f"the {stuffing_sources} floor")
            extra_users = metrics["distinct_users"] - stuffing_users
            if extra_users:
                points = min(15, extra_users)
                score += points
                factors.append(f"+{points}: {extra_users} accounts over "
                               f"the {stuffing_users} floor")
            if invalid_share >= 0.3:
                score += 5
                factors.append("+5: high invalid-user share "
                               f"({invalid_share:.0%})")
            if window_successes:
                points = 20 if len(window_successes) >= 3 else 15
                score += points
                factors.append(
                    f"+{points}: {len(window_successes)} success(es) for "
                    "targeted accounts in window, a stuffed credential "
                    "may have worked")
            summary = (
                f"{metrics['failures_in_window']} failures across "
                f"{metrics['distinct_sources']} sources and "
                f"{metrics['distinct_users']} accounts within "
                f"{stuffing_window_minutes} minutes, max "
                f"{metrics['max_failures_per_user']} per account: "
                "distributed credential stuffing shape")
            if window_successes:
                summary += (f"; {len(window_successes)} targeted "
                            "account(s) logged in during the window")
            findings.append(_finding(
                "distributed_credential_stuffing", score, None, None,
                summary,
                {**metrics,
                 "window_minutes": stuffing_window_minutes,
                 "invalid_user_share": round(invalid_share, 3),
                 "successes_in_window": len(window_successes),
                 "successful_users": sorted(
                     {e.user for e in window_successes}),
                 "sources": sorted({e.ip for e in window_events}),
                 "users": sorted(per_user),
                 "excluded_high_rate_users": hot_users,
                 "thresholds": {
                     "min_sources": stuffing_sources,
                     "min_users": stuffing_users,
                     "max_failures_per_user": stuffing_max_per_user,
                 },
                 "score_factors": factors},
                window_events + window_successes))

    findings.sort(key=lambda f: (-f.score, f.detection,
                                 f.source_ip or "", f.user or ""))
    return findings


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def build_report(data: str, **detect_kwargs) -> dict:
    events = parse_events(data)
    findings = detect(events, **detect_kwargs)
    failures = [e for e in events if not e.success]
    return {
        "summary": {
            "events_parsed": len(events),
            "failed_logins": len(failures),
            "successful_logins": len(events) - len(failures),
            "distinct_source_ips": len({e.ip for e in events if e.ip}),
            "distinct_users": len({e.user for e in events if e.user}),
            "findings": len(findings),
            "highest_severity": findings[0].severity if findings else "NONE",
        },
        "findings": [asdict(f) for f in findings],
    }


def format_text(report: dict) -> str:
    s = report["summary"]
    lines = [
        "--- SOC ALERT REPORT: AUTHENTICATION LOG TRIAGE ---",
        f"Events parsed: {s['events_parsed']} "
        f"({s['failed_logins']} failed, {s['successful_logins']} successful) | "
        f"sources: {s['distinct_source_ips']} | users: {s['distinct_users']}",
        f"Findings: {s['findings']} | highest severity: {s['highest_severity']}",
        "",
    ]
    if not report["findings"]:
        lines.append("No detection thresholds crossed. "
                     "That means no known pattern matched, not that the "
                     "log is guaranteed clean.")
    for f in report["findings"]:
        lines.append(
            f"[{f['severity']}] {f['score']}/100 {f['detection']} "
            f"({f['mitre_technique']} {f['mitre_name']})")
        lines.append(f"  {f['summary']}")
        if f["first_seen"]:
            lines.append(f"  first: {f['first_seen']}  last: {f['last_seen']}")
        lines.append(f"  evidence: {json.dumps(f['evidence'], sort_keys=True)}")
    return "\n".join(lines)


def parse_logs(data: str, **detect_kwargs) -> dict:
    """Original entry point, kept: analyse log text, return the report.

    The first version of this script printed a per-IP count. It now returns
    the structured report; use ``format_text(parse_logs(data))`` for the
    human-readable version, or run the CLI.
    """
    return build_report(data, **detect_kwargs)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="automatedlogparser",
        description="Triage SSH/auth logs for brute force, password "
                    "spraying, distributed credential stuffing, and "
                    "success-after-failures patterns.")
    ap.add_argument("logfile", nargs="?",
                    help="log file to analyse (default: read stdin)")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--threshold", type=int, default=5,
                    help="failures per account/source that count as brute "
                         "force (default 5)")
    ap.add_argument("--window-minutes", type=int, default=10,
                    help="detection window in minutes (default 10)")
    ap.add_argument("--min-severity",
                    choices=tuple(SEVERITY_RANK), default="LOW",
                    help="only report findings at or above this severity")
    ap.add_argument("--fail-on", choices=tuple(SEVERITY_RANK),
                    help="exit 2 if any finding reaches this severity "
                         "(for cron/CI alerting)")
    args = ap.parse_args(argv)

    if args.logfile:
        try:
            data = Path(args.logfile).read_text(errors="replace")
        except OSError as exc:
            print(f"error: cannot read {args.logfile}: {exc}", file=sys.stderr)
            return 1
    else:
        data = sys.stdin.read()

    report = build_report(data, brute_threshold=args.threshold,
                          window_minutes=args.window_minutes)
    floor = SEVERITY_RANK[args.min_severity]
    report["findings"] = [f for f in report["findings"]
                          if SEVERITY_RANK[f["severity"]] >= floor]
    report["summary"]["findings"] = len(report["findings"])
    report["summary"]["highest_severity"] = (
        report["findings"][0]["severity"] if report["findings"] else "NONE")

    print(json.dumps(report, indent=2) if args.format == "json"
          else format_text(report))

    if args.fail_on and any(
            SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK[args.fail_on]
            for f in report["findings"]):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
