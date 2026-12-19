"""Tests for automatedlogparser. Stdlib only: python -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from automatedlogparser import (  # noqa: E402
    build_report, detect, format_text, parse_events, parse_line, parse_logs,
)

ROOT = Path(__file__).resolve().parent.parent


def fail(user, ip, minute=0, second=0, invalid=False):
    who = f"invalid user {user}" if invalid else user
    return (f"Dec 19 10:{minute:02d}:{second:02d} web01 sshd[1]: "
            f"Failed password for {who} from {ip} port 22 ssh2")


def ok(user, ip, minute=0, second=0):
    return (f"Dec 19 10:{minute:02d}:{second:02d} web01 sshd[1]: "
            f"Accepted password for {user} from {ip} port 22 ssh2")


def findings_of(data, **kw):
    return build_report(data, **kw)["findings"]


def kinds(data, **kw):
    return {f["detection"] for f in findings_of(data, **kw)}


class Parsing(unittest.TestCase):
    def test_sshd_failure(self):
        e = parse_line(fail("root", "203.0.113.50", 1, 2))
        self.assertEqual((e.user, e.ip, e.success), ("root", "203.0.113.50", False))
        self.assertEqual((e.timestamp.hour, e.timestamp.minute), (10, 1))

    def test_sshd_success(self):
        e = parse_line(ok("admin", "10.0.0.5"))
        self.assertTrue(e.success)

    def test_invalid_user_failure_counted_once(self):
        events = parse_events(fail("oracle", "192.0.2.1", invalid=True))
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0].invalid_user)

    def test_iso_timestamp(self):
        e = parse_line("2026-12-19T10:00:01Z host sshd[1]: Failed password "
                       "for root from 192.0.2.1 port 22 ssh2")
        self.assertEqual(e.timestamp.year, 2026)

    def test_generic_key_value(self):
        e = parse_line("Dec 19 10:00:01 app auth: login failed "
                       "user=alice src=192.0.2.9")
        self.assertEqual((e.user, e.ip, e.success), ("alice", "192.0.2.9", False))

    def test_non_auth_line_ignored(self):
        self.assertIsNone(parse_line("Dec 19 10:12:00 web01 CRON[1]: (root) CMD (backup)"))

    def test_empty_input(self):
        report = build_report("")
        self.assertEqual(report["summary"]["events_parsed"], 0)
        self.assertEqual(report["findings"], [])


class BruteForce(unittest.TestCase):
    def test_detected_at_threshold(self):
        data = "\n".join(fail("root", "203.0.113.50", 0, s) for s in range(0, 30, 5))
        self.assertIn("brute_force", kinds(data))

    def test_below_threshold_is_quiet(self):
        # Two typos then success is a normal morning, not an incident.
        data = "\n".join([fail("alice", "10.0.0.9", 0, 1),
                          fail("alice", "10.0.0.9", 0, 20),
                          ok("alice", "10.0.0.9", 1, 0)])
        self.assertEqual(findings_of(data), [])

    def test_spread_over_hours_is_not_a_window_burst(self):
        data = "\n".join(fail("root", "203.0.113.50", m, 0)
                         for m in (0, 20, 40))
        data += "\n" + "\n".join(
            f"Dec 19 11:{m:02d}:00 web01 sshd[1]: Failed password for root "
            f"from 203.0.113.50 port 22 ssh2" for m in (0, 20, 40))
        self.assertNotIn("brute_force", kinds(data))

    def test_privileged_account_scores_higher(self):
        root = findings_of("\n".join(
            fail("root", "203.0.113.50", 0, s) for s in range(0, 30, 5)))
        alice = findings_of("\n".join(
            fail("alice", "203.0.113.50", 0, s) for s in range(0, 30, 5)))
        self.assertGreater(root[0]["score"], alice[0]["score"])

    def test_mitre_mapping_present(self):
        f = findings_of("\n".join(
            fail("root", "203.0.113.50", 0, s) for s in range(0, 30, 5)))[0]
        self.assertEqual(f["mitre_technique"], "T1110.001")


class SprayingAndEnumeration(unittest.TestCase):
    def test_password_spraying(self):
        users = ["admin", "ubuntu", "oracle", "postgres", "git", "test"]
        data = "\n".join(fail(u, "198.51.100.23", i, 0)
                         for i, u in enumerate(users))
        found = kinds(data)
        self.assertIn("password_spraying", found)
        self.assertNotIn("brute_force", found)  # one try each: under lockout

    def test_many_users_many_tries_is_brute_force_not_spray(self):
        lines = []
        for u in ["a", "b", "c", "d", "e", "f"]:
            lines += [fail(u, "198.51.100.23", 0, s) for s in range(0, 30, 5)]
        self.assertNotIn("password_spraying", kinds("\n".join(lines)))

    def test_invalid_user_enumeration(self):
        users = ["oracle", "sap", "ftp", "backup", "nagios", "zabbix"]
        data = "\n".join(fail(u, "192.0.2.5", i, 0, invalid=True)
                         for i, u in enumerate(users))
        self.assertIn("invalid_user_enumeration", kinds(data))


class BurstAndSuccess(unittest.TestCase):
    def test_high_velocity_burst(self):
        lines = [fail("root", "203.0.113.99", 0, s) for s in range(25)]
        self.assertIn("high_velocity_burst", kinds("\n".join(lines)))

    def test_human_pace_is_not_a_burst(self):
        lines = [fail("root", "203.0.113.99", m, 0) for m in range(0, 50, 5)]
        self.assertNotIn("high_velocity_burst", kinds("\n".join(lines)))

    def test_success_after_failures(self):
        lines = [fail("bob", "192.0.2.77", 0, s) for s in (1, 20, 41, 59)]
        lines.append(ok("bob", "192.0.2.77", 1, 30))
        found = findings_of("\n".join(lines))
        self.assertIn("success_after_failures", {f["detection"] for f in found})
        top = [f for f in found if f["detection"] == "success_after_failures"][0]
        self.assertEqual(top["evidence"]["failures_before_success"], 4)
        self.assertEqual(top["mitre_technique"], "T1078")

    def test_success_from_other_ip_not_flagged(self):
        lines = [fail("bob", "192.0.2.77", 0, s) for s in (1, 20, 41, 59)]
        lines.append(ok("bob", "10.0.0.9", 1, 30))  # his usual workstation
        self.assertNotIn("success_after_failures", kinds("\n".join(lines)))

    def test_old_failures_do_not_taint_later_success(self):
        lines = [fail("bob", "192.0.2.77", 0, s) for s in (1, 20, 41, 59)]
        lines.append("Dec 19 12:30:00 web01 sshd[1]: Accepted password for "
                     "bob from 192.0.2.77 port 22 ssh2")
        self.assertNotIn("success_after_failures", kinds("\n".join(lines)))


class ReportingAndCli(unittest.TestCase):
    def test_sample_log_end_to_end(self):
        data = (ROOT / "samples" / "auth-sample.log").read_text()
        report = parse_logs(data)
        found = {f["detection"] for f in report["findings"]}
        self.assertEqual(found, {"brute_force", "password_spraying",
                                 "success_after_failures"})
        self.assertEqual(report["summary"]["failed_logins"], 20)
        # alice's two typos + success must not page anyone
        self.assertFalse(any(f["user"] == "alice" for f in report["findings"]))

    def test_findings_sorted_by_score(self):
        data = (ROOT / "samples" / "auth-sample.log").read_text()
        scores = [f["score"] for f in parse_logs(data)["findings"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_text_report_mentions_evidence(self):
        text = format_text(parse_logs("\n".join(
            fail("root", "203.0.113.50", 0, s) for s in range(0, 30, 5))))
        self.assertIn("SOC ALERT REPORT", text)
        self.assertIn("T1110.001", text)

    def test_cli_json_and_fail_on(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "automatedlogparser.py"),
             str(ROOT / "samples" / "auth-sample.log"),
             "--format", "json", "--fail-on", "HIGH"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        report = json.loads(proc.stdout)
        self.assertEqual(report["summary"]["findings"], 3)

    def test_cli_missing_file(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "automatedlogparser.py"),
             str(ROOT / "samples" / "nope.log")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("cannot read", proc.stderr)

    def test_detect_thresholds_configurable(self):
        data = "\n".join(fail("root", "203.0.113.50", 0, s) for s in (1, 10, 20))
        self.assertEqual(findings_of(data), [])
        self.assertIn("brute_force", kinds(data, brute_threshold=3))


if __name__ == "__main__":
    unittest.main()
