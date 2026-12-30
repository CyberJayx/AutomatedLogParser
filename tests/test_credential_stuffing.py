"""Tests for distributed credential stuffing (MITRE T1110.004).

Stdlib only: python -m unittest discover -s tests
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from automatedlogparser import build_report  # noqa: E402


def fail(user, ip, minute=0, second=0, invalid=False):
    who = f"invalid user {user}" if invalid else user
    return (f"Dec 19 10:{minute:02d}:{second:02d} web01 sshd[1]: "
            f"Failed password for {who} from {ip} port 22 ssh2")


def ok(user, ip, minute=0, second=0):
    return (f"Dec 19 10:{minute:02d}:{second:02d} web01 sshd[1]: "
            f"Accepted password for {user} from {ip} port 22 ssh2")


def stuffing_lines(sources=6, users_per_source=2, tries=2):
    """Low-rate distributed shape: each source touches few accounts,
    each account fails few times, nobody crosses per-source or
    per-account thresholds."""
    lines = []
    minute = 0
    for s in range(sources):
        ip = f"192.0.2.{10 + s}"
        for u in range(users_per_source):
            user = f"user{s * users_per_source + u:02d}"
            for _ in range(tries):
                lines.append(fail(user, ip, minute % 25, (minute * 7) % 60))
                minute += 1
    return lines


def stuffing_finding(data, **kw):
    found = [f for f in build_report(data, **kw)["findings"]
             if f["detection"] == "distributed_credential_stuffing"]
    return found[0] if found else None


class DistributedCredentialStuffing(unittest.TestCase):
    def test_fires_on_distributed_low_rate_shape(self):
        finding = stuffing_finding("\n".join(stuffing_lines()))
        self.assertIsNotNone(finding)
        self.assertEqual(finding["mitre_technique"], "T1110.004")
        self.assertIsNone(finding["source_ip"])  # aggregated, not one source

    def test_evidence_fields(self):
        finding = stuffing_finding("\n".join(stuffing_lines()))
        ev = finding["evidence"]
        self.assertEqual(ev["distinct_sources"], 6)
        self.assertEqual(ev["distinct_users"], 12)
        self.assertEqual(ev["failures_in_window"], 24)
        self.assertEqual(ev["max_failures_per_user"], 2)
        self.assertEqual(ev["invalid_user_share"], 0.0)
        self.assertEqual(ev["successes_in_window"], 0)
        self.assertEqual(ev["window_minutes"], 30)
        self.assertTrue(ev["score_factors"])

    def test_single_source_spraying_does_not_fire_stuffing(self):
        # One source, 12 accounts, low rate: that is password spraying,
        # not distributed stuffing.
        lines = [fail(f"user{u:02d}", "198.51.100.23", u, 0)
                 for u in range(12)]
        data = "\n".join(lines)
        self.assertIsNone(stuffing_finding(data))
        kinds = {f["detection"] for f in build_report(data)["findings"]}
        self.assertIn("password_spraying", kinds)

    def test_brute_force_shape_does_not_fire_stuffing(self):
        # Many sources and accounts, but each account hammered 6 times:
        # per-account rate is too high for stuffing, brute force owns it.
        lines = []
        for s in range(6):
            for u in range(2):
                user = f"user{s * 2 + u:02d}"
                lines += [fail(user, f"192.0.2.{10 + s}", m, 0)
                          for m in range(6)]
        data = "\n".join(lines)
        self.assertIsNone(stuffing_finding(data))
        kinds = {f["detection"] for f in build_report(data)["findings"]}
        self.assertIn("brute_force", kinds)

    def test_success_for_targeted_account_boosts_score(self):
        base = stuffing_finding("\n".join(stuffing_lines()))
        lines = stuffing_lines()
        lines.append(ok("user03", "203.0.113.200", 26, 0))
        boosted = stuffing_finding("\n".join(lines))
        self.assertEqual(boosted["evidence"]["successes_in_window"], 1)
        self.assertEqual(boosted["evidence"]["successful_users"], ["user03"])
        self.assertGreater(boosted["score"], base["score"])
        self.assertLessEqual(boosted["score"], 100)

    def test_invalid_user_share_reported_and_scored(self):
        lines = []
        for s in range(6):
            for u in range(2):
                user = f"ghost{s * 2 + u:02d}"
                lines += [fail(user, f"192.0.2.{10 + s}", s, u * 10,
                               invalid=True) for _ in range(2)]
        finding = stuffing_finding("\n".join(lines))
        self.assertIsNotNone(finding)
        self.assertEqual(finding["evidence"]["invalid_user_share"], 1.0)

    def test_spread_beyond_window_does_not_fire(self):
        # Same volume, but one source per hour: no 30-minute window
        # holds 5 sources.
        lines = []
        for s in range(6):
            for u in range(2):
                user = f"user{s * 2 + u:02d}"
                lines += [
                    f"Dec 19 {8 + s:02d}:0{m}:00 web01 sshd[1]: Failed "
                    f"password for {user} from 192.0.2.{10 + s} "
                    "port 22 ssh2"
                    for m in range(2)
                ]
        self.assertIsNone(stuffing_finding("\n".join(lines)))

    def test_undated_events_treated_as_one_window(self):
        lines = []
        for s in range(6):
            for u in range(2):
                user = f"user{s * 2 + u:02d}"
                lines += [
                    f"Failed password for {user} from 192.0.2.{10 + s} "
                    "port 22 ssh2"
                    for _ in range(2)
                ]
        finding = stuffing_finding("\n".join(lines))
        self.assertIsNotNone(finding)
        self.assertEqual(finding["evidence"]["distinct_sources"], 6)
        self.assertIsNone(finding["first_seen"])

    def test_thresholds_configurable(self):
        data = "\n".join(stuffing_lines(sources=4, users_per_source=3))
        self.assertIsNone(stuffing_finding(data))  # 4 sources < 5 floor
        self.assertIsNotNone(stuffing_finding(data, stuffing_sources=4))


if __name__ == "__main__":
    unittest.main()
