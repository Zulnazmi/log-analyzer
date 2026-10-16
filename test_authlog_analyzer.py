import unittest
from datetime import datetime, timedelta

import authlog_analyzer as a

YEAR = 2026


def fail(ts, user, ip, invalid=False):
    inv = "invalid user " if invalid else ""
    return f"{ts} h sshd[1]: Failed password for {inv}{user} from {ip} port 22 ssh2"


def ok(ts, user, ip):
    return f"{ts} h sshd[1]: Accepted password for {user} from {ip} port 22 ssh2"


def run(lines, **kw):
    return a.analyze(list(a.parse_log(lines, YEAR)), **kw)


class ParseTests(unittest.TestCase):
    def test_parses_fail_success_and_ignores_noise(self):
        lines = [
            fail("Oct 14 02:44:10", "root", "1.2.3.4"),
            ok("Oct 14 02:44:20", "root", "1.2.3.4"),
            "Oct 14 02:44:30 h CRON[9]: unrelated line",
            "garbage",
        ]
        events = list(a.parse_log(lines, YEAR))
        self.assertEqual([e["kind"] for e in events], ["fail", "success"])

    def test_invalid_user_extracted(self):
        events = list(a.parse_log([fail("Oct 14 02:44:10", "bob", "1.2.3.4", invalid=True)], YEAR))
        self.assertEqual(events[0]["user"], "bob")

    def test_single_digit_day_padding(self):
        events = list(a.parse_log([fail("Oct  4 02:44:10", "x", "1.2.3.4")], YEAR))
        self.assertEqual(events[0]["time"].day, 4)


class DetectionTests(unittest.TestCase):
    def test_brute_force_flagged(self):
        lines = [fail(f"Oct 14 02:44:{s:02d}", "root", "9.9.9.9") for s in range(0, 12, 2)]
        f = run(lines, threshold=5)
        self.assertEqual([x["type"] for x in f], ["brute_force"])

    def test_slow_failures_not_flagged(self):
        lines = [fail(f"Oct 14 0{h}:00:00", "root", "9.9.9.9") for h in range(1, 7)]
        self.assertEqual(run(lines, threshold=5, window_minutes=5), [])

    def test_below_threshold_not_flagged(self):
        lines = [fail("Oct 14 08:15:09", "alice", "5.5.5.5"), ok("Oct 14 08:15:30", "alice", "5.5.5.5")]
        self.assertEqual(run(lines), [])

    def test_password_spray_flagged(self):
        users = ["a", "b", "c", "d"]
        lines = [fail(f"Oct 14 03:0{i}:00", u, "7.7.7.7", True) for i, u in enumerate(users)]
        types = [x["type"] for x in run(lines, threshold=99)]
        self.assertEqual(types, ["password_spray"])

    def test_compromise_after_brute_force_is_critical(self):
        lines = [fail(f"Oct 14 02:44:{s:02d}", "root", "9.9.9.9") for s in range(0, 12, 2)]
        lines.append(ok("Oct 14 02:44:30", "root", "9.9.9.9"))
        f = run(lines, threshold=5)
        self.assertEqual(f[0]["type"], "possible_compromise")
        self.assertEqual(f[0]["severity"], "critical")

    def test_success_from_other_ip_not_flagged(self):
        lines = [fail(f"Oct 14 02:44:{s:02d}", "root", "9.9.9.9") for s in range(0, 12, 2)]
        lines.append(ok("Oct 14 02:44:30", "root", "8.8.8.8"))
        self.assertNotIn("possible_compromise", [x["type"] for x in run(lines, threshold=5)])


class WindowTests(unittest.TestCase):
    def test_max_in_window(self):
        base = datetime(2026, 1, 1)
        times = [base + timedelta(seconds=s) for s in (0, 10, 20, 4000, 4010)]
        self.assertEqual(a.max_in_window(times, timedelta(minutes=5)), 3)


if __name__ == "__main__":
    unittest.main()
