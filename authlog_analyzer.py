#!/usr/bin/env python3
"""authlog_analyzer - detect SSH brute-force activity in Linux auth logs.

Parses sshd entries from /var/log/auth.log style files and flags:
  * brute force      - many failed logins from one IP in a short window
  * password spray   - one IP failing against many different usernames
  * possible compromise - a successful login from an IP that had failures

Defensive tool: run it only on logs you are authorized to analyze.
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
FAILED_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+|[0-9a-fA-F:]+) port \d+"
)
INVALID_RE = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.]+|[0-9a-fA-F:]+)")
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.]+|[0-9a-fA-F:]+) port \d+"
)


def parse_timestamp(text, year):
    return datetime.strptime(f"{year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")


def parse_log(lines, year):
    """Yield events: {time, kind ('fail'|'success'), user, ip}."""
    for line in lines:
        m = LINE_RE.match(line.rstrip("\n"))
        if not m:
            continue
        msg = m.group("msg")
        try:
            ts = parse_timestamp(m.group("ts"), year)
        except ValueError:
            continue
        fm = FAILED_RE.search(msg)
        if fm:
            yield {"time": ts, "kind": "fail", "user": fm.group("user"), "ip": fm.group("ip")}
            continue
        am = ACCEPTED_RE.search(msg)
        if am:
            yield {"time": ts, "kind": "success", "user": am.group("user"), "ip": am.group("ip")}


def max_in_window(times, window):
    """Largest number of timestamps falling within any `window` span (sorted input)."""
    best, start = 0, 0
    for end, t in enumerate(times):
        while t - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyze(events, threshold=5, window_minutes=5, spray_users=4):
    window = timedelta(minutes=window_minutes)
    fails = defaultdict(list)
    users_tried = defaultdict(set)
    successes = defaultdict(list)

    for e in events:
        if e["kind"] == "fail":
            fails[e["ip"]].append(e["time"])
            users_tried[e["ip"]].add(e["user"])
        else:
            successes[e["ip"]].append(e)

    findings = []
    for ip, times in fails.items():
        times.sort()
        burst = max_in_window(times, window)
        if burst >= threshold:
            findings.append({
                "type": "brute_force", "severity": "high" if burst >= threshold * 3 else "medium",
                "ip": ip, "failed_attempts": len(times), "peak_in_window": burst,
                "window_minutes": window_minutes,
                "first_seen": times[0].isoformat(), "last_seen": times[-1].isoformat(),
            })
        if len(users_tried[ip]) >= spray_users:
            findings.append({
                "type": "password_spray", "severity": "medium", "ip": ip,
                "distinct_usernames": len(users_tried[ip]),
                "usernames": sorted(users_tried[ip])[:10], "failed_attempts": len(times),
            })
        # A success after a run of failures from the same IP is the worst case.
        flagged_brute = burst >= threshold or len(users_tried[ip]) >= spray_users
        if flagged_brute:
            for s in successes.get(ip, []):
                if s["time"] >= times[0]:
                    findings.append({
                        "type": "possible_compromise", "severity": "critical", "ip": ip,
                        "user": s["user"], "time": s["time"].isoformat(),
                        "detail": "successful login after repeated failures from same IP",
                    })

    order = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["ip"]))
    return findings


def format_report(findings, total_events):
    lines = [f"Analyzed {total_events} SSH auth events - {len(findings)} finding(s)", ""]
    if not findings:
        lines.append("No suspicious activity detected.")
    for f in findings:
        tag = f"[{f['severity'].upper()}] {f['type']} from {f['ip']}"
        if f["type"] == "brute_force":
            lines.append(f"{tag}: {f['failed_attempts']} failures, "
                         f"{f['peak_in_window']} within {f['window_minutes']} min "
                         f"({f['first_seen']} -> {f['last_seen']})")
        elif f["type"] == "password_spray":
            lines.append(f"{tag}: tried {f['distinct_usernames']} usernames "
                         f"({', '.join(f['usernames'])})")
        else:
            lines.append(f"{tag}: user '{f['user']}' logged in at {f['time']} "
                         "after repeated failures - investigate immediately")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Detect SSH brute-force attempts in auth logs.")
    ap.add_argument("logfile", help="path to auth.log style file ('-' for stdin)")
    ap.add_argument("-n", "--threshold", type=int, default=5,
                    help="failed attempts within the window to flag (default 5)")
    ap.add_argument("-w", "--window", type=int, default=5, help="window in minutes (default 5)")
    ap.add_argument("--spray-users", type=int, default=4,
                    help="distinct usernames from one IP to flag spraying (default 4)")
    ap.add_argument("--year", type=int, default=datetime.now().year,
                    help="year of the log (syslog timestamps omit it)")
    ap.add_argument("-o", "--output", help="also write findings to a JSON file")
    args = ap.parse_args(argv)

    try:
        fh = sys.stdin if args.logfile == "-" else open(args.logfile, encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    with fh:
        events = list(parse_log(fh, args.year))

    findings = analyze(events, args.threshold, args.window, args.spray_users)
    print(format_report(findings, len(events)))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({"events_analyzed": len(events), "findings": findings}, f, indent=2)
        print(f"\nFindings saved to {args.output}")
    return 1 if any(f["severity"] in ("critical", "high") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
