# authlog-analyzer

A defensive tool that scans Linux SSH authentication logs (`/var/log/auth.log` style) and detects brute-force activity. Pure Python, standard library only, no dependencies.

> Run it only on logs you are authorized to analyze. The included `sample_auth.log` is **synthetic**, written for demonstration, and uses reserved documentation IP ranges.

## What it detects
| Finding | Meaning | Severity |
|---|---|---|
| `brute_force` | Many failed logins from one IP inside a short time window | medium / high |
| `password_spray` | One IP failing against many different usernames | medium |
| `possible_compromise` | A successful login from an IP that was brute-forcing | **critical** |

Detection uses a sliding time window, so slow failures spread over hours (normal typos) are not flagged, while bursts are.

## Usage
Requires Python 3.8+.

```bash
python authlog_analyzer.py <logfile> [-n THRESHOLD] [-w MINUTES] [--spray-users N] [--year YYYY] [-o FILE]
```

| Option | Description | Default |
|---|---|---|
| `-n, --threshold` | Failures within the window to flag | `5` |
| `-w, --window` | Window size in minutes | `5` |
| `--spray-users` | Distinct usernames from one IP to flag spraying | `4` |
| `--year` | Log year (syslog timestamps omit it) | current year |
| `-o, --output` | Also save findings as JSON | none |

Use `-` as the logfile to read from stdin, for example `sudo cat /var/log/auth.log | python authlog_analyzer.py -`.

The exit code is `1` if any high or critical finding exists, so it can be used in scripts and cron alerts.

### Example
```bash
python authlog_analyzer.py sample_auth.log --year 2026
```

```
Analyzed 16 SSH auth events - 4 finding(s)

[CRITICAL] possible_compromise from 203.0.113.45: user 'root' logged in at 2026-10-14T02:44:24 after repeated failures - investigate immediately
[MEDIUM] brute_force from 198.51.100.7: 5 failures, 5 within 5 min (2026-10-14T03:05:31 -> 2026-10-14T03:07:50)
[MEDIUM] password_spray from 198.51.100.7: tried 5 usernames (admin, guest, oracle, test, ubuntu)
[MEDIUM] brute_force from 203.0.113.45: 7 failures, 7 within 5 min (2026-10-14T02:44:10 -> 2026-10-14T02:44:22)
```

Note that `alice` mistyping her password once and then logging in is correctly **not** flagged.

## Tests
```bash
python -m unittest -v
```
Covers parsing, the sliding window, false-positive cases (slow failures, a login from a different IP), and each detection type.

## Limitations and ideas
- Parses sshd lines in classic syslog format only (not journald JSON or other services).
- Detection is per source IP, so a distributed attack from many IPs is not correlated.
- Possible next steps: GeoIP enrichment, `journalctl` input, web server log support, and auto-generating `fail2ban` / firewall block rules.

## Why I built it
Penetration testers need to understand what an attack looks like from the defender's side. Writing the detector made me think about how noisy or quiet an attack has to be to evade the thresholds.

## License
MIT
