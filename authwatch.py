"""Detect suspicious SSH login activity in OpenSSH auth logs."""
import argparse, re
from collections import defaultdict, deque
from datetime import datetime, timedelta

LINE = re.compile(r"^(\w{3}\s+\d+ [\d:]{8}) .*sshd\[\d+\]: (Failed|Accepted) \w+ for (?:invalid user )?(\S+) from (\S+)")

def parse(lines, year=2026):
    for line in lines:
        m = LINE.match(line)
        if m:
            ts, result, user, ip = m.groups()
            yield datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S"), result == "Accepted", user, ip

def detect(events, window=timedelta(minutes=5), threshold=5, spray_users=4):
    recent, alerts = defaultdict(deque), {}
    for ts, ok, user, ip in events:
        q = recent[ip]
        while q and ts - q[0][0] > window:
            q.popleft()
        if ok:
            if len(q) >= threshold:
                alerts.setdefault((ip, "success_after_failures"), (ts, f"login as {user} after {len(q)} failures"))
            continue
        q.append((ts, user))
        users = {u for _, u in q}
        if len(users) >= spray_users:
            alerts.setdefault((ip, "password_spray"), (ts, f"{len(users)} usernames tried"))
        elif len(q) >= threshold:
            alerts.setdefault((ip, "brute_force"), (ts, f"{len(q)} failures"))
    return alerts

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=5)
    a = ap.parse_args()
    with open(a.logfile) as f:
        found = detect(parse(f), threshold=a.threshold)
    for (ip, kind), (ts, info) in sorted(found.items(), key=lambda x: x[1][0]):
        print(f"{ts}  {kind:24} {ip:15} {info}")
    print(f"{len(found)} alert(s)")
