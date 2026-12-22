#!/usr/bin/env python3
"""Adaptive controller (Phase 2) - per-trial reset so each repeated trial is detected independently.
Run DURING Cells B and F only. Tails cowrie.json, flags an IP after N login attempts within a burst,
and resets that IP's state after RESET_GAP seconds of silence (i.e. between trials)."""
import json, time, os
from datetime import datetime, timezone

COWRIE_LOG = os.path.expanduser("~/cowrie-logs/cowrie.json")
ADAPT_LOG  = os.path.expanduser("~/capstone/adaptations.jsonl")
FAIL_THRESHOLD = 3     # login attempts from one IP within a burst -> adapt
RESET_GAP = 10         # seconds of silence from an IP -> next burst = new trial

def now():
    return datetime.now(timezone.utc).isoformat()

def parse_ts(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except Exception:
        return None

def record(event, ip, detail=""):
    rec = {"ts": now(), "event": event, "ip": ip, "detail": detail}
    with open(ADAPT_LOG, "a") as f:
        f.write(json.dumps(rec) + "\n")
    print(f"[{rec['ts']}] {event} ip={ip} {detail}")

def follow(path):
    while not os.path.exists(path):
        time.sleep(0.5)
    with open(path) as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.3)
                continue
            yield line

def main():
    print(f"[controller] watching {COWRIE_LOG} (threshold={FAIL_THRESHOLD}, reset_gap={RESET_GAP}s)")
    print(f"[controller] logging adaptations -> {ADAPT_LOG}")
    attempts, flagged, first_malicious, last_seen = {}, set(), {}, {}
    for line in follow(COWRIE_LOG):
        try:
            ev = json.loads(line)
        except Exception:
            continue
        eid = ev.get("eventid", "")
        ip = ev.get("src_ip", "?")
        ts = parse_ts(ev.get("timestamp")) or datetime.now(timezone.utc)

        # per-trial reset: a quiet gap means the previous attack ended
        prev = last_seen.get(ip)
        if prev and (ts - prev).total_seconds() > RESET_GAP:
            attempts.pop(ip, None)
            flagged.discard(ip)
            first_malicious.pop(ip, None)
        last_seen[ip] = ts

        # first malicious action per IP (per trial, after reset)
        if ip not in first_malicious and eid in (
            "cowrie.login.failed", "cowrie.login.success", "cowrie.command.input"):
            first_malicious[ip] = ev.get("timestamp", now())
            record("FIRST_MALICIOUS", ip, eid)

        # count login attempts (brute-force = many rapid attempts, pass or fail)
        if eid in ("cowrie.login.failed", "cowrie.login.success"):
            attempts[ip] = attempts.get(ip, 0) + 1
            if attempts[ip] >= FAIL_THRESHOLD and ip not in flagged:
                flagged.add(ip)
                record("ADAPTATION_TRIGGERED", ip,
                       f"bruteforce_detected_after_{attempts[ip]}_login_attempts")
                record("DETECTION", ip, "ip_flagged_hostile")

        if eid == "cowrie.command.input" and ip in flagged:
            record("POST_ADAPT_COMMAND", ip, ev.get("input", "")[:60])

if __name__ == "__main__":
    main()
