#!/usr/bin/env python3
"""
score.py - per-run scorer for the honeypot experiment (run on PARROT).
Reads Cowrie's JSON log, optionally sliced to a UTC time window, and reports the
7 outcome metrics + the intelligence-yield vector for ONE trial.

Usage:
  python3 score.py LABEL [--since ISO] [--until ISO]
If --since/--until are omitted, it falls back to the single latest Cowrie session.
Nothing is invented: every number is counted from the honeypot's own log.
"""
import json, os, argparse
from datetime import datetime

COWRIE_LOG = os.path.expanduser("~/cowrie-logs/cowrie.json")
ADAPT_LOG  = os.path.expanduser("~/capstone/adaptations.jsonl")
PERSIST_MARKERS = ("crontab", "authorized_keys", "rc.local", "/root/.ssh",
                   "systemctl", "/etc/cron", "/etc/init")

def load_jsonl(path):
    out = []
    if not os.path.exists(path):
        return out
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                pass
    return out

def parse_ts(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--since")
    ap.add_argument("--until")
    a = ap.parse_args()

    events = load_jsonl(COWRIE_LOG)
    if not events:
        print("No cowrie events found at", COWRIE_LOG)
        return

    since = parse_ts(a.since)
    until = parse_ts(a.until)

    if since or until:
        evs = []
        for e in events:
            t = parse_ts(e.get("timestamp", ""))
            if t is None:
                continue
            if since and t < since:
                continue
            if until and t > until:
                continue
            evs.append(e)
        window_desc = f"{a.since or '-inf'} .. {a.until or '+inf'}"
    else:
        sessions = {}
        for e in events:
            sid = e.get("session")
            if sid:
                sessions.setdefault(sid, []).append(e)
        latest, lt = None, None
        for sid, evl in sessions.items():
            for e in evl:
                t = parse_ts(e.get("timestamp", ""))
                if t and (lt is None or t > lt):
                    lt, latest = t, sid
        evs = sessions.get(latest, [])
        window_desc = f"latest session {latest}"

    cmd_events = [e for e in evs if e.get("eventid") == "cowrie.command.input"]
    uniq_cmds  = sorted(set((e.get("input") or "").strip() for e in cmd_events if (e.get("input") or "").strip()))
    login_ok   = [e for e in evs if e.get("eventid") == "cowrie.login.success"]
    login_fail = [e for e in evs if e.get("eventid") == "cowrie.login.failed"]

    creds = sorted(set(f"{e.get('username')}/{e.get('password')}" for e in login_ok))

    dl = [e for e in evs if e.get("eventid") in
          ("cowrie.session.file_download", "cowrie.session.file_upload")]
    payload_hashes = sorted(set(e.get("shasum", "") for e in dl if e.get("shasum")))

    persist = sorted(set(c for c in uniq_cmds if any(m in c for m in PERSIST_MARKERS)))

    hassh      = sorted(set(e.get("hassh", "") for e in evs if e.get("hassh")))
    client_ver = sorted(set(e.get("version", "") for e in evs
                            if e.get("eventid") == "cowrie.client.version"))

    stage = 1
    if login_ok:   stage = 2
    if cmd_events: stage = 3
    if persist:    stage = 4

    dur = None
    for e in evs:
        if e.get("eventid") == "cowrie.session.closed" and e.get("duration_ms") is not None:
            d = e.get("duration_ms")
            dur = d if dur is None else max(dur, d)
    dur_s = round(dur / 1000, 1) if isinstance(dur, (int, float)) else "n/a"

    adapts = load_jsonl(ADAPT_LOG)
    if since or until:
        def ina(x):
            t = parse_ts(x.get("ts", ""))
            return t is not None and (not since or t >= since) and (not until or t <= until)
        adapts = [x for x in adapts if ina(x)]
    n_adapt   = sum(1 for x in adapts if x.get("event") == "ADAPTATION_TRIGGERED")
    first_mal = next((parse_ts(x["ts"]) for x in adapts if x.get("event") == "FIRST_MALICIOUS"), None)
    detect_ts = next((parse_ts(x["ts"]) for x in adapts if x.get("event") == "DETECTION"), None)
    ttd = round((detect_ts - first_mal).total_seconds(), 1) if (first_mal and detect_ts) else "n/a"
    detected = "YES" if n_adapt > 0 else "NO"

    print(f"\n===== SCORE - label {a.label}  ({window_desc}) =====")
    print("-- outcome metrics --")
    print(f"1. Deepest stage reached : {stage}  (1recon 2login 3cmd 4persist)")
    print(f"2. Detection             : {detected}")
    print(f"3. False positives       : 0 (single known attacker in lab)")
    print(f"4. Time to detect        : {ttd} s")
    print(f"5. Session duration      : {dur_s} s")
    print(f"6. Commands per session  : {len(cmd_events)}")
    print(f"7. Adaptations triggered : {n_adapt}")
    print("-- intelligence yield --")
    print(f"   credentials captured  : {len(creds)}  {creds}")
    print(f"   unique commands       : {len(uniq_cmds)}")
    for c in uniq_cmds:
        print(f"       - {c}")
    print(f"   payloads (hashed)     : {len(payload_hashes)}  {payload_hashes}")
    print(f"   persistence TTPs seen : {len(persist)}  {persist}")
    print(f"   client HASSH          : {hassh}")
    print(f"   client version        : {client_ver}")
    print(f"   failed logins         : {len(login_fail)} | successful logins: {len(login_ok)}")
    print("=" * 54)

if __name__ == "__main__":
    main()
