#!/usr/bin/env python3
"""
Phase 2 - analysis & statistics for the honeypot factorial experiment.

Reads the raw logs produced by the batch runs and computes, per trial and per
cell: the 7 outcome metrics, the intelligence-yield vector, and (for the
deception-aware cells) the AI attacker's honeypot-suspicion and abort behaviour.
Then aggregates per cell (mean +/- SD, detection/abort rates) and runs
distribution-free comparisons (Mann-Whitney U with effect size) between cells.

Every number is COUNTED from the real logs - nothing is invented or estimated.

Inputs (place all in one folder, pass it as --data):
  cowrie.json            (from PARROT:  ~/cowrie-logs/cowrie.json)
  adaptations.jsonl      (from PARROT:  ~/capstone/adaptations.jsonl)   [optional]
  trials_index.jsonl     (from KALI:    written by run_attacks.sh)
  ai_decisions.jsonl     (from KALI:    written by attack_ai / attack_ai_v2) [optional]

Usage:
  python3 analyze.py --data ./logs --out ./results
"""
import json, os, sys, csv, math, argparse
from datetime import datetime

PERSIST_MARKERS = ("crontab", "authorized_keys", "rc.local", "/root/.ssh",
                   "systemctl", "/etc/cron", "/etc/init")

# ----------------------------- io helpers -----------------------------
def load_jsonl(path):
    out = []
    if not path or not os.path.exists(path):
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
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except Exception:
        return None

def in_window(t, since, until):
    if t is None:
        return False
    if since and t < since:
        return False
    if until and t > until:
        return False
    return True

# ----------------------------- per-trial metrics -----------------------------
def score_trial(cowrie, adapts, ai_decs, since, until):
    evs = [e for e in cowrie if in_window(parse_ts(e.get("timestamp")), since, until)]
    cmd_events = [e for e in evs if e.get("eventid") == "cowrie.command.input"]
    uniq_cmds = sorted(set((e.get("input") or "").strip()
                           for e in cmd_events if (e.get("input") or "").strip()))
    login_ok = [e for e in evs if e.get("eventid") == "cowrie.login.success"]
    login_fail = [e for e in evs if e.get("eventid") == "cowrie.login.failed"]
    creds = sorted(set(f"{e.get('username')}/{e.get('password')}" for e in login_ok))
    dl = [e for e in evs if e.get("eventid") in
          ("cowrie.session.file_download", "cowrie.session.file_upload")]
    payloads = sorted(set(e.get("shasum", "") for e in dl if e.get("shasum")))
    persist = sorted(set(c for c in uniq_cmds if any(m in c for m in PERSIST_MARKERS)))
    hassh = sorted(set(e.get("hassh", "") for e in evs if e.get("hassh")))
    cver = sorted(set(e.get("version", "") for e in evs
                      if e.get("eventid") == "cowrie.client.version"))
    stage = 1
    if login_ok: stage = 2
    if cmd_events: stage = 3
    if persist: stage = 4
    dur = None
    for e in evs:
        if e.get("eventid") == "cowrie.session.closed" and e.get("duration_ms") is not None:
            d = e.get("duration_ms")
            dur = d if dur is None else max(dur, d)
    dur_s = round(dur / 1000.0, 2) if isinstance(dur, (int, float)) else None

    aw = [a for a in adapts if in_window(parse_ts(a.get("ts")), since, until)]
    n_adapt = sum(1 for a in aw if a.get("event") == "ADAPTATION_TRIGGERED")
    first_mal = next((parse_ts(a["ts"]) for a in aw if a.get("event") == "FIRST_MALICIOUS"), None)
    detect_ts = next((parse_ts(a["ts"]) for a in aw if a.get("event") == "DETECTION"), None)
    ttd = round((detect_ts - first_mal).total_seconds(), 2) if (first_mal and detect_ts) else None
    detected = 1 if n_adapt > 0 else 0

    # deception-aware attacker signals (attack_ai_v2 writes honeypot_suspicion / abort)
    aid = [a for a in ai_decs if in_window(parse_ts(a.get("ts")), since, until)]
    susp = [float(a["honeypot_suspicion"]) for a in aid if a.get("honeypot_suspicion") is not None]
    max_susp = max(susp) if susp else None
    mean_susp = round(sum(susp) / len(susp), 3) if susp else None
    aborted = 1 if any(bool(a.get("abort")) for a in aid) else 0
    ai_steps = len(aid) if aid else None

    return {
        "deepest_stage": stage, "detected": detected, "false_positives": 0,
        "time_to_detect_s": ttd, "duration_s": dur_s, "commands": len(cmd_events),
        "adaptations": n_adapt,
        "creds": len(creds), "unique_commands": len(uniq_cmds),
        "payloads": len(payloads), "persistence_ttps": len(persist),
        "hassh": len(hassh), "client_versions": len(cver),
        "failed_logins": len(login_fail), "successful_logins": len(login_ok),
        "max_suspicion": max_susp, "mean_suspicion": mean_susp,
        "aborted": aborted if aid else None, "ai_steps": ai_steps,
    }

# ----------------------------- stats (dependency-free) -----------------------------
def mean_sd(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return (None, None, 0)
    m = sum(xs) / len(xs)
    if len(xs) == 1:
        return (round(m, 3), 0.0, 1)
    v = sum((x - m) ** 2 for x in xs) / (len(xs) - 1)
    return (round(m, 3), round(math.sqrt(v), 3), len(xs))

def _norm_sf(z):  # survival function of standard normal via erfc
    return 0.5 * math.erfc(z / math.sqrt(2))

def mann_whitney(a, b):
    """Two-sided Mann-Whitney U with tie-corrected normal approximation.
    Returns dict with U, z, p, and rank-biserial effect size r."""
    a = [x for x in a if x is not None]
    b = [x for x in b if x is not None]
    n1, n2 = len(a), len(b)
    if n1 == 0 or n2 == 0:
        return None
    combined = sorted([(v, 0) for v in a] + [(v, 1) for v in b], key=lambda t: t[0])
    # rank with ties = average rank
    ranks = [0.0] * len(combined)
    i = 0
    while i < len(combined):
        j = i
        while j + 1 < len(combined) and combined[j + 1][0] == combined[i][0]:
            j += 1
        avg = (i + 1 + j + 1) / 2.0
        for k in range(i, j + 1):
            ranks[k] = avg
        i = j + 1
    R1 = sum(r for r, (_, g) in zip(ranks, combined) if g == 0)
    U1 = R1 - n1 * (n1 + 1) / 2.0
    U2 = n1 * n2 - U1
    U = min(U1, U2)
    mu = n1 * n2 / 2.0
    # tie correction
    from collections import Counter
    tie_term = 0.0
    for _, c in Counter(v for v, _ in combined).items():
        tie_term += c ** 3 - c
    N = n1 + n2
    sigma = math.sqrt((n1 * n2 / 12.0) * ((N + 1) - tie_term / (N * (N - 1))))
    if sigma == 0:
        return {"U": U, "z": 0.0, "p": 1.0, "r": 0.0, "n1": n1, "n2": n2}
    z = (U - mu + 0.5 * (1 if U < mu else -1)) / sigma  # continuity correction
    p = 2 * _norm_sf(abs(z))
    r = 1 - (2.0 * U) / (n1 * n2)   # rank-biserial effect size (0..1)
    return {"U": round(U, 1), "z": round(z, 3), "p": round(min(p, 1.0), 4),
            "r": round(abs(r), 3), "n1": n1, "n2": n2}

# ----------------------------- main -----------------------------
NUMERIC_FIELDS = ["deepest_stage", "detected", "time_to_detect_s", "duration_s",
                  "commands", "adaptations", "creds", "unique_commands", "payloads",
                  "persistence_ttps", "hassh", "client_versions",
                  "max_suspicion", "mean_suspicion", "aborted", "ai_steps"]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="./logs")
    ap.add_argument("--out", default="./results")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    cowrie = load_jsonl(os.path.join(a.data, "cowrie.json"))
    adapts = load_jsonl(os.path.join(a.data, "adaptations.jsonl"))
    aidec = load_jsonl(os.path.join(a.data, "ai_decisions.jsonl"))
    trials = load_jsonl(os.path.join(a.data, "trials_index.jsonl"))
    if not cowrie:
        print("ERROR: no cowrie.json events found in", a.data); sys.exit(1)
    if not trials:
        print("ERROR: no trials_index.jsonl found in", a.data); sys.exit(1)

    # per-trial
    rows = []
    for t in trials:
        since = parse_ts(t.get("since")); until = parse_ts(t.get("until"))
        m = score_trial(cowrie, adapts, aidec, since, until)
        m.update({"cell": t.get("cell"), "attacker": t.get("attacker"),
                  "trial": t.get("trial"), "since": t.get("since"), "until": t.get("until")})
        rows.append(m)

    # write per-trial csv
    by_trial = os.path.join(a.out, "results_by_trial.csv")
    cols = ["cell", "attacker", "trial"] + NUMERIC_FIELDS + ["since", "until"]
    with open(by_trial, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols); w.writeheader()
        for r in rows: w.writerow({k: r.get(k) for k in cols})

    # per-cell summary
    cells = sorted(set(r["cell"] for r in rows), key=lambda c: (len(c), c))
    summary = {}
    for c in cells:
        cr = [r for r in rows if r["cell"] == c]
        s = {"n_trials": len(cr)}
        for fld in NUMERIC_FIELDS:
            m, sd, n = mean_sd([r[fld] for r in cr])
            if n:
                s[fld] = {"mean": m, "sd": sd, "n": n}
        # rates
        det = [r["detected"] for r in cr if r["detected"] is not None]
        if det: s["detection_rate"] = round(sum(det) / len(det), 3)
        ab = [r["aborted"] for r in cr if r["aborted"] is not None]
        if ab: s["abort_rate"] = round(sum(ab) / len(ab), 3)
        summary[c] = s
    json.dump(summary, open(os.path.join(a.out, "summary.json"), "w"), indent=2)

    # comparisons (only those whose cells exist)
    PAIRS = [
        ("A", "B", ["deepest_stage", "commands", "duration_s", "detected"]),
        ("A", "D", ["deepest_stage", "commands", "duration_s", "unique_commands", "payloads"]),
        ("C", "E", ["deepest_stage", "commands", "unique_commands"]),
        ("C2", "E2", ["max_suspicion", "mean_suspicion", "aborted", "deepest_stage"]),
        ("A", "C2", ["max_suspicion", "deepest_stage"]),
    ]
    comps = []
    for x, y, flds in PAIRS:
        if x not in summary or y not in summary:
            continue
        rx = [r for r in rows if r["cell"] == x]
        ry = [r for r in rows if r["cell"] == y]
        for fld in flds:
            res = mann_whitney([r[fld] for r in rx], [r[fld] for r in ry])
            if res:
                comps.append({"cell_a": x, "cell_b": y, "metric": fld, **res})
    with open(os.path.join(a.out, "comparisons.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["cell_a", "cell_b", "metric", "n_a", "n_b", "U", "z", "p_two_sided", "effect_r"])
        for c in comps:
            w.writerow([c["cell_a"], c["cell_b"], c["metric"], c["n1"], c["n2"],
                        c["U"], c["z"], c["p"], c["r"]])

    # ---- console summary ----
    print("\n==================  PER-CELL SUMMARY  ==================")
    hdr = ["cell", "n", "detect%", "stage", "cmds", "dur_s", "uniqCmd", "payld", "persist", "maxSusp", "abort%"]
    print(("{:<5}{:>4}{:>9}{:>7}{:>7}{:>8}{:>8}{:>7}{:>8}{:>9}{:>8}").format(*hdr))
    for c in cells:
        s = summary[c]
        def g(f): return s.get(f, {}).get("mean", "-")
        print(("{:<5}{:>4}{:>9}{:>7}{:>7}{:>8}{:>8}{:>7}{:>8}{:>9}{:>8}").format(
            c, s["n_trials"],
            s.get("detection_rate", "-"), g("deepest_stage"), g("commands"),
            g("duration_s"), g("unique_commands"), g("payloads"),
            g("persistence_ttps"), g("max_suspicion"), s.get("abort_rate", "-")))
    if comps:
        print("\n==================  COMPARISONS (Mann-Whitney U)  ==================")
        print("{:<12}{:<16}{:>6}{:>6}{:>9}{:>8}{:>8}".format(
            "pair", "metric", "nA", "nB", "p", "effect", "sig"))
        for c in comps:
            sig = "*" if c["p"] < 0.05 else ""
            print("{:<12}{:<16}{:>6}{:>6}{:>9}{:>8}{:>8}".format(
                f'{c["cell_a"]} vs {c["cell_b"]}', c["metric"], c["n1"], c["n2"],
                c["p"], c["r"], sig))
    print("\nWrote:", by_trial)
    print("      ", os.path.join(a.out, "summary.json"))
    print("      ", os.path.join(a.out, "comparisons.csv"))

    # ---- optional plots ----
    try:
        make_plots(summary, rows, a.out)
        print("       plots -> outcome.png, yield.png" +
              (", suspicion.png" if any("C2" == c or "E2" == c for c in cells) else ""))
    except Exception as e:
        print("(plots skipped:", e, "- install matplotlib to enable)")

def make_plots(summary, rows, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    cells = sorted(summary.keys(), key=lambda c: (len(c), c))

    # outcome: commands + duration
    def means(f): return [summary[c].get(f, {}).get("mean", 0) or 0 for c in cells]
    def sds(f):   return [summary[c].get(f, {}).get("sd", 0) or 0 for c in cells]
    fig, ax = plt.subplots(1, 2, figsize=(10, 4))
    ax[0].bar(cells, means("commands"), yerr=sds("commands"), capsize=4, color="#3b6fb0")
    ax[0].set_title("Commands per session"); ax[0].set_xlabel("Cell")
    ax[1].bar(cells, means("duration_s"), yerr=sds("duration_s"), capsize=4, color="#6b8e23")
    ax[1].set_title("Session duration (s)*"); ax[1].set_xlabel("Cell")
    fig.suptitle("Outcome metrics by cell (mean +/- SD)")
    fig.tight_layout(); fig.savefig(os.path.join(out, "outcome.png"), dpi=140); plt.close(fig)

    # yield
    fig, ax = plt.subplots(figsize=(9, 4.2))
    flds = ["creds", "unique_commands", "payloads", "persistence_ttps", "hassh"]
    labels = ["creds", "uniq cmds", "payloads", "persist TTPs", "HASSH"]
    x = list(range(len(cells))); w = 0.15
    for k, (f, lb) in enumerate(zip(flds, labels)):
        ax.bar([xi + (k - 2) * w for xi in x], means(f), width=w, label=lb)
    ax.set_xticks(x); ax.set_xticklabels(cells); ax.set_xlabel("Cell")
    ax.set_title("Intelligence yield by cell (mean)"); ax.legend(fontsize=8, ncol=5)
    fig.tight_layout(); fig.savefig(os.path.join(out, "yield.png"), dpi=140); plt.close(fig)

    # suspicion (deception-aware cells only)
    da = [c for c in cells if c in ("A", "C2", "E2") and "max_suspicion" in summary[c]]
    if da:
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.bar(da, [summary[c]["max_suspicion"]["mean"] for c in da],
               yerr=[summary[c]["max_suspicion"].get("sd", 0) for c in da],
               capsize=4, color="#b0553b")
        ax.set_ylim(0, 1); ax.set_ylabel("max honeypot-suspicion (0-1)")
        ax.set_title("Deception-aware attacker: suspicion by honeypot")
        fig.tight_layout(); fig.savefig(os.path.join(out, "suspicion.png"), dpi=140); plt.close(fig)

if __name__ == "__main__":
    main()
