#!/usr/bin/env python3
"""
Generate the Phase-2 result figures from the corrected data.
Reads results_by_trial.csv and summary.json (both in the same folder).
Outputs three vector PDFs for the paper:
    fig_suspicion.pdf   - deception-aware attacker suspicion by honeypot (headline)
    fig_detection.pdf   - controller detection across attacker types
    fig_yield.pdf       - intelligence yield (engagement) by condition
Run:  python3 make_figures.py
"""
import csv, json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# ---- colourblind-safe palette (Okabe-Ito) ----
BLUE, ORANGE, GREEN, GREY = "#0072B2", "#E69F00", "#009E73", "#999999"

plt.rcParams.update({
    "font.size": 9, "font.family": "serif",
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.alpha": 0.3, "grid.linewidth": 0.5,
    "figure.dpi": 150,
})

# ---- load data ----
rows = list(csv.DictReader(open("results_by_trial.csv")))
summ = json.load(open("summary.json"))

def col(cell, field):
    out = []
    for r in rows:
        if r["cell"] == cell and r.get(field) not in ("", None):
            try: out.append(float(r[field]))
            except ValueError: pass
    return out

# =====================================================================
# Fig 1 - suspicion by honeypot, deception-aware attacker (HEADLINE)
# =====================================================================
cells = ["C2", "E2", "F2"]
labels = ["C2\nstatic shell", "E2\nLLM honeypot", "F2\nadaptive"]
data = [col(c, "max_suspicion") for c in cells]

fig, ax = plt.subplots(figsize=(3.4, 2.7))
bp = ax.boxplot(data, patch_artist=True, widths=0.55,
                medianprops=dict(color="black", linewidth=1.3),
                flierprops=dict(marker="o", markersize=3, alpha=0.5))
for patch, c in zip(bp["boxes"], [GREY, BLUE, ORANGE]):
    patch.set_facecolor(c); patch.set_alpha(0.75)
ax.axhline(0.80, ls="--", color="red", lw=1, alpha=0.7)
ax.text(0.55, 0.82, "abort threshold", color="red", fontsize=7, va="bottom", ha="left")
ax.set_xticklabels(labels)
ax.set_ylabel("Max suspicion per trial")
ax.set_ylim(0, 1.08)
ax.set_title("Suspicion by honeypot level", fontsize=9)
fig.tight_layout()
fig.savefig("fig_suspicion.pdf"); fig.savefig("fig_suspicion.png", dpi=150)
plt.close(fig)

# =====================================================================
# Fig 2 - controller detection across attacker types
# =====================================================================
det_cells = ["A", "B", "F", "F2"]
det_labels = ["A\nstatic\nscripted", "B\nadaptive\nscripted", "F\nadaptive\nAI", "F2\nadaptive\ndecep."]
det_vals = [summ[c]["detection_rate"] * 100 for c in det_cells]

fig, ax = plt.subplots(figsize=(3.4, 2.7))
bars = ax.bar(det_labels, det_vals, color=[GREY, GREEN, GREEN, GREEN], alpha=0.85, width=0.65)
for b, v in zip(bars, det_vals):
    ax.text(b.get_x() + b.get_width()/2, v + 1.5, f"{v:.1f}%", ha="center", fontsize=8)
ax.set_ylabel("Detection rate (%)")
ax.set_ylim(0, 108)
ax.set_title("Controller detection across attacker types", fontsize=9)
fig.tight_layout()
fig.savefig("fig_detection.pdf"); fig.savefig("fig_detection.png", dpi=150)
plt.close(fig)

# =====================================================================
# Fig 3 - intelligence yield / engagement by condition
# =====================================================================
yl_cells = ["C", "E", "C2", "E2", "F2"]
creds = [summ[c]["creds"]["mean"] for c in yl_cells]
uniq  = [summ[c]["unique_commands"]["mean"] for c in yl_cells]
fps   = [summ[c]["hassh"]["mean"] for c in yl_cells]

import numpy as np
x = np.arange(len(yl_cells)); w = 0.26
fig, ax = plt.subplots(figsize=(3.6, 2.7))
ax.bar(x - w, uniq,  w, label="Unique commands", color=BLUE,   alpha=0.85)
ax.bar(x,     creds, w, label="Credentials",     color=ORANGE, alpha=0.85)
ax.bar(x + w, fps,   w, label="Client FPs",       color=GREEN,  alpha=0.85)
ax.set_xticks(x); ax.set_xticklabels(yl_cells)
ax.set_ylabel("Mean per trial")
ax.set_xlabel("Condition")
ax.set_title("Intelligence yield by condition", fontsize=9)
ax.legend(fontsize=7, frameon=False)
fig.tight_layout()
fig.savefig("fig_yield.pdf"); fig.savefig("fig_yield.png", dpi=150)
plt.close(fig)

print("Wrote fig_suspicion.pdf, fig_detection.pdf, fig_yield.pdf")
