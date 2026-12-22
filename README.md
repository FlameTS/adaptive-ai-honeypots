# Measuring the Attacker–Defender Asymmetry with Adaptive and AI-Driven Honeypots

A controlled, fully air-gapped study of how honeypot **believability** and attacker
**intelligence** shift the information asymmetry between attacker and defender — measured
across a complete **3×3 factorial design (9 conditions × 30 trials = 270 trials)** with
non-parametric statistics.

> **Capstone Project (DSN4092), Phase 2 — VIT Bhopal University.**
> 📄 [Paper](paper/) · 🎥 [Demo video](#demo) · 🧪 [Reproduce the results](#reproduce)

---

## What this is

A honeypot flips the usual information advantage: a decoy system whose only purpose is to be
attacked, so the defender records everything while the attacker gains nothing real. This
project asks — and **measures** — what happens to that advantage when AI is added to each side:
a more believable (LLM-generated) honeypot versus a smarter, deception-aware attacker that
actively tests whether it is in a trap.

![Architecture](assets/architecture.png)

*One isolated segment. A single local Ollama model serves both the AI honeypot and the AI
attacker — no traffic ever leaves the lab.*

## Key results

Across 270 trials, two findings are statistically significant:

1. **The LLM honeypot lowers a deception-aware attacker's suspicion** — from ≈ **0.72** on a
   static shell to ≈ **0.48** on the LLM honeypot (max suspicion; *p* = 0.0026, *r* = 0.44).
   Only the generative backend moves believability.
2. **Detection and believability are independent levers.** The rule-based controller detects
   the attacker in **93–100%** of trials across every attacker type, but does *not* make the
   decoy more convincing; only the LLM does, and it adds no detection. A complete defence
   needs **both**.

![Suspicion result](assets/suspicion.png)

The honeypot captured the attacker's credentials, commands, and client fingerprints in **every**
configuration while granting no real access. Full numbers: [`data/summary.json`](data/summary.json),
[`data/comparisons.csv`](data/comparisons.csv).

## The 9 conditions

Three honeypot levels × three attacker levels:

| Cell | Honeypot | Attacker | | Cell | Honeypot | Attacker |
|------|----------|----------|---|------|----------|----------|
| A | Static | Scripted | | F | Adaptive | AI-assisted |
| B | Adaptive | Scripted | | C2 | Static | Deception-aware |
| C | Static | AI-assisted | | **E2** | **LLM** | **Deception-aware** ⭐ |
| D | LLM | Scripted | | F2 | Adaptive | Deception-aware |
| E | LLM | AI-assisted | | | | |

*"Adaptive" = static shell + the detection controller. **C2 → E2** (same deception-aware
attacker, static shell vs LLM honeypot) is the decisive believability comparison.*

## Repository layout

```
honeypot/     # runs on the Parrot VM — Cowrie configs, controller, mode switcher, scorer
attacker/     # runs on the Kali VM  — the three attackers, batch + demo runners, wordlists
analysis/     # analyze.py (per-trial windowing + Mann–Whitney) and make_figures.py
data/         # results (summary.json, comparisons.csv, results_by_trial.csv), figures, raw logs
docs/         # setup, Ollama, attacker, and demo guides (start here)
paper/        # the research paper
```

## Setup

Two Windows laptops (or one laptop with two VMs), VMware, and a phone hotspot. Full
step-by-step guides:

- **[docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md)** — stand up the lab (both VMs, Cowrie, network)
- **[docs/OLLAMA_GUIDE.md](docs/OLLAMA_GUIDE.md)** — the local LLM, foolproof
- **[docs/ATTACKER_GUIDE.md](docs/ATTACKER_GUIDE.md)** — the Kali side and the three attackers

Set your lab's IPs once (on each VM):
```bash
cp config.env.example config.env     # then edit VICTIM_IP, OLLAMA_IP, ATTACKER_IP
```

## Reproduce

```bash
# On Parrot: pick the honeypot mode
./set_honeypot.sh static          # or: ./set_honeypot.sh llm
#   plus, for cells B/F/F2:  python3 controller.py

# On Kali: run a condition (e.g. 30 trials of E2)
./run_attacks.sh E2 30 ai_v2

# Offline analysis (reproduces data/ from the raw logs)
cd analysis && python3 analyze.py && python3 make_figures.py
```

Running `analysis/analyze.py` over [`data/raw/`](data/raw) regenerates
`summary.json` / `comparisons.csv` / `results_by_trial.csv`; `make_figures.py` regenerates the
three figures. See **[docs/DEMO_RUNBOOK.md](docs/DEMO_RUNBOOK.md)** for a guided walkthrough.

## Demo

🎥 **[Watch the demo video](https://youtu.be/m0kzwP2fBRI)** — the honeypot capturing an attack, the
controller detecting it, and the LLM honeypot fooling the deception-aware attacker.

## Tech

Cowrie (Docker) · Ollama + `llama3.2:3b` · Python (paramiko, openai) · nmap · hydra · VMware ·
Parrot Security + Kali Linux. Fully air-gapped; the LLM runs locally.

## Citation

If you use this work, please cite the paper (see [`paper/`](paper/)):

```bibtex
@misc{sohal2026honeypots,
  title  = {Measuring the Attacker--Defender Asymmetry with Adaptive and AI-Driven Honeypots},
  author = {Sohal, Tarman Singh and Singh, Harshal and Sharma, Prashant and
            Kendre, Pranav Shivaji and Pandey, Om and Lamkuche, Hemraj S.},
  year   = {2026},
  note   = {Capstone Project, VIT Bhopal University}
}
```

## Team

Tarman Singh Sohal · Harshal Singh · Prashant Sharma · Pranav Shivaji Kendre · Om Pandey
Supervisor: Dr. Hemraj S. Lamkuche · SCAI, VIT Bhopal University

## License

Code released under the [MIT License](LICENSE). See `LICENSE` — change it before publishing if
your program requires otherwise.
