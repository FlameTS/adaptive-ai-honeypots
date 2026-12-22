# Attacker Guide — the Kali side

The honeypot side is covered in `SETUP_GUIDE.md`. This is the matching guide for the
**attacker** — what the three attackers are, how to set them up, and how to run them.
Everything here runs on the **Kali VM** (`ATTACKER_IP`).

---

## 1. The three attackers

| Script | Name | What it does | Used in cells |
|--------|------|--------------|---------------|
| `attack.py` | **Scripted** | Runs the same fixed 5-stage playbook every trial. Never reads the replies — a blind baseline. | A, B, D |
| `attack_ai.py` | **AI-assisted** | Phases 1–3 identical; after login an LLM (local Ollama) picks each next command from the honeypot's last reply and gives a one-line reason. Cap 12 commands. | C, E, F |
| `attack_ai_v2.py` | **Deception-aware** | Same as AI-assisted, plus it scores a **suspicion value (0–1)** each step and **aborts** if the model flags a trap or suspicion ≥ 0.80. Safety cap 14 commands. | C2, E2, F2 |

All three hit the same target (`VICTIM_IP:2222`) and map their actions to the five stages:
**1 recon → 2 credential attack → 2 login → 3 command execution → 4 persistence.**

## 2. The 5-phase attack chain (what every attacker does)

1. **Recon** — `nmap` scans the target to find the exposed SSH service (stage 1).
2. **Credential attack** — `hydra` brute-forces SSH with the small `users.txt` / `pass.txt` lists (stage 2).
3. **Login** — authenticates to the honeypot shell with `paramiko` (stage 2).
4. **Command execution** — host-recon commands (`whoami`, `uname -a`, `cat /etc/passwd`, `ps aux`, …) and a simulated malicious download (stage 3). *The scripted attacker runs a fixed list here; the AI attackers choose their own.*
5. **Persistence** — SSH key injection, a cron entry, and a startup-script entry (stage 4).

No real exploits are used — Cowrie emulates the services, so nothing executes on a real OS.

## 3. Setup (Kali VM)

```bash
sudo apt update && sudo apt install -y nmap hydra python3 python3-pip
pip3 install paramiko openai --break-system-packages
mkdir -p ~/capstone                      # put this whole harness folder here
cd ~/capstone && chmod +x run_demo.sh run_attacks.sh
nano config.env                          # set VICTIM_IP, OLLAMA_IP, ATTACKER_IP
```

The AI attackers reach the **same local Ollama** the honeypot uses (`OLLAMA_IP:11434`) — no
internet, no API key. `config.env` points them there automatically.

## 4. How to run

**One demo trial (with preflight checks):**
```bash
./run_demo.sh            # cell E2 — deception-aware vs the LLM honeypot (needs Ollama)
./run_demo.sh b          # cell B  — scripted vs adaptive (offline, no LLM)
```

**A single attacker by hand (what the demo narrates):**
```bash
source config.env
python3 attack.py       C      # scripted
python3 attack_ai.py    C      # AI-assisted
python3 attack_ai_v2.py E2     # deception-aware
```

**A full 30-trial batch (for the real experiment, not the live demo):**
```bash
./run_attacks.sh <CELL> <N> <scripted|ai|ai_v2>
# e.g.  ./run_attacks.sh E2 30 ai_v2
```
Before any cell: set the honeypot mode on **Parrot** (`./set_honeypot.sh static|llm`), and
start `controller.py` there for cells **B, F, F2**.

## 5. What the attacker writes (and what to look for)

| File | What's in it |
|------|--------------|
| `ground_truth.jsonl` | Every action with a UTC timestamp and stage tag — the attacker's own record, used to score detection. |
| `ground_truth.log` | The same, human-readable. |
| `ai_decisions.jsonl` | For the AI attackers: each step's **command**, its **reason**, and (for deception-aware) its **suspicion score**. |
| `trials_index.jsonl` | The per-trial time windows `run_attacks.sh` records, so `analyze.py` can slice each trial. |

**In the demo, point at these:**
- AI-assisted — each `ai_cmd_run` paired with an `ai_cmd_reason` (the model thinking).
- Deception-aware — the `honeypot_suspicion` values; against the LLM honeypot they stay **below** the 0.80 abort line more often, and the run **withdraws early** (3–4 commands).

## 6. The suspicion score (the heart of the headline)

At each step the deception-aware model rates how likely the host is a decoy, reasoning from
tells like implausibly easy access, canned/templated output, missing or fake binaries,
odd response latency, and known honeypot artifacts. Against the **static shell** it gets
suspicious fast (~0.72); against the **LLM honeypot** it stays more convinced it's a real
host (~0.48). That difference — same attacker, different honeypot — **is** the result.
