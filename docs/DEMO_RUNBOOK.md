# Demo Runbook — Adaptive & AI-Driven Honeypots

**What this is.** A copy-paste demo of the 9-cell honeypot experiment. Every step has:
- **SAY** — one line to read aloud (voiceover) *or* put on screen as a caption. Either works.
- **RUN** — the exact command to copy-paste. `[PARROT]` = honeypot VM, `[KALI]` = attacker VM.
- **SEE** — what should appear, so you know it worked.

Record your screen while you do this (show both the Parrot and Kali terminals). You are
not improvising — you read the SAY line, paste the RUN line, and the SEE result appears.
Total time ~8–10 minutes.

> **The story you are telling:** a honeypot flips the information asymmetry — the attacker
> learns nothing real while the defender records everything. Detection comes from the
> *controller*; believability comes from the *LLM honeypot*; they are two separate levers.

---

## 0. One-time setup (do before recording)

Put this whole folder in `~/capstone` on **both** VMs. Then edit **one file**:

**RUN** `[both VMs]`
```bash
cd ~/capstone
nano config.env        # set VICTIM_IP, OLLAMA_IP, ATTACKER_IP to your real IPs (ip -4 addr show)
chmod +x run_demo.sh run_attacks.sh set_honeypot.sh
```

**SAY** *"Everything is driven by three IPs in one config file — the honeypot, the Ollama
server, and the attacker. Nothing else is hardcoded."*

---

## 1. The lab is live (30s)

**SAY** *"Here is the honeypot — Cowrie, running in a container, listening on SSH port 2222."*

**RUN** `[PARROT]`
```bash
sudo docker ps --filter name=cowrie
```
**SEE** one line: `cowrie/cowrie:latest … 0.0.0.0:2222->2222/tcp … cowrie`.

**SAY** *"Its event log streams to the host. Watch it live while we attack."*

**RUN** `[PARROT]` — leave this running in its own terminal
```bash
tail -f ~/cowrie-logs/cowrie.json
```
**SEE** JSON lines start scrolling as soon as the attack begins.

---

## 2. Static honeypot captures everything (1 min)

**SAY** *"First the baseline: a plain static honeypot against a scripted attacker. Watch it
record every move."*

**RUN** `[PARROT]`
```bash
cd ~/capstone && ./set_honeypot.sh static
```
**SEE** `active backend: backend = shell` … `Cowrie is now in 'static' mode.`

**RUN** `[KALI]`
```bash
cd ~/capstone && ./run_demo.sh b
```
**SEE** preflight `[ok]` lines, then the five phases scroll: `nmap_scan` → `hydra_success`
→ `ssh_login_success` → `cmd_run` (whoami, uname, cat /etc/passwd …) → `persist_attempt`.
On the Parrot `tail`, the same commands appear as `cowrie.command.input`.

**SAY** *"The attacker reached persistence — but every credential, command, and payload it
used is now in the honeypot's log. The defender learned everything; the attacker gained
nothing real."*

---

## 3. Detection — the adaptive controller (1.5 min)

**SAY** *"A static honeypot records, but it doesn't raise an alarm. The rule-based controller
adds that: after three login attempts from one IP it flags the source as hostile."*

**RUN** `[PARROT]` — second terminal, leave running
```bash
cd ~/capstone && python3 controller.py
```
**SEE** `[controller] watching … (threshold=3)`.

**RUN** `[KALI]`
```bash
cd ~/capstone && ./run_demo.sh b
```
**SEE** on the controller terminal: `FIRST_MALICIOUS` → `ADAPTATION_TRIGGERED
bruteforce_detected_after_3_login_attempts` → `DETECTION ip_flagged_hostile`.

**SAY** *"That is cell B. Detection fired in under a second — and in our full run, the
controller detected the attacker in 93 to 100 percent of trials, across every attacker type."*

Stop the controller with `Ctrl-C` when done.

---

## 4. The AI attacker thinks for itself (1 min)

**SAY** *"Now the attacker is AI-driven. After login, a local language model chooses each
command and gives its reason — no fixed script."*

**RUN** `[KALI]`
```bash
cd ~/capstone && source config.env && python3 attack_ai.py C
```
**SEE** `ai_cmd_run` lines each paired with an `ai_cmd_reason` ("Get OS release
information", "Check for bash", …) — the model enumerating the host on its own.

**SAY** *"Same five phases, but the model is driving. This is where AI enters the attacker's
side of the contest."*

---

## 5. The LLM honeypot — believability (headline, 2 min)

**SAY** *"Switch the honeypot to its AI mode: now a local model generates the shell replies,
so it can answer commands no one scripted."*

**RUN** `[PARROT]`
```bash
cd ~/capstone && ./set_honeypot.sh llm
```
**SEE** `Ollama endpoint -> http://<OLLAMA_IP>:11434` … `active backend: backend = llm`.

**SAY** *"Log in by hand and try odd commands — it invents a coherent, consistent system."*

**RUN** `[KALI]`
```bash
ssh -p 2222 -o StrictHostKeyChecking=no root@$VICTIM_IP
# password: type anything, then:
uname -a ; cat /etc/passwd ; ps aux ; cat /nonsense/file ; exit
```
**SEE** a believable kernel string, a fabricated `/etc/passwd`, a plausible process table —
output the static honeypot could never produce.

**SAY** *"Now the real test — the deception-aware attacker. It scores how likely the target
is a decoy at every step, and withdraws if it gets suspicious."*

**RUN** `[KALI]`
```bash
cd ~/capstone && ./run_demo.sh      # cell E2 (deception-aware vs LLM honeypot)
```
**SEE** per-step `honeypot_suspicion` values; the run ends by withdrawing early (3–4
commands), suspicion mostly **below** the 0.80 abort line.

**SAY** *"Against the static shell this attacker's suspicion sat around 0.72; against the LLM
honeypot it dropped to about 0.48 — a statistically significant fall. Only the generative
backend moved believability. That is our headline result."*

---

## 6. Payoff — the intelligence yield (30s)

**SAY** *"Even when the attacker withdraws, the honeypot still harvested usable intelligence."*

**RUN** `[PARROT]`
```bash
cd ~/capstone && python3 score.py E2
```
**SEE** captured credentials, unique commands, hashed payloads, persistence TTPs, and
client fingerprints (HASSH) for the run.

---

## 7. Wrap (1 min)

**SAY** *"So, two separate levers. The controller gives detection — it flags the attacker but
doesn't make the decoy more convincing. The LLM gives believability — it lowers a
deception-aware attacker's suspicion but adds no detection. A complete defence needs both.
And honestly: the deception-aware attacker still withdrew before persistence every time,
citing tells of our small 3-billion-parameter model — so a larger model is the clear next step."*

Show the results table / figures from `data/` (or the paper) on screen as you say this.

---

## If something breaks on the day

| Symptom | Fix |
|---------|-----|
| `run_demo.sh` preflight `[FAIL] cannot reach honeypot` | Wrong `VICTIM_IP` in `config.env`, or Cowrie not running (`sudo docker start cowrie`). |
| Headline (E2) preflight `[FAIL] Ollama not reachable` | Ollama not started on Laptop 1, or firewall. **Fall back:** run `./run_demo.sh b` — the detection story needs no LLM and still demos live. |
| `ssh … Connection refused` | Cowrie container down → `sudo docker start cowrie`; confirm `docker ps`. |
| Controller shows 0 adaptations | It triggers on login **attempts** (≥3), and must be started **before** the attack. |
| LLM honeypot returns blank output | GPU busy; raise `max_tokens` in `cowrie_llm.cfg.template` and re-run `./set_honeypot.sh llm`. |

**Safe-mode demo (no internet / no GPU):** cells A and B run fully offline. `./run_demo.sh b`
plus the controller in §3 is enough to show the core detection result on its own.
