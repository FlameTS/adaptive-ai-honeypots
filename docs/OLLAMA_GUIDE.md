# Ollama Guide — set it up & run it (foolproof)

Ollama is the **local AI model** on the Windows host. **One** Ollama serves **both** the AI
honeypot and the AI attacker — you never run two copies. Follow these steps in order. All
commands run on the **Windows host** (the laptop running the VMs), in **PowerShell**.

---

## PART A — One-time setup (do once, ever)

**A1. Install Ollama.** Download from **https://ollama.com** and run the installer.
A llama icon appears in the system tray — that means it's running.

**A2. Download the model** (≈ 2 GB):
```powershell
ollama pull llama3.2:3b
```

**A3. Check it's there:**
```powershell
ollama list
```
✅ You should see a line with **`llama3.2:3b`**. If you don't, repeat A2.

---

## PART B — Start it so the VMs can reach it (every session)

By default Ollama only answers the host itself. These steps open it to the two VMs.
**Do this each time you boot the laptop for the demo.**

### Option 1 — the easy way (tray app, set once)

**B1.** In PowerShell, run these two lines (one time ever — they stick):
```powershell
setx OLLAMA_HOST "0.0.0.0:11434"
setx OLLAMA_NUM_PARALLEL "2"
```
**B2.** **Quit Ollama and restart it:** right-click the llama tray icon → **Quit**, then open
Ollama again from the Start menu. (The settings only apply after a restart.)

That's it — Ollama now runs in the background every time, reachable by the VMs.

### Option 2 — the visible way (good for recording)

Shows the requests landing live, which looks great on camera.

**B1.** Quit the tray app first (right-click llama icon → **Quit**) — important, or you'll get
an "address already in use" error.
**B2.** In PowerShell, paste:
```powershell
$env:OLLAMA_HOST="0.0.0.0:11434"
$env:OLLAMA_NUM_PARALLEL="2"
ollama serve
```
**B3.** **Leave that window open.** It's the server — closing it stops Ollama. You'll see
`POST /v1/chat/completions` lines appear as the honeypot and attacker query it.

> Pick **one** option, not both. Option 1 for "set and forget"; Option 2 to show it on screen.

---

## PART C — Find the IP the VMs will use

```powershell
ipconfig
```
Look at your **Wi-Fi** adapter (hotspot setup) → e.g. `172.20.10.4`.
*(If you used NAT instead: look at "VMware Network Adapter VMnet8" → e.g. `192.168.242.1`.)*

That number is **`OLLAMA_IP`** — put it in `config.env` on both VMs.

---

## PART D — Verify it works (do this before the demo)

**On the host:**
```powershell
curl http://localhost:11434/api/tags
```
**From Kali (and Parrot):**
```bash
curl http://<OLLAMA_IP>:11434/api/tags
```
✅ Both should return JSON that mentions **`llama3.2:3b`**. If so, you're done — the demo's
AI cells (D, E, E2, C, F, C2, F2) will work.

---

## PART E — If something's wrong (quick fixes)

| What you see | Fix |
|--------------|-----|
| `ollama list` is empty | Model not downloaded → `ollama pull llama3.2:3b` (Part A2). |
| Host `localhost` works, but the **VM can't reach it** | **Windows Firewall** is blocking. Allow inbound TCP port **11434**, or allow the Ollama app through the firewall. This is the #1 issue. |
| `ollama serve` → "address already in use" | The tray app is still running. Quit it (right-click llama icon → Quit), then run `ollama serve` again. |
| VM curl → "connection refused" | Ollama isn't bound to `0.0.0.0`. Redo Part B (the `OLLAMA_HOST` step + restart). |
| VM curl → "no route to host" | VM and host aren't on the same network — check IPs with `ip -4 addr show`; see SETUP_GUIDE.md §2. |
| Responses hang / very slow | The 6 GB GPU is busy serving both clients. The honeypot is already capped at 512 tokens; if still slow, use the offline cell `./run_demo.sh b` (no LLM needed). |

---

## One-line summary
Install → `ollama pull llama3.2:3b` → `setx OLLAMA_HOST "0.0.0.0:11434"` + restart Ollama →
`ipconfig` for the IP → `curl http://<IP>:11434/api/tags` from a VM to confirm. Done.
