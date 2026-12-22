# Setup Guide — stand up the lab (then record the demo)

This is the **"setup"** half. When it's done, follow **`DEMO_RUNBOOK.md`** for the
**"demo → end"** half. Together they run setup-to-finish, in order.

You can build the lab two ways — pick the one that matches you:

- **Scenario R (recording, at home):** both VMs on **one laptop**, Ollama on that laptop's
  host. Easiest to record in one screen, no editing. *(This is your path.)*
- **Scenario L (the real lab):** two laptops on a **phone hotspot** — what the paper used and
  what your teammates run at college.

The only difference between them is the **three IPs** you put in `config.env`. Everything else
is identical.

---

## 1. Prerequisites

**On the honeypot VM (Parrot):**
```bash
sudo apt update && sudo apt install -y docker.io nmap
mkdir -p ~/cowrie-logs ~/capstone
```

**On the attacker VM (Kali):**
```bash
sudo apt update && sudo apt install -y nmap hydra python3 python3-pip
pip3 install paramiko openai --break-system-packages
mkdir -p ~/capstone
```

**On the host (the laptop running Ollama):** install Ollama (ollama.com), then:
```bash
ollama pull llama3.2:3b
```

Put this whole `demo_harness` folder into `~/capstone` on **both** VMs.

---

## 2. Networking — find your three IPs

### Scenario R — two VMs on one laptop (recording)
1. In VMware, set **both** VMs' network adapter to **Host-only** (or NAT — just be consistent).
2. Start both VMs. On each, find its IP:
   ```bash
   ip -4 addr show | grep inet        # e.g. 192.168.x.y
   ```
3. Ollama runs on the **host laptop**. Start it so the VMs can reach it:
   - Windows (PowerShell): `setx OLLAMA_HOST "0.0.0.0:11434"` then restart Ollama.
   - The host's **host-only adapter IP** is your `OLLAMA_IP` (on Windows: `ipconfig`,
     look at the VMware Host-Only adapter, e.g. `192.168.x.1`).

### Scenario L — two laptops on a phone hotspot (the real lab)
1. Both laptops join the **same phone hotspot** (college Wi-Fi often blocks laptop-to-laptop).
2. Both VMs' adapter = **Bridged**, so each gets an IP on the hotspot subnet (`172.20.10.x`).
3. `OLLAMA_IP` = the Laptop-1 **host** IP on the hotspot (where Ollama runs).

### Either way — fill in config.env (on both VMs)
```bash
cd ~/capstone && nano config.env
```
Set the three IPs to what you just found:
```
export VICTIM_IP=<Parrot VM IP>       # the honeypot
export OLLAMA_IP=<host IP running Ollama>
export ATTACKER_IP=<Kali VM IP>
```

---

## 3. Stand up Cowrie (on Parrot)

```bash
sudo docker pull cowrie/cowrie:latest
sudo docker run -d --name cowrie \
  -p 2222:2222 \
  -v ~/cowrie-logs:/cowrie/cowrie-git/var/log/cowrie \
  cowrie/cowrie:latest
sudo docker ps                               # should show cowrie, 0.0.0.0:2222->2222
```
> Already have the container from before? Just `sudo docker start cowrie`. After a crash use
> `docker start cowrie`, **not** `docker run` (name clash).

Harden so it doesn't drop mid-demo:
```bash
sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
sudo docker update --restart unless-stopped cowrie
```

Confirm it logs (generate one event, then watch):
```bash
ssh -p 2222 root@127.0.0.1    # type any password, then: exit
tail -n 3 ~/cowrie-logs/cowrie.json    # you should see JSON events
```

---

## 4. Ollama — the local LLM (serves BOTH clients)

Ollama runs on the **host** (the Windows laptop). **One** Ollama instance answers **two
clients at the same time:** the AI honeypot (cells D, E, E2) and the AI / deception-aware
attacker (cells C, E, F, C2, E2, F2). Both reach it at `OLLAMA_IP:11434` — the honeypot via
`cowrie_llm.cfg`, the attacker via `config.env`. You do **not** run two copies of Ollama.

**a) Install + pull the model** (once). Install from ollama.com, then in PowerShell:
```powershell
ollama pull llama3.2:3b
ollama list                       # confirm llama3.2:3b is listed
```

**b) Bind it so the VMs can reach it** — the key step. In PowerShell:
```powershell
setx OLLAMA_HOST "0.0.0.0:11434"
setx OLLAMA_NUM_PARALLEL "2"       # lets both clients query at once
```
Then **quit Ollama from the system tray and relaunch it** — `setx` only applies to newly
started processes, so the restart is what makes it take effect. The app starts the server on launch.
*(Terminal alternative: quit the tray app first, then
`$env:OLLAMA_HOST="0.0.0.0:11434"; $env:OLLAMA_NUM_PARALLEL="2"; ollama serve` and leave the window open.)*

**c) Find the host IP** (this is `OLLAMA_IP`) — PowerShell:
```powershell
ipconfig            # Wi-Fi adapter → e.g. 172.20.10.4   (NAT: VMnet8 → e.g. 192.168.242.1)
```

**d) Verify** — on the host, then from EACH VM:
```bash
curl http://<OLLAMA_IP>:11434/api/tags      # should list llama3.2:3b
```
If localhost works on the host but a VM can't reach it → **Windows Firewall**: allow inbound
port `11434` (or allow the Ollama app through the firewall). That's the usual blocker.

**Two clients on one 6 GB GPU:** when the honeypot and the attacker hit the model together
(cells E, E2), a small GPU can stall. We keep the honeypot's output capped
(`max_tokens = 512` in `cowrie_llm.cfg.template`) so both stay responsive. If you see long
hangs, lower it further — or just run the offline cell (`./run_demo.sh b`), which needs no LLM.

---

## 5. Make the scripts runnable (both VMs)

```bash
cd ~/capstone && chmod +x run_demo.sh run_attacks.sh set_honeypot.sh
```

---

## 6. Pre-flight — verify before you hit record

**On Kali**, the demo driver checks everything for you:
```bash
cd ~/capstone && ./run_demo.sh b      # offline fallback cell — proves reachability with no LLM
```
Expect `[ok] honeypot reachable`, `[ok] SSH port 2222 open`, then a full attack run.

Then test the headline path (needs Ollama):
```bash
./set_honeypot.sh llm                 # on Parrot
./run_demo.sh                         # on Kali — should pass the [ok] Ollama check
```

If both pass, your lab is up and **you're ready to record.**

---

## 7. → Now record the demo

Switch to **`DEMO_RUNBOOK.md`** and go top to bottom. Arrange the Parrot and Kali windows
side by side, start your screen recorder, and work through the SAY / RUN / SEE steps.

**Recording checklist:**
- [ ] Both VM windows visible in one screen capture (OBS or `Win+G`)
- [ ] Parrot: one terminal on `tail -f ~/cowrie-logs/cowrie.json`, one for commands
- [ ] Kali: one terminal for `run_demo.sh` / `ssh`
- [ ] Mic on if narrating; otherwise plan to add the SAY lines as captions
- [ ] Do one dry run first (cell B) so the real take is smooth
