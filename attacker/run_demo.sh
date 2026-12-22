#!/usr/bin/env bash
# LIVE DEMO driver (RUN ON KALI). Runs ONE trial of a demo cell with preflight checks.
#   ./run_demo.sh          # headline cell E2 (deception-aware attacker vs LLM honeypot; needs Ollama)
#   ./run_demo.sh b        # safe offline fallback: cell B (adaptive vs scripted; no LLM)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -f "$HERE/config.env" ] || { echo "config.env not found next to run_demo.sh"; exit 1; }
. "$HERE/config.env"

CELL="${1:-E2}"
case "$CELL" in
  E2|e2) CELL=E2; SCRIPT=attack_ai_v2.py; NEEDS_LLM=1; MODE="LLM honeypot (set_honeypot.sh llm on Parrot)";;
  B|b)   CELL=B;  SCRIPT=attack.py;       NEEDS_LLM=0; MODE="static + controller.py running on Parrot";;
  *) echo "usage: ./run_demo.sh [E2|B]"; exit 1;;
esac

echo "=== Preflight (cell $CELL) ============================================"
if ping -c1 -W2 "$VICTIM_IP" >/dev/null 2>&1; then echo "[ok]  honeypot $VICTIM_IP reachable"
else echo "[FAIL] cannot reach honeypot $VICTIM_IP — check VICTIM_IP in config.env"; exit 1; fi
if nc -z -w3 "$VICTIM_IP" "$HONEYPOT_PORT" 2>/dev/null; then echo "[ok]  SSH honeypot port $HONEYPOT_PORT open"
else echo "[warn] port $HONEYPOT_PORT not confirmed — is Cowrie running on Parrot?"; fi
if [ "$NEEDS_LLM" = 1 ]; then
  if curl -s --max-time 4 "http://$OLLAMA_IP:$OLLAMA_PORT/api/tags" | grep -q "llama3.2"; then
    echo "[ok]  Ollama $OLLAMA_IP:$OLLAMA_PORT serving llama3.2:3b"
  else
    echo "[FAIL] Ollama not reachable / model missing at $OLLAMA_IP:$OLLAMA_PORT"
    echo "       -> run the offline fallback instead:  ./run_demo.sh b"; exit 1
  fi
fi
echo "======================================================================"
echo "Parrot must be in: $MODE"
echo "Running ONE trial of cell $CELL ..."; echo ""
python3 "$HERE/$SCRIPT" "$CELL"
echo ""
echo "=== Done. Attacker ground truth: ground_truth.jsonl / ai_decisions.jsonl ==="
echo "On PARROT, score this run:   python3 score.py $CELL"
