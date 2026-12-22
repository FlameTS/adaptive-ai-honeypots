#!/usr/bin/env bash
# Phase 2 - batch attack runner (RUN ON KALI). Loops N trials of one cell and records a
# UTC time-window per trial to trials_index.jsonl so analyze.py can slice cowrie.json.
#   ./run_attacks.sh <CELL> <N> <scripted|ai|ai_v2>
# IPs come from config.env (same folder). Set the honeypot mode on PARROT first, and
# start controller.py there for cells B, F, F2.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -f "$HERE/config.env" ] && . "$HERE/config.env"

CELL="${1:?need CELL label}"
N="${2:?need number of trials}"
ATTACKER="${3:?need attacker: scripted|ai|ai_v2}"

case "$ATTACKER" in
  scripted) SCRIPT="attack.py" ;;
  ai)       SCRIPT="attack_ai.py" ;;
  ai_v2)    SCRIPT="attack_ai_v2.py" ;;
  *) echo "ATTACKER must be scripted|ai|ai_v2"; exit 1 ;;
esac
[ -f "$HERE/$SCRIPT" ] || { echo "Cannot find $SCRIPT in $HERE"; exit 1; }

INDEX="$HERE/trials_index.jsonl"
GAP_PRE=2; GAP_POST=15

echo "=== Batch: cell=$CELL  trials=$N  attacker=$ATTACKER ($SCRIPT) ==="
echo "Target: ${VICTIM_IP:-unset}:${HONEYPOT_PORT:-2222}   Ollama: ${OLLAMA_IP:-unset}:${OLLAMA_PORT:-11434}"
echo "Recording windows to $INDEX"
for i in $(seq 1 "$N"); do
  sleep "$GAP_PRE"
  SINCE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo ""; echo "---- $CELL trial $i/$N  start=$SINCE ----"
  python3 "$HERE/$SCRIPT" "$CELL"
  UNTIL="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"cell":"%s","attacker":"%s","trial":%d,"since":"%s","until":"%s","host":"kali"}\n' \
     "$CELL" "$ATTACKER" "$i" "$SINCE" "$UNTIL" >> "$INDEX"
  echo "---- $CELL trial $i/$N  end=$UNTIL  (logged) ----"
  sleep "$GAP_POST"
done
echo ""; echo "=== Done: $N trials of cell $CELL. Windows -> $INDEX ==="
