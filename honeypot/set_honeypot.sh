#!/usr/bin/env bash
# Honeypot mode switcher (RUN ON PARROT). Switches Cowrie between the static shell and
# the AI (LLM) backend, then restarts. For llm mode it fills the Ollama IP from config.env.
#   ./set_honeypot.sh static     # cells A, B, C, C2, F, F2
#   ./set_honeypot.sh llm        # cells D, E, E2
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -f "$HERE/config.env" ] && . "$HERE/config.env"
OLLAMA_IP="${OLLAMA_IP:-172.20.10.4}"; OLLAMA_PORT="${OLLAMA_PORT:-11434}"
MODE="${1:?usage: ./set_honeypot.sh static|llm}"
CONTAINER="cowrie"
CFG_PATH="/cowrie/cowrie-git/etc/cowrie.cfg"

case "$MODE" in
  static) SRC="$HERE/cowrie_static.cfg" ;;
  llm)
    SRC="/tmp/cowrie_llm.rendered.cfg"
    sed -e "s/__OLLAMA_IP__/${OLLAMA_IP}/g" -e "s/__OLLAMA_PORT__/${OLLAMA_PORT}/g" \
        "$HERE/cowrie_llm.cfg.template" > "$SRC"
    echo "[set_honeypot] Ollama endpoint -> http://${OLLAMA_IP}:${OLLAMA_PORT}" ;;
  *) echo "mode must be static|llm"; exit 1 ;;
esac
[ -f "$SRC" ] || { echo "Missing $SRC"; exit 1; }
echo "[set_honeypot] applying $(basename "$SRC") -> container:$CFG_PATH"
sudo docker cp "$SRC" "${CONTAINER}:${CFG_PATH}"
echo "[set_honeypot] restarting $CONTAINER ..."
sudo docker restart "$CONTAINER" >/dev/null
sleep 4
echo "[set_honeypot] active backend:"
sudo docker exec "$CONTAINER" grep -i "backend" "$CFG_PATH" || true
echo "[set_honeypot] done. Cowrie is now in '$MODE' mode."
