#!/bin/bash
# Sobe o servidor RTSP (mediamtx) e o forwarder (pw_3cams). Se qualquer um cair,
# sai pra o Docker reiniciar o container (restart: unless-stopped).
set -u

if [ ! -f /app/credentials.json ]; then
  echo "[entrypoint] ERRO: /app/credentials.json nao encontrado." >&2
  echo "[entrypoint] Monte as credenciais:  -v ./credentials.json:/app/credentials.json:ro" >&2
  exit 1
fi
if [ ! -f /app/pw_templates/login_2789.bin ]; then
  echo "[entrypoint] ERRO: /app/pw_templates/login_2789.bin nao encontrado." >&2
  echo "[entrypoint] Monte os tokens:  -v ./emu_home/pw_templates:/app/pw_templates:ro" >&2
  exit 1
fi

mediamtx /app/mediamtx.yml &
MTX=$!
sleep 1

python3 /app/pw_3cams.py --rtsp-base "${RTSP_BASE}" --fps "${FPS}" &
APP=$!

# encerra limpo em stop
trap 'kill "$MTX" "$APP" 2>/dev/null' TERM INT
# sai quando QUALQUER um dos dois terminar
wait -n "$MTX" "$APP"
code=$?
kill "$MTX" "$APP" 2>/dev/null
exit $code
