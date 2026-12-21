#!/bin/bash
# Start the RTSP server (mediamtx) and the forwarder (run.py cams3). If either one dies,
# exit so Docker restarts the container (restart: unless-stopped).
set -u

if [ ! -f /app/credentials.json ]; then
  echo "[entrypoint] ERROR: /app/credentials.json not found." >&2
  echo "[entrypoint] Mount the credentials:  -v ./credentials.json:/app/credentials.json:ro" >&2
  exit 1
fi
if [ ! -f /app/pw_templates/login_2789.bin ]; then
  echo "[entrypoint] ERROR: /app/pw_templates/login_2789.bin not found." >&2
  echo "[entrypoint] Mount the tokens:  -v ./pw_templates:/app/pw_templates:ro" >&2
  exit 1
fi

# mediamtx config: adds the RTSP login if credentials.json has "rtsp_password"
python3 -m pc203.mtxconf /app/mediamtx.yml /tmp/mediamtx.yml || exit 1

mediamtx /tmp/mediamtx.yml &
MTX=$!
sleep 1

python3 /app/run.py cams3 --rtsp-base "${RTSP_BASE}" --fps "${FPS}" --quality "${PC203_QUALITY:-main}" &
APP=$!

# clean shutdown on stop
trap 'kill "$MTX" "$APP" 2>/dev/null' TERM INT
# exit when EITHER of the two ends
wait -n "$MTX" "$APP"
code=$?
kill "$MTX" "$APP" 2>/dev/null
exit $code
