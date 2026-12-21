# PC203 — 3 lenses as RTSP for Frigate (container)

Lightweight container that:
1. wakes the IPC360 camera via the cloud (no app),
2. pulls the local 1080p stream and **decrypts** it (libpwsdknative via Unicorn),
3. **splits the lenses** that arrive multiplexed on a single socket, and
4. publishes **stable RTSP feeds** (`/pc203_1`, `/pc203_2`, `/pc203_3`) that Frigate
   sees as normal cameras.

All in one process: `mediamtx` (RTSP server) + `run.py cams3` (Python forwarder).

---

## How the lenses are separated (technical summary)

The camera runs **one H.264 encoder per lens** and interleaves the lenses' frames in the
same stream. The protocol header has no lens field, but the vendor SEI does
(`sei[16]>>6` on IDRs, `sei[6]&7` on P-frames), so each lens is routed straight to
`pc203_<N+1>`, the same on every restart.

The green screen came from **P-frames never being decrypted**: the library only decrypts
IDRs. `pc203/decrypt.py` now decrypts P-frames as well (see README/PROJECT_PC203.md).

---

## Run

From the **project root** (needs `credentials.json` and the `pw_templates/` folder with
the tokens, both at the root):

```bash
docker compose up -d --build
```

Available feeds (on the Frigate host):

```
rtsp://127.0.0.1:8600/pc203_1
rtsp://127.0.0.1:8600/pc203_2
rtsp://127.0.0.1:8600/pc203_3
```

Test:

```bash
ffplay rtsp://127.0.0.1:8600/pc203_2
docker logs -f pc203-3cams
```

> `network_mode: host` lets the container reach the camera on the LAN (192.168.1.240) and
> publish RTSP on the host's port 8600. From another machine, use the host's IP instead of
> `127.0.0.1`.

---

## Frigate (example `config.yml`)

```yaml
cameras:
  pc203_gate:
    ffmpeg:
      inputs:
        - path: rtsp://127.0.0.1:8600/pc203_1
          roles: [detect, record]
    detect: { width: 1920, height: 1080, fps: 5 }
  pc203_house:
    ffmpeg:
      inputs:
        - path: rtsp://127.0.0.1:8600/pc203_2
          roles: [detect, record]
    detect: { width: 1920, height: 1080, fps: 5 }
  pc203_street:
    ffmpeg:
      inputs:
        - path: rtsp://127.0.0.1:8600/pc203_3
          roles: [detect, record]
    detect: { width: 1920, height: 1080, fps: 5 }
```

Which number is which lens depends on the **discovery order** in the session (the 1st lens
that appears = `_1`). The two main lenses (gate and house) stay continuous; the 3rd (street)
is **intermittent** — the camera only streams it on motion, so `_3` may come and go. Check
the snapshots to see which is which and adjust the names in Frigate.

---

## Tokens (important)

The `pw_templates/` files (`login_2789.bin`, `mgr_tx.txt`) contain **login/mgr account
tokens** — they are **mounted at runtime** (`:ro`) and **never go into the image**.

When they **expire** (the log shows `login failed: token did not arrive`), recapture:
open the app with PCAPdroid, regenerate `pw_templates/` (see `README/PROJECT_PC203.md`) and
restart the container:

```bash
docker compose restart
```

---

## Environment variables

| var            | default                               | what it is                      |
|----------------|---------------------------------------|---------------------------------|
| `RTSP_BASE`    | `rtsp://127.0.0.1:8600/pc203`         | prefix of the RTSP paths        |
| `MTX_RTSPADDRESS` | `:8600` | mediamtx listen port. Not 8554: Frigate's go2rtc already uses it. Keep it equal to the port in `RTSP_BASE` |
| `FPS`          | `15`                                  | fps declared to ffmpeg          |
| `PC203_CAM_IP` | `192.168.1.240`                       | camera's local IP (changes w/ DHCP) |

---

## Image

Multi-stage, `python:3.12-slim` base + static `ffmpeg` + `mediamtx` + the vendor `.so`
+ `unicorn`/`pyelftools`. The `.so` (~48 MB) is proprietary and is baked in —
the image is for **local use**, don't publish it.
