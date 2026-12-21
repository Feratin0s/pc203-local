# PC203 Project — IPC360 Home camera → Frigate/RTSP (no cloud in the video path)

> **Project guide document.** Written so you can follow along calmly, from scratch.
> Honest status, architecture, what's done, what's left, and the step-by-step.
> Last updated: 2026-12-19.

---

## 0. STATUS: SOLVED ✅ — standalone working end-to-end

On 2026-12-19 we closed the **complete, app-free** pipeline: Kali itself wakes the camera
through the cloud, pulls the **live 1080p stream**, decrypts it and publishes **clean RTSP** for Frigate/VLC.
Validated with a live frame (current timestamp, no green) and a stable RTSP feed (~20 fps).

### How to run

```bash
# 1) RTSP server (mediamtx) — leave it running
cd <mediamtx folder> && ./mediamtx mediamtx.yml      # listens on :8554

# 2) the standalone receiver (login -> wake camera -> stream -> decrypt -> RTSP)
cd ~/Desktop/pc203-local
PWSDK_LIB=<path>/libpwsdknative.so \
  python3 run.py standalone --rtsp rtsp://127.0.0.1:8554/pc203
# reconnects on its own if it drops. Ctrl+C to stop.
```

- **View in VLC (on Kali):** `rtsp://127.0.0.1:8554/pc203`
- **Frigate / another machine:** `rtsp://192.168.1.187:8554/pc203`  (Kali's IP on the LAN)

### How `pc203/standalone.py` works (summary)

1. **Login** `18.230.172.57:19000` (plaintext): sends the stored `0x2789` frame
   (`pw_templates/login_2789.bin`, with your tokens) → receives **SESS2 = `<SESS2>`**
   (device's fixed token) + a **fresh mgr-token**.
2. **Mgr** `54.232.194.52:19001`: replays the captured packets
   (`pw_templates/mgr_tx.txt`) **packet-by-packet, with the original timing**, only swapping the
   mgr-token in the 1st packet. This makes the camera **open the 16005 listener**. Kept alive with keepalives.
3. **Camera** `192.168.1.240:16005`: handshake (SESS2) → `0x9c45` stream → decrypt
   with the key `<DECRYPT_KEY>` (`PDS_DESECU::DeSecurity`) → H.264 → ffmpeg → RTSP.

### Limitations / maintenance

- **Login tokens can expire.** If login fails ("LOGIN REJECTED" in the log), force-stop the
  official app, reopen it with **PCAPdroid** capturing, and run
  `python3 tools/make_templates.py <capture>.pcap` (extracts the `0x2789` frame from `:19000`,
  the TX packets from `:19001`, the 16005 handshake and the keys). SESS2 stays fixed.
  `pw_templates/` is re-read on every login, so a running container picks it up without a restart.
- The owner-account/uuid record that the keys derive from is a `0x2741` message on `:19000`.
  deviceId sits in it as a binary u32 LE, followed by `<name>@<account>` and the device password.
- Needs the **mediamtx running** and the **clean libpwsdknative.so** (from the APK split, 48,662,568 bytes).
- The templates in `pw_templates/` contain **your account's tokens** → they're in `.gitignore`, don't commit them.
- `h264 ... MB` errors in the ffmpeg log when connecting come from joining mid-GOP; they go away at the keyframe,
  and Frigate handles that fine.

### 3 LENSES SEPARATED ✅ — `pc203/cams3.py` (demux by SEI lens id)

The camera runs **one H.264 encoder per lens** and **interleaves the lenses' frames on the same
socket**, with no lens field in the protocol header (`@28`=I/P type, `@32`=global frame
counter, `@36`=global fragment counter — none identify the lens).

**The lens id is in the vendor SEI** (NAL 6, payload starts with `0xf0`):

| frame | SEI form | lens id |
|---|---|---|
| IDR | long, 196 B, `f0 c0 ...` | `sei[16] >> 6` (0x00 / 0x40 / 0x80) |
| P   | short, 20 B, `f0 10 50 50 ...` | `sei[6] & 7` |

Verified on live captures: 1574/1574 P-frames matched the H.264 `frame_num` chains (each
lens's IDR resets `frame_num` and each P adds +1). Lens N goes to `pc203_<N+1>`, the same
on every restart. Lens 0 is a **PTZ** lens that pans and tracks people (it draws a red
box), so the old 24×24 thumbnail classifier opened new "lenses" or picked the wrong slot
every time it moved. That classifier and the `frame_num`-chain heuristic were removed.

### GREEN SCREEN ROOT CAUSE ✅ — P-frames were never decrypted

The camera encrypts **every** frame. From the slice start code, it encrypts the even bytes of
8 × 16-byte regions at `[80,112,144,208,240,304,336,400]` in each 512-byte block (first
1024 B). `PDS_DESECU::DeSecurity` only decrypts frames that carry the **long IDR SEI and a
NAL-5 slice**, and it returns P-frames untouched. Each P-frame then decoded its first
~5–10 MB rows (those come before the first encrypted byte) and ffmpeg concealed the rest
(~7400 of 8160 MBs), which showed up as the green lower part of the picture. The earlier
"P decodes clean" checks missed this because `-v error` hides the `concealing` lines.

Fix in `PwDecryptor.decrypt`: for a P-frame, take the last IDR's SEI+SPS+PPS header, add
the P slice with its NAL type changed to 5, run DeSecurity, cut the header off again and
restore the original NAL byte. Result on live captures: **0 concealed frames, 0 decode
errors** on every lens.

```bash
PWSDK_LIB=<path>/libpwsdknative.so \
  python3 run.py cams3 --rtsp-base rtsp://127.0.0.1:8554/pc203
```
Publishes separate feeds: `rtsp://.../pc203_1`, `.../pc203_2`, `.../pc203_3`.

- Validated (2026-12-21, offline replay of 90 s of live capture, 2018 frames): every frame
  routed and none untagged. `_1`/`_2` decode with 0 concealed MBs and 0 errors.
- The 3rd lens (street) is **intermittent** — the camera only streams it on motion, so `_3`
  comes and goes. The two main ones stay continuous.
- The lens→path mapping is **fixed** (from the SEI id): `_1` = PTZ lens, `_2` = fixed lens,
  `_3` = intermittent lens.

### Run on the Frigate server (Docker) ✅ — `docker/`

Lightweight container (`mediamtx` + `run.py cams3` + static ffmpeg; `python:3.12-slim` base, ~446 MB):

```bash
docker compose up -d --build   # from the project root (docker-compose.yml lives at the root)
```
The **`credentials.json`** and the **tokens** (`pw_templates/`) are **mounted at runtime**, never baked into the image.
`network_mode: host` lets the container find the camera on the LAN and publish RTSP on the host's :8554.
Details, an example Frigate config and token rotation: `docker/README.md`.

---

## 1. The goal (in one sentence)

Grab the video from your **triple-lens IPC360 Home** camera directly on your local network,
**decrypt** that video, and deliver an **RTSP stream** that **Frigate** (or VLC) can open —
without depending on the official app to watch.

**What you accept (your call):** the "trigger" to turn the camera on may go through the cloud.
What matters is getting a **stable connection** to Frigate once it's on.

---

## 2. How the camera works (overview)

The camera is NOT an ordinary RTSP server. It's a "cloud" camera from the manufacturer
**Puwell/Virtavo** (IPC360 brand). The real flow is like this:

```
   [IPC360 App]  --login-->  [Login server 18.230.172.57:19000]   (proprietary "PW" protocol)
        |                              |
        |  <-- camera list + device password
        |
        |  --connects-->  [mgr server 54.232.x:19001]  (stream session, gives a TOKEN)
        |                              |
        |                              v
        |                     tells the camera: "open port 16005 and accept client X"
        |
        v
   [Camera 192.168.1.240:16005]  --encrypted video-->  [App]
```

**Key points this implies:**

- The camera's local **16005** port **stays CLOSED** when the app isn't active.
  It only opens **after a cloud signal** (login + mgr), and accepts a connection only from
  whoever has a valid **session token** (called `SESS2` here), which is **temporary**.
- The video on 16005 is **selectively encrypted H.264** (only part of the bytes are
  ciphered, ~12%, plus the "SEI" header). Without decrypting, VLC/Frigate can't decode the image.

---

## 3. YOUR camera's identity (captured data)

| Field | Value | Where it came from |
|---|---|---|
| Model | `00000PA42B0C0C-GMY_11` (firmware V7.02.95) | login |
| Name | `Entrance` | login |
| Local IP | `192.168.1.240` | network |
| Video port | `16005` (opens on demand) | pcap |
| **deviceId** | `<DEVICE_ID>` | login/cloud |
| **uuid (MAC)** | `<UUID>` | login/cloud |
| **device password** | `123456` | login (`:19000`) |
| serverCode | `sp` (São Paulo / AWS) | login |
| Owner account | `<ACCOUNT_ID>` (userId <USER_ID>) | login/cloud |
| Shared account | `<EMAIL_REDACTED>` (userId <USER_ID2>) | login/cloud |

Handshake observed on 16005 (app → camera): types `0x9c41` (×3), `0x9c4d`, `0x9c42` (×3 = the
video "trigger"), with `SESS1 = deviceId in little-endian = 43 d4 2f 3c`,
`SESS2 = <SESS2>` (session token), and a `0x29` flag.

---

## 4. How we captured this data — **PCAPdroid with TLS decryption** (no root)

We tried two routes that **did NOT work** (see section 7) and one that **worked**:

The manufacturer uses HTTPS + its own binary protocol. The trick was to use the **PCAPdroid** app
(packet capture on the phone itself, no root) with the **TLS decryption mode on**, filtering the
IPC360 app. With that:

- The **DynamoDB/HTTP** traffic (AWS) came out in **cleartext** → we saw the capability list,
  account, deviceId, uuid.
- The **login on `18.230.172.57:19000`** uses its own binary protocol (not HTTP), but travels
  **in the clear** (not ciphered beyond the TLS that PCAPdroid opened). There the device
  registration appeared with the **password `123456`**.

### Login protocol structure `:19000` (reference)
Each message: `cc dd ee ff` (magic) + `cmd` (u32 LE) + `a` (u32) + `length` (u64 LE) + body.
The device registration is `cmd 0x2741`. 64-byte fields (zero-padded):

```
offset 0x00  deviceId (u32 LE) = <DEVICE_ID>
offset 0x04  uuid      = "<UUID>"
offset 0x44  model     = "00000PA42B0C0C-GMY_11"
offset 0x84  name@owner = "Entrance@<ACCOUNT_ID>"
offset 0xc4  PASSWORD  = "123456"     <-- the missing secret
offset 0x104 serverCode= "sp"
```

---

## 5. How the video is encrypted (the "lock")

The app's native library, **`libpwsdknative.so`** (ARM64), does the encryption. The functions:

- `PW_PASS_STREAM_SECURITY::ResetCodeOri(this, rawcode, codetype)` — takes a **raw secret**
  (`rawcode`) and derives **8 DES subkeys**. For `codetype = "default"`, the app builds:

  ```
  rawcode = <device_password> + <deviceId>     (e.g. "123456" + "<DEVICE_ID>")
  ```

- `PW_PASS_STREAM_SECURITY::PassStreamSecurity(this, buf, len, datatype, flag)` — decrypts
  the frame. It's **selective**: it touches only ~8 positions per 512-byte block (≈12% of the slice),
  guided by a **flag** embedded in each frame's **SEI** header.

To study this **offline** (without the phone), we built an **emulator**: we run the
`libpwsdknative.so` inside **Unicorn** (an ARM64 CPU emulated in Python) and call the library's
real functions over the frames captured in the pcap.

> ⚠️ **Important technical detail:** your `libpwsdknative.so` has its addresses shifted
> **+0x1000** relative to an earlier version. Correct offsets in this build:
> `ResetCodeOri = 0x5170e0`, `PassStreamSecurity = 0x517894`, DES block = `0x51992c`.
> (Already fixed in the scripts.)

---

## 6. STATUS — DECRYPTION SOLVED ✅

### ✅ Solved (for real, with a clean image as proof)
- **Captured the camera's data** over the network, no root (PCAPdroid + TLS): deviceId, uuid,
  login protocol, 16005 handshake.
- **REAL KEY recovered** via a native log patch (no frida): the key was NOT the password
  `123456` — it's **`<DECRYPT_KEY>`** = `<ACCOUNT6>` (first 6 chars of the **owner account**
  `<ACCOUNT_ID>`) + `<DEVICE_ID>` (deviceId). Codetype `default`.
- **Correct decryptor identified:** **`PDS_DESECU::DeSecurity`** (NOT `PassStreamSecurity`).
  It reads the SEI internally and only alters ~128 bytes per frame. `PassStreamSecurity` is never
  called during streaming (confirmed by logging on the device).
- **CLEAN 1080p IMAGE decoded** straight from the pcap: `pc203_resultado/camera_1080p.mp4` and
  `amostra_*.png` show the real street scene, sharp, full color, no corruption.

### ✅ How the decode works (the winning recipe)
`PDS_DESECU` ctor → `ResetPswd(this, "<DECRYPT_KEY>", "default")` → per frame
`DeSecurity(this, frameBuf, len, 1)`. Emulated in `tools/desec.py` (offsets of the clean lib:
ctor `0x525464`, ResetPswd `0x5254fc`, DeSecurity `0x5255dc`).

### ⚠️ Minor detail (offline demo only)
- The camera is **triple-lens** and sends several channels/resolutions. Merging the 5 TCP
  connections from the capture mixes channels (frame-number collision). On the **live feed this
  doesn't exist** (the receiver subscribes to 1 channel only). The main channel's 1080p I-frames decode perfectly.

### ❌ Remaining (the path is now clear)
- **Live** connection (receiver → camera → DeSecurity decrypt → RTSP → Frigate).

---

## 6b. Main / sub stream select (cmd `0x4f5d`) — 2026-12-21

The camera has a native substream. In the 19-Dec capture the app's SD/HD switch shows up on
the **mgr channel** (`:19001`) as cmd `0x4f5d`, one message per lens:

```
body = SESS1(4) + SESS2(4) + u32 2 + u32 value      value = lens*10 + q
q = 0 -> main 1920x1080 (SPS 67640028)    q = 1 -> sub 640x360 (SPS 67640016)
HD:  0, 10, 20        SD:  1, 11, 21
```

Verified live from this machine (decrypted, `ffmpeg -v info` = 0 concealed MBs):
- `sub` on every lens -> 640x360 on every lens, stable over 40 s;
- mixed (`0, 11, 20`) -> lens 1 at 1080p and lens 2 at 360p **on the same connection**, so
  the choice is per lens;
- sending `0x4f5d` mid-stream switches the running 16005 stream (no reconnect);
- a **second** 16005 connection is refused (`ECONNREFUSED`) while one is open, so main
  and sub of the same lens can't be pulled at the same time.

Implemented as `--quality` / `PC203_QUALITY` (`pc203/standalone.py: parse_quality,
_set_quality`), which rewrites the `0x4f5d` values in the replayed mgr trigger.

## 7. Dead ends (don't repeat)
- **Rooting the Xiaomi 11T (agate):** blocked by a "wall" of a signed unlock token (RSA) in the
  bootloader. No practical root.
- **Frida (gadget in the APK):** the gadget loads, but the app has **aggressive anti-frida** — it
  detects it and kills itself in a restart loop. Couldn't get the hook to fire.
- That's why capture went through the **network (PCAPdroid)**, which worked.

---

## 8. Project file map

```
pc203-local/
├── run.py                  <- entry point: run.py cams3 | run.py standalone
├── credentials.json        <- YOUR keys/tokens (gitignored; copy from credentials.example.json)
├── pw_templates/           <- login/mgr tokens (gitignored)
├── docker-compose.yml      <- brings up the container (at the root)
├── pc203/                  <- the package (code that runs)
│   ├── config.py           <- reads credentials.json + resolves pw_templates/
│   ├── decrypt.py          <- decryptor PDS_DESECU::DeSecurity (libpwsdknative.so under Unicorn)
│   ├── standalone.py       <- wakes the camera, decrypts, publishes 1 RTSP feed
│   └── cams3.py            <- splits the 3 lenses (frame_num demux) -> 3 RTSP feeds
├── docker/                 <- Dockerfile, entrypoint, mediamtx.yml
├── tools/                  <- RE/exploration scripts (reference)
│   ├── old_decrypt.py      <- decrypts a whole pcap (PassStreamSecurity path)
│   ├── desec.py            <- alternative path (DeSecurity)
│   ├── keysearch.py        <- tries several key candidates (rawcode)
│   └── pc203_live.py       <- live receiver (earlier version; uses the pc203 package)
├── original/               <- AndreaITAL's original project (different camera, PC203/PD203L-Y1)
├── README.md               <- overview of this fork (start here)
└── README/                 <- docs + images
    ├── PROJECT_PC203.md    <- THIS guide (main read)
    ├── HARDWARE_NOTES.md   <- detailed technical notes
    └── photos/             <- product photo (cam-example.png)
```

### How to run the offline emulator (RE reference)
```bash
# deps: unicorn, pyelftools, capstone
export PWSDK_LIB=/path/to/libpwsdknative.so
export CAM_BIN=/path/to/cam2app.bin          # camera->app frames extracted from the pcap
KS='123456<DEVICE_ID>' CODE=default python tools/old_decrypt.py
# -> DECALL.h264  (then: ffmpeg -f h264 -i DECALL.h264 out.mp4)
```

---

## 9. Roadmap to reach Frigate/RTSP

### Step A — CONFIRM the key and the setup (unlock the decode) 🔑
Since the phone has anti-frida, the safest way is a **static patch on
`libpwsdknative.so`** that **logs** the real `rawcode` the app passes to
`ResetCodeOri` (a native "trampoline" that calls `__android_log_print`). Since it's **not frida**,
the anti-frida doesn't detect it. With the real `rawcode` in hand:
- we confirm whether it's `123456`+deviceId (or something else),
- and we see the correct setup to fix decryption in the emulator.

### Step B — clean offline DECODE
With the right key/setup, `decrypt.py` should produce a `.h264` that ffmpeg decodes
in full. Final proof: a watchable `.mp4` from your camera.

### Step C — live RECEIVER → RTSP → Frigate/VLC
1. Let the camera "wake" (the app or a cloud trigger opens 16005 and gives the `SESS2` token).
2. Our receiver connects to `192.168.1.240:16005`, does the handshake (`SESS1`=deviceId,
   `SESS2`=session token, flag `0x29`), receives the `0x9c45` frames.
3. Decrypts each frame (Step B code) and emits H.264 Annex-B.
4. `ffmpeg` packages it as **RTSP** (e.g. via `mediamtx`) → **Frigate/VLC** open it.

**Watch-out for Step C:** the `SESS2` token is temporary and comes from the cloud. For a
**stable** connection, we'll have to either (a) capture `SESS2` each session, or (b) replay the
mini cloud flow (login `:19000` + mgr `:19001`) to get a new token when it drops.
We solve that in Step C, once the video is decoding.

---

## 10. Summary so you don't get lost

1. **We already have:** the camera's data (password `123456`, deviceId, etc.) and the map of how
   the video is ciphered. Captured over the network, no root.
2. **The main thing left:** make the decryption produce a **clean image**. That's the current technical knot.
3. **Plan:** (A) log the real key with a native patch (no frida) → (B) clean offline decode
   → (C) live receiver with RTSP output for Frigate.
4. **Your "ok":** the cloud trigger to turn the camera on is acceptable; the focus is a stable
   connection to Frigate.
```
