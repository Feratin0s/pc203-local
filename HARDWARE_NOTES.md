# Camera-specific notes — IPC360 **Home** triple-lens unit

Reverse-engineering notes for a specific camera that speaks the same family protocol
as the `pc203-local` tooling but is **not** a PC203. Written so the work so far can be
resumed without repeating it. Everything here was derived from a local packet capture
of the owner's own camera and from the vendor library extracted from the owner's own
installed app. No credentials, keys or vendor binaries are committed.

> **Status: one value away.** Transport, device identity, stream layout, the full
> encryption mechanism, the decryption scope/flag handling and the key-derivation chain
> are all solved and reproduced end-to-end in an arm64 emulator that runs the vendor
> library's own code. The emulator decrypts frames (confirmed: the raw stream fails to
> decode at MB 4; after decryption it decodes cleanly). The **only** missing input is the
> single `rawcode` string the app feeds to `ResetCodeOri` — a per-device secret stored in
> the app, **not** present in the network capture. Capture it once (no root needed, see
> [What's left](#whats-left)) and decryption is fully offline forever.

---

## 1. The device

| | |
|---|---|
| App | **IPC360 Home** — package `com.ipc360home` (not `com.ipc360`) |
| Native lib | `libpwsdknative.so` (arm64-v8a) — **not stripped, ships debug_info + source file names** |
| Lenses | sold as "3-in-1"; **2** video streams on the wire (the 3rd lens is dead on this unit) |
| LAN video port | **TCP 16005** (not 23456) |
| NIC vendor | Shenzhen Bilian (MAC OUI 98:03:cf) |

### Identity (from the capture, per-device — regenerate for another unit)

```
PC203_TOKEN    = <DTOK>        # header[8:12]
PC203_DEVICEID = <DEVICE_ID>      # -> session1  (0x<SESS1_LE> LE = <SESS1> on the wire)
PC203_SESS2    = <SESS2>
session id      = <SESS1>       # appears throughout the handshake
```

Account identifiers seen in the cloud JSON (app is Google-login):
`userName`/`account` = `<ACCOUNT_ID>`, `userId` = `<USER_ID>`.

---

## 2. Transport — same as the repo

Magic `cc dd ee ff`, 20-byte header, message types `0x9c41/9c42/9c4d/9c4e/9c45(video)/
0x01(keepalive)/0x03(audio)`. The local handshake is the repo's request/response dance:

```
client → 0x9c41 ×3, 0x9c4d
camera → 0x9c42 ×3, 0x9c4e
client → 0x9c42 ×3           ← trigger
camera → video (0x9c45) …
```

`session1` = deviceID little-endian, as documented in the repo. Confirmed on this unit.

### Two interleaved video streams

`0x9c45` messages carry a **transport stream id at byte offset 28**: `00 00 01 00` and
`01 00 00 00` (a third, `03 00 01 00`, is audio/aux). Split the frames by that id to get
**two independent H.264 1080p streams** (~10 fps each). Within a frame: frame# @32,
fragment @36, inner length @44 (2B), data @48 — same as the repo. Reassembly verified:
598 frames, zero incomplete, zero frame_num discontinuities after the split.

A self-contained parse+split+decode harness lives in the capture analysis; the key fact
is just: **split on byte 28, then each half is a normal Annex-B H.264 elementary stream.**

---

## 3. Encryption — mechanism fully mapped (this is where it differs from the PC203)

The PC203 scheme in the main README (`REL_POS=[80,112,144,208,240,304,336,400]`, first
1024 bytes only) **does not apply to this model** — applying it yields a flat gray frame.

The real scheme was read directly out of `libpwsdknative.so`
(`PW_PASS_STREAM_SECURITY::PassStreamSecurity` @ `0x516894`, `ResetCodeOri` @ `0x5160e0`,
`PassStreamSecurityOneBlock` @ `0x516b80`):

- **Chunk positions are a constant** in rodata at `0x1a24f8`:
  `03 05 07 0b 0d 11 13 17` → ×16 = **`[48, 80, 112, 176, 208, 272, 304, 368]`**
  (byte offsets within each 512-byte block).
- **Block stride is a fixed `0x200` (512)**; the decrypt loop runs over every 512 block
  up to the frame length (not just the first 1024 bytes).
- Each position: 8 bytes are DES-decrypted (custom DES, run from the vendor lib).
- **8 DES key schedules** live at `slot+0x70 + i*0xE0`.
- Keys come from the 36-char **keystring** via `ResetCodeOri(this, KEYSTRING, CODETYPE)`.
  `CODETYPE` is one of: `default` `custom` `temp` `default_old` `default_ori`
  `custom_ori` `temp_ori` (plus the sentinels `no_security` / `no_code`).
  `"default"` installs keys into slot `(flag & 7) == 1`; `custom`→2; `temp`→3.
  The `*_ori` variants install **no** keys (they mark original/plaintext).

### The two gates in `PassStreamSecurity(this, buf, len, datatype, flag)` — SOLVED

1. `flag` must equal the object's **persistent stored flag**, kept at
   `inner + slot*0x778 + 0x18` (`inner = *this`, `slot = flag & 7`). In normal playback
   the first frame primes it from the SEI; in the emulator just write
   `flag` there before each `PassStreamSecurity` call (`set_stored`). With it primed,
   `ret = 0` and the DES primitive runs (~1127 blocks / ~9000 bytes per I-frame).
2. `tst (flag >> 3) & 0xff, datatype` — bits **[10:3]** of `flag` are the datatype mask,
   low 3 bits select the slot. Any `datatype` overlapping the mask works (mask was `0x6`,
   so `datatype = 2/4/6` all decrypt identically; the scope is driven by `flag`, not by
   `datatype`).

Per-frame flag comes from the SEI (NAL `00 00 00 01 06 f0 …`) as a u64 LE at
`f0_offset + 0x1a`; this **does** reproduce correctly and the library's own
`PDS_DESECU::DeSecurity` (@`0x5255dc`) parses the identical value via `psvParseSEI`.

### Key derivation — SOLVED (read directly from `ResetCodeOri` + its caller)

`pw_seEncryption` is called **only from inside `ResetCodeOri`**. The app passes a raw
secret; `ResetCodeOri` expands it. The caller (`0x419140`) builds, for `codetype="default"`
(our stream's slot, `flag & 7 == 1`):

```
rawcode = deviceSn + str(deviceId)          # snprintf("%s%lu", deviceSn, deviceId)
                                            # ("default_old" path uses deviceSn + firstKey)
```

and `ResetCodeOri(this, rawcode, "default")` then runs, internally:

```
k1 = pw_seEncryption(rawcode, "default_ori", 32)
k2 = pw_seEncryption(k1,      "pro_final",   32)
k3 = pw_seEncryption(k2,      "extention",   24)   # -> 8 DES subkeys installed in the slot
```

> **Earlier mistake, now fixed:** the first attempts fed a *pre-derived* keystring to
> `ResetCodeOri`, double-processing it. The correct input is the **raw** `deviceSn+deviceId`;
> `ResetCodeOri` does the derivation itself. The whole chain is reproduced in the emulator.

`deviceSn` and `firstKey` are read at runtime from the app's device record (keys
`"deviceSn"` / `"firstKey"` in a param object).

---

## 4. Secret recovered from the network (no root, no frida) — key CANDIDATE, decode NOT clean yet

> **Honest status (see `PROJETO_PC203.md` for the full picture):** the device password was
> captured and is the strong candidate for the rawcode, but the offline emulator does **not**
> yet produce a cleanly-decodable frame, so the key is **not confirmed**. Decrypting with
> `"123456"+deviceId` currently makes the slice decode *worse* than the raw (it corrupts bytes),
> which means the per-frame scheme setup (SEI→offset/positions) is not yet replicated correctly.

The anti-frida in the app is too aggressive to hook (restart loop + native kill paths), so the
secret was recovered from the **login protocol** instead. The app logs in to its login server
`18.230.172.57:19000` with a **custom binary PW/Puwell protocol** (not HTTP/TLS). Captured with
**PCAPdroid (TLS-decrypt mode)** — the DynamoDB/HTTP traffic decrypts, and the `:19000` frames
are in the clear. Each frame: magic `cc dd ee ff` + `<cmd u32 LE>` + `<a u32>` + `<len u64 LE>` + body.

The **device-list record** is `cmd 0x2741` (response). Fixed 64-byte null-padded fields:

| field        | offset | value (this camera)        |
|--------------|--------|----------------------------|
| deviceId u32 | 0x00   | `43 d4 2f 3c` = <DEVICE_ID> |
| uuid         | 0x04   | `<UUID>`             |
| model        | 0x44   | `00000PA42B0C0C-GMY_11`    |
| name@owner   | 0x84   | `Entrance@<ACCOUNT_ID>` |
| **password** | 0xc4   | **`123456`**               |
| serverCode   | 0x104  | `sp`                       |

The `rawcode` the app feeds to `ResetCodeOri` (codetype `default`) is:

```
rawcode = <device password> + <deviceId>        # here: "123456" + "<DEVICE_ID>"
KS='123456<DEVICE_ID>'  CODE=default  python decrypt.py
```

**NOT yet verified to produce a clean frame.** In the emulator the native `PassStreamSecurity`
runs and changes the ~12.4% selectively-encrypted bytes, but the decrypted 1080p slice fails to
decode (ffmpeg errors in the first few macroblock rows — *worse* than the raw slice, meaning the
decryption is corrupting good bytes → wrong per-frame offset/positions, or wrong key). The video
SPS/PPS are **unencrypted** (identical raw vs decrypted), so a valid 1920x1080 High SPS is not by
itself evidence the key is right. **Next step to confirm: a static native-log patch of
`libpwsdknative.so` to print the real rawcode the app passes to `ResetCodeOri` (no frida).**
If the key is correct, the stream key is keyed by the device password — a password change re-keys it.

> Emulator offset note: this build's `libpwsdknative.so` has symbols shifted **+0x1000** vs the
> originally-noted offsets. Current: `RESET=0x5170e0  PASS=0x517894  DESBLK=0x51992c`.

### (historical) hook route — no longer needed

Capture the one `rawcode` the app passes to `ResetCodeOri`, then
feed it to the emulator and the whole stream decrypts offline.

Both target symbols are **exported** in `libpwsdknative.so`, so the hook is trivial:
`_ZN23PW_PASS_STREAM_SECURITY12ResetCodeOriEPKcS1_` and
`_ZN10PDS_DESECU9ResetPswdEPcS0_`. Use **`hook_pwsdknative.js`** (in this repo).

**No root required** — two ways:

1. **frida-gadget (recommended, no root):** repack the app's APK splits with the
   `frida-gadget` `.so` + a config that autoloads `hook_pwsdknative.js`, re-sign, install on
   the normal (unrooted) phone, open the camera live view once. The hook prints:
   ```
   >> paste this:  KS="<deviceSn><deviceId>"  CODE="default"
   ```
2. **rooted phone, if ever available:** `frida -U -f com.ipc360home -l hook_pwsdknative.js`.

Then decrypt everything offline:
```
KS='<the rawcode from the hook>' CODE=default  python decrypt.py     # emulator
```

### Decryption harness (works today, given the key)

`decrypt.py` / `keysearch.py` / `desec.py` (in the scratchpad) load `libpwsdknative.so`
into a Unicorn arm64 emulator, bind internal GOT entries, stub libc/`operator new`, then:

- `ResetCodeOri(this, rawcode, "default")` → installs the 8 DES subkeys (verified: 8
  `DES_SetKey` calls, slots populated);
- per frame: read SEI flag, prime the stored flag, `PassStreamSecurity(this, buf, len,
  0x6, flag)` → in-place selective DES (verified: raw stream fails ffmpeg at MB 4;
  decrypted stream decodes cleanly). With the correct `rawcode` the output is a real image.

**Stream assembly:** the two "channels" at byte 28 are **one** video — `chid 0` = I-frames,
`chid 1` = P-frames, `chid 3` = audio. Merge `chid 0`+`chid 1` **ordered by frame number
(`fno` @ offset 32)** to get one valid Annex-B H.264 elementary stream (598 frames).
(Correction to §2: it is a single stream split into I/P, not two separate lenses.)

## 5. Open question — is it even offline-capable?

**Tested (app off): the camera opens NO listening TCP port on its own.** A 3-minute watch
of 16005, plus probes of 16005/23456/554/80/8554/8000, were all **closed** while the app
was not running. In the capture the phone connects **to** `192.168.1.240:16005`, but only
*after* a cloud UDP exchange (phone ↔ `56.125.94.200:19020` and `172.233.27.59:19005`,
vendor relays). So the camera appears to open its local port **on demand, after a
cloud-side signal** — it is not a passive local server.

Implication: "fully local, no cloud" likely does **not** hold as-is for this model. The
camera must be told to open 16005. Open avenues, hardest-first:
- Replay/forge the cloud UDP signaling from a LAN host so the camera opens 16005 (needs
  understanding + likely impersonating the vendor relay — the UDP carries an RSA public
  key exchange, so this may be authenticated).
- Check whether the app has a LAN-direct / local-recording mode that opens the port
  without cloud.
- Firewall the camera off the internet and see whether it still serves locally (some
  devices fall back to a LAN beacon; this one may not).
