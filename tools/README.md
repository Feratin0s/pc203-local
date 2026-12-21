# tools/ — RE / exploration scripts (reference)

Standalone one-off scripts from the reverse-engineering work. The production pipeline lives in
the `pc203/` package (run via `../run.py`); these are kept for reference. They run the vendor
`libpwsdknative.so` (arm64) under a Unicorn emulator to decrypt the camera's
selectively-encrypted H.264 locally. See ../README/HARDWARE_NOTES.md for the full method.

## Inputs (not committed — your own capture / your own app's lib)
- `PWSDK_LIB`  path to libpwsdknative.so  (default: ../lib_so/libpwsdknative.so)
- `CAM_BIN`    concatenated camera→phone 0x9c45 payloads from your pcap (default: ./cam2app.bin)
- `KS`         the rawcode captured by ../hook_pwsdknative.js  (e.g. "<deviceSn><deviceId>")
- `CODE`       code type, usually `default`

## Use
    pip install unicorn pyelftools   # (+ capstone for the disasm scripts)
    KS='<rawcode from hook>' CODE=default python old_decrypt.py
    # -> DECALL.h264 ; then: ffmpeg -f h264 -i DECALL.h264 out.mp4

- `old_decrypt.py`   — full decode of the merged I+P stream, writes DECALL.h264
- `desec.py`         — drives the library's own PDS_DESECU::DeSecurity end-to-end
- `keysearch.py`     — brute candidate rawcodes with a pixel-variance success metric
- `make_templates.py` — **setup tool**: PCAPdroid .pcap → `pw_templates/` + `credentials.json` (see main README)
- `extract_cam2app.py` — pull the camera→phone 0x9c45 payloads out of a pcap
- `pc203_live.py`    — earlier live receiver (superseded by `pc203/standalone.py` + `cams3.py`)
