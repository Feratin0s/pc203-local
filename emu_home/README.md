# IPC360 Home — offline decryption emulator

Runs the vendor `libpwsdknative.so` (arm64) under a Unicorn emulator to decrypt the
camera's selectively-encrypted H.264 locally. See ../HARDWARE_NOTES.md for the full method.

## Inputs (not committed — your own capture / your own app's lib)
- `PWSDK_LIB`  path to libpwsdknative.so  (default: ../lib_so/libpwsdknative.so)
- `CAM_BIN`    concatenated camera→phone 0x9c45 payloads from your pcap (default: ./cam2app.bin)
- `KS`         the rawcode captured by ../hook_pwsdknative.js  (e.g. "<deviceSn><deviceId>")
- `CODE`       code type, usually `default`

## Use
    pip install unicorn pyelftools   # (+ capstone for the disasm scripts)
    KS='<rawcode from hook>' CODE=default python decrypt.py
    # -> DECALL.h264 ; then: ffmpeg -f h264 -i DECALL.h264 out.mp4

- `decrypt.py`  — full decode of the merged I+P stream, writes DECALL.h264
- `desec.py`    — drives the library's own PDS_DESECU::DeSecurity end-to-end
- `keysearch.py`— brute candidate rawcodes with a pixel-variance success metric
