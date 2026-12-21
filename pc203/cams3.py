#!/usr/bin/env python3
"""
pc203/cams3.py — PC203: wake the camera, pull the stream (which MULTIPLEXES the lenses on a
single socket) and SPLIT it into stable RTSP feeds (/pc203_1, /pc203_2, /pc203_3) for Frigate.

How it works (discovered by reverse-engineering the stream):
  The camera runs one H.264 encoder PER active lens and interleaves the lenses' frames in a
  single stream. The protocol header has no lens tag, but the vendor SEI (NAL 6, payload
  starting with 0xf0) does:
    - IDR: long SEI (f0 c0 ...)   -> lens = sei[16] >> 6
    - P:   short SEI (f0 10 ...)  -> lens = sei[6] & 7
  Routing by that id is deterministic, survives PTZ moves (the old thumbnail classifier
  broke whenever the PTZ lens moved) and keeps lens N on /pc203_<N+1> across restarts.

  The other half of the "green screen" was in decrypt.py: P-frames are encrypted too and the
  library skipped them (see PwDecryptor.decrypt).

Reuses the wake/stream of pc203/standalone.py.
"""
import os, sys, time, struct, subprocess, argparse, threading
from .standalone import (login, mgr_wake, wait_cam, stream_frames,
                         KEY_DEFAULT, KEY_DEFAULT_OLD, log,
                         LoginExpired, retry_wait, parse_quality,
                         publish_url)
from .decrypt import PwDecryptor

# ---------------- minimal H.264 parser (start codes + Exp-Golomb) ----------------
class _BR:
    __slots__ = ('d', 'p')
    def __init__(s, d): s.d = d; s.p = 0
    def bit(s):
        b = (s.d[s.p >> 3] >> (7 - (s.p & 7))) & 1; s.p += 1; return b
    def bits(s, n):
        v = 0
        for _ in range(n): v = (v << 1) | s.bit()
        return v
    def ue(s):
        z = 0
        while s.bit() == 0: z += 1
        return (1 << z) - 1 + s.bits(z) if z else 0
    def se(s):
        k = s.ue()
        return (k + 1) // 2 if k & 1 else -(k // 2)

def _nals(frame):
    """List (nal_type, rbsp) for each NAL (start code 00 00 01)."""
    starts = []; j = 0; n = len(frame)
    while j + 3 <= n:
        if frame[j] == 0 and frame[j + 1] == 0 and frame[j + 2] == 1:
            starts.append(j + 3); j += 3
        else:
            j += 1
    out = []
    for k, st in enumerate(starts):
        end = starts[k + 1] - 3 if k + 1 < len(starts) else n
        seg = frame[st:end]
        if seg: out.append((seg[0] & 0x1f, seg[1:]))
    return out

def _parse_sps_log2fn(rbsp):
    """log2_max_frame_num from the SPS (the field that sets the frame_num modulus)."""
    b = _BR(rbsp)
    prof = b.bits(8); b.bits(8); b.bits(8)   # profile / constraints / level
    b.ue()                                   # sps_id
    if prof in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135):
        cf = b.ue()
        if cf == 3: b.bit()
        b.ue(); b.ue(); b.bit()
        if b.bit():                          # seq_scaling_matrix_present
            for i in range(8 if cf != 3 else 12):
                if b.bit():
                    last = 8; nxt = 8; size = 16 if i < 6 else 64
                    for _ in range(size):
                        if nxt != 0: nxt = (last + b.se() + 256) % 256
                        last = nxt if nxt != 0 else last
    return b.ue() + 4

def frame_info(clear, log2fn):
    """(is_idr, frame_num) of the access unit; frame_num=None if there is no slice."""
    is_idr = False; fn = None
    for nt, rb in _nals(clear):
        if nt == 5: is_idr = True
        if nt in (1, 5) and fn is None:
            b = _BR(rb); b.ue(); b.ue(); b.ue(); fn = b.bits(log2fn)
    return is_idr, fn

def sps_log2fn(clear):
    for nt, rb in _nals(clear):
        if nt == 7:
            try: return _parse_sps_log2fn(rb)
            except Exception: return None
    return None

# ---------------- lens id from the vendor SEI ----------------
def lens_of(clear):
    """(is_idr, lens) from the vendor SEI (NAL 6, payload starts with 0xf0).
    IDR  -> long SEI (f0 c0 ...):   lens = sei[16] >> 6
    P    -> short SEI (f0 10 ...):  lens = sei[6] & 7
    Verified on live captures: 100% consistent with the H.264 frame_num chains.
    lens is None if the frame has no slice / no vendor SEI."""
    nals = _nals(clear)
    is_idr = any(nt == 5 for nt, _ in nals)
    if not any(nt in (1, 5) for nt, _ in nals):
        return is_idr, None
    sei = next((rb for nt, rb in nals if nt == 6 and rb[:1] == b'\xf0'), None)
    if sei is None:
        return is_idr, None
    if is_idr:
        return True, (sei[16] >> 6) if len(sei) > 16 else None
    return False, (sei[6] & 7) if len(sei) > 6 else None

# ---------------- router: demux by the SEI lens id ----------------
class Router:
    """Lens N always goes to <base>_<N+1> (fixed across restarts):
    lens 0 = PTZ (moves/tracks), lens 1 = fixed gate/street, lens 2 = intermittent lens.
    Each feed starts at its lens's first IDR."""
    def __init__(self, rtsp_base, fps, maxlens=3):
        self.base = rtsp_base; self.fps = fps; self.maxlens = maxlens
        self.slots = {}            # lens -> dict(live, proc, idx)
        self.untagged = 0; self.routed = 0

    def _ff(self, s):
        if s['proc'] is None:
            path = f"{self.base}_{s['idx'] + 1}"
            ff = ['ffmpeg', '-hide_banner', '-loglevel', 'error', '-fflags', '+genpts',
                  '-r', str(self.fps), '-f', 'h264', '-i', 'pipe:0', '-c:v', 'copy',
                  '-f', 'rtsp', '-rtsp_transport', 'tcp', publish_url(path)]
            s['proc'] = subprocess.Popen(ff, stdin=subprocess.PIPE)
            log(f"[+] lens {s['idx'] + 1} -> {path}")
        return s['proc']

    def _write(self, s, data):
        proc = self._ff(s)
        try:
            proc.stdin.write(data); proc.stdin.flush()
        except (BrokenPipeError, OSError):
            log(f"[!] ffmpeg for lens {s['idx'] + 1} died; restarting at next IDR")
            try: proc.stdin.close()
            except Exception: pass
            s['proc'] = None; s['live'] = False   # restart cleanly on an IDR

    def feed(self, clear):
        is_idr, lens = lens_of(clear)
        if lens is None or lens >= self.maxlens:
            self.untagged += 1; return
        s = self.slots.get(lens)
        if s is None:
            s = self.slots[lens] = dict(live=False, proc=None, idx=lens)
        if is_idr: s['live'] = True
        if not s['live']:
            return                                 # wait for this lens's IDR
        self.routed += 1
        self._write(s, clear)

    def close(self):
        for s in self.slots.values():
            if s['proc']:
                try: s['proc'].stdin.close(); s['proc'].wait(timeout=3)
                except Exception: pass

def main(argv=None):
    ap = argparse.ArgumentParser(prog='pc203 cams3',
                                 description='split the 3 lenses into 3 RTSP feeds')
    ap.add_argument('--rtsp-base', default='rtsp://127.0.0.1:8554/pc203')
    ap.add_argument('--fps', type=float, default=15.0)
    ap.add_argument('--lib', default=os.environ.get('PWSDK_LIB'))
    ap.add_argument('--quality', default=os.environ.get('PC203_QUALITY', 'main'),
                    help="main (1080p) | sub (640x360) | per lens, e.g. main,sub,main")
    args = ap.parse_args(argv)
    assert args.lib, 'set PWSDK_LIB or --lib'
    quality = parse_quality(args.quality)
    log('[*] quality per lens: ' + ', '.join(
        f"{i + 1}={'sub' if q else 'main'}" for i, q in enumerate(quality)))

    log('[*] loading libpwsdknative + keys...')
    dec = PwDecryptor(args.lib); dec.setup(*KEY_DEFAULT_OLD); dec.setup(*KEY_DEFAULT)

    fails = 0
    while True:
        stop = threading.Event(); mg = None; cam = None; router = None; expired = False; n = 0
        try:
            token = login(); mg = mgr_wake(token, stop, quality)
            cam = wait_cam(20)
            if not cam:
                log('[!] 16005 did not open'); raise RuntimeError('no cam')
            log('[+] 16005 connected; demuxing by SEI lens id...')
            router = Router(args.rtsp_base, args.fps)
            n = 0
            for fno, frame in stream_frames(cam, stop):
                router.feed(dec.decrypt(frame))
                n += 1
                if n % 300 == 0:
                    lenses = ', '.join(f"{s['idx']+1}:{'on' if s['live'] else 'wait-IDR'}"
                                       for s in sorted(router.slots.values(), key=lambda x: x['idx']))
                    log(f'[*] {n} frames | lenses[{lenses}] | untagged={router.untagged}')
        except KeyboardInterrupt:
            log('[*] shutting down'); stop.set(); break
        except LoginExpired as e:
            log(f'[!] {e}'); expired = True
        except Exception as e:
            log(f'[!] {e}')
        finally:
            stop.set()
            if router: router.close()
            for c in (cam, mg):
                try: c and c.close()
                except Exception: pass
        fails = 0 if n > 0 else fails + 1
        retry_wait(fails, expired)

if __name__ == '__main__':
    main()
