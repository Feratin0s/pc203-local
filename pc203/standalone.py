#!/usr/bin/env python3
"""
pc203/standalone.py — PC203: wake the IPC360 Home camera via the cloud (WITHOUT the app),
pull the 1080p stream, decrypt it and publish it over RTSP for Frigate/VLC.

Flow (all plaintext, no TLS):
  1) LOGIN  18.230.172.57:19000  -> send the captured 0x2789 frame (pw_templates/login_2789.bin)
            -> response carries the fixed SESS2 (= <SESS2>) plus a fresh mgr-token.
  2) MGR    54.232.194.52:19001  -> replay the captured packets (pw_templates/mgr_tx.txt)
            byte-for-byte, with the original timing, swapping only the mgr-token in the 1st packet.
            This makes the camera open its local listener on 16005. Kept alive with keepalives.
  3) CAM    192.168.1.240:16005  -> handshake (SESS2) -> 0x9c45 stream -> decrypt -> ffmpeg RTSP.

If the stored tokens expire, recapture by opening the app with PCAPdroid and
regenerate pw_templates/ (see README/PROJECT_PC203.md).
"""
import os, sys, time, struct, socket, threading, subprocess, argparse, collections
from .decrypt import PwDecryptor
from . import config as CFG

TPL   = CFG.TEMPLATES_DIR
MAGIC = b'\xcc\xdd\xee\xff'

LOGIN  = ('18.230.172.57', 19000)
MGR    = ('54.232.194.52', 19001)
CAM_IP = CFG.CAM_IP   # camera's local IP (from credentials.json / env PC203_CAM_IP)

# 16005 handshake (bytes in wire order) — come from credentials.json (gitignored)
S1   = bytes.fromhex(CFG.SESS1)     # SESS1 = deviceId
S2   = bytes.fromhex(CFG.SESS2)     # SESS2 = device's FIXED token
DTOK = bytes.fromhex(CFG.DTOK)      # handshake devtok
FLAG = bytes.fromhex('29000000')

KEY_DEFAULT     = (CFG.DECRYPT_KEY,     'default')
KEY_DEFAULT_OLD = (CFG.DECRYPT_KEY_OLD, 'default_old')

def publish_url(url):
    """URL ffmpeg publishes to. mediamtx lets loopback publish without a password (see
    pc203/mtxconf.py); for any other host, add the RTSP login from credentials.json."""
    from urllib.parse import urlsplit, urlunsplit, quote
    u = urlsplit(url)
    if not CFG.RTSP_PASSWORD or u.username or u.hostname in ('127.0.0.1', '::1', 'localhost'):
        return url
    auth = f"{quote(CFG.RTSP_USER, safe='')}:{quote(CFG.RTSP_PASSWORD, safe='')}@"
    return urlunsplit(u._replace(netloc=auth + u.netloc))

def log(m): print(f'{time.strftime("%H:%M:%S")} {m}', file=sys.stderr, flush=True)

class LoginExpired(RuntimeError):
    pass

def retry_wait(fails, login_expired):
    """Back off between reconnects: 5 s, 10 s, 20 s ... capped at 5 min. When the stored
    login tokens look expired, say so loudly (the fix is a new capture, not a retry)."""
    if login_expired:
        log('[!] LOGIN REJECTED: the stored tokens in pw_templates/ are probably expired. '
            'Recapture with PCAPdroid and run tools/make_templates.py (see README). '
            'Retrying anyway in case it was a cloud hiccup.')
    d = min(300, 5 * 2 ** max(0, fails - 1))
    log(f'[*] reconnecting in {d}s...'); time.sleep(d)

def recvf(s, secs, stop=None):
    s.settimeout(secs); b = b''; t0 = time.time()
    while time.time() - t0 < secs:
        try: d = s.recv(65536)
        except socket.timeout: break
        if not d: break
        b += d
        if stop and len(b) >= stop: break
    return b

def mk(typ, body, dtok=DTOK):
    return MAGIC + struct.pack('<I', typ) + dtok + struct.pack('<I', 20 + len(body)) + b'\x00\x00\x00\x00' + body

def load_mgr_pkts():
    pk = []
    for ln in open(os.path.join(TPL, 'mgr_tx.txt')):
        t, hx = ln.rstrip('\n').split('\t')
        pk.append((float(t), bytes.fromhex(hx)))
    return pk

def login():
    """Return the fresh mgr-token (72 bytes). Confirms the fixed SESS2."""
    tx = open(os.path.join(TPL, 'login_2789.bin'), 'rb').read()
    s = socket.create_connection(LOGIN, timeout=8)
    s.sendall(tx); r = recvf(s, 8, 304); s.close()
    k = r.find(b'ZAAwA')
    if k < 0:
        raise LoginExpired('login failed: token did not arrive (stored tokens expired?)')
    token = r[k:k+72]
    sess2 = r[4:8] if r[:4] != MAGIC else r[r.find(MAGIC)+20:r.find(MAGIC)+24]
    log(f'[LOGIN] ok; fresh mgr-token ({token[:16].decode("latin1")}...)')
    return token

# ---------------- stream quality (main 1080p / sub 640x360) ----------------
# The camera has a native low-res substream per lens. The app picks it on the mgr channel with
# cmd 0x4f5d, body = SESS1 + SESS2 + u32 2 + u32 (lens*10 + q), q: 0 = main (1920x1080),
# 1 = sub (640x360). Verified live: the choice is PER LENS, applies to the (single) 16005
# connection, and the camera accepts only ONE 16005 client at a time, so it cannot send main
# and sub of the same lens at once.
QUALITIES = {'main': 0, 'sub': 1}
SEL_CMD = 0x4f5d

def parse_quality(spec, nlens=3):
    """'main' | 'sub' (all lenses) | 'main,sub,main' (per lens, lens 1 first; lenses left
    out stay main) -> [q0, q1, q2]."""
    parts = [p.strip().lower() for p in (spec or 'main').split(',') if p.strip()] or ['main']
    if len(parts) == 1: parts *= nlens
    parts += ['main'] * (nlens - len(parts))
    if len(parts) != nlens or any(p not in QUALITIES for p in parts):
        raise ValueError(f'quality must be main|sub, one per lens (up to {nlens}), got {spec!r}')
    return [QUALITIES[p] for p in parts]

def _set_quality(pkt, quality):
    """Rewrite every 0x4f5d (stream select) message inside one captured mgr packet."""
    b = bytearray(pkt); j = 0
    while (j := b.find(MAGIC, j)) >= 0:
        if struct.unpack_from('<I', b, j + 4)[0] == SEL_CMD and len(b) >= j + 36:
            lens = b[j + 32] // 10
            if lens < len(quality):
                b[j + 32] = lens * 10 + quality[lens]
        j += 4
    return bytes(b)

def mgr_wake(token, stop, quality=None):
    """Connect to the mgr, replay the trigger and keep the connection alive. Return the socket.
    quality: list from parse_quality() (None = whatever the capture asked for, i.e. main)."""
    pkts = load_mgr_pkts()
    p0 = bytearray(pkts[0][1]); p0[40:40+72] = token.ljust(72, b'\x00'); pkts[0] = (pkts[0][0], bytes(p0))
    if quality:
        pkts = [(t, _set_quality(p, quality)) for t, p in pkts]
    ka = next((p for _, p in pkts if p[4:8] == b'\x01\x00\x00\x00'), None)
    mg = socket.create_connection(MGR, timeout=8)

    def hold():
        last = 0
        while not stop.is_set():
            try:
                mg.settimeout(0.4)
                try: mg.recv(65536)
                except socket.timeout: pass
                if ka and time.time() - last > 2:
                    mg.sendall(ka); last = time.time()
            except OSError: break
    # replay the trigger (up to t=12), timing preserved (gaps <=2.5s)
    prev = pkts[0][0]
    for t, pay in pkts:
        if t > 12: break
        d = min(t - prev, 2.5); prev = t
        if d > 0: time.sleep(d)
        try: mg.sendall(pay)
        except OSError: break
    log('[MGR] trigger sent; keeping the session alive (keepalive)')
    threading.Thread(target=hold, daemon=True).start()
    return mg

def wait_cam(secs=20):
    t0 = time.time()
    while time.time() - t0 < secs:
        try:
            c = socket.create_connection((CAM_IP, 16005), timeout=0.6)
            return c
        except Exception:
            time.sleep(0.1)
    return None

def stream_frames(cam, stop):
    """Handshake + yield reassembled 1080p frames from 16005 until it drops."""
    for _ in range(3): cam.sendall(mk(0x9c41, S1 + S2 + FLAG))
    cam.sendall(mk(0x9c4d, S2 + FLAG + b'\x01\x00\x01\x00' + S1))
    for _ in range(3): cam.sendall(mk(0x9c42, S1 + S2 + FLAG))
    log('[CAM] handshake sent; receiving stream...')
    buf = bytearray(); fr = collections.OrderedDict(); tot = {}; last_ka = time.time()
    cam.settimeout(5)
    while not stop.is_set():
        if time.time() - last_ka > 2:
            try: cam.sendall(mk(0x0001, b''))
            except OSError: pass
            last_ka = time.time()
        try: d = cam.recv(65536)
        except socket.timeout: continue
        if not d: log('[CAM] camera closed'); return
        buf.extend(d)
        i = 0
        while len(buf) - i >= 20:
            if buf[i:i+4] != MAGIC:
                j = buf.find(MAGIC, i+1)
                if j < 0: i = len(buf); break
                i = j; continue
            total = struct.unpack_from('<I', buf, i+12)[0]
            if total < 20 or total > 4_000_000: i += 4; continue
            if len(buf) - i < total: break
            m = bytes(buf[i:i+total]); i += total
            if struct.unpack_from('<H', m, 4)[0] != 0x9c45: continue
            if m[28] == 3: continue
            fno = struct.unpack_from('<I', m, 32)[0]
            idx, t, vl = struct.unpack_from('<HHH', m, 40)
            fr.setdefault(fno, {})[idx] = m[48:48+vl]; tot[fno] = t
            if len(fr[fno]) == t:
                frame = b''.join(fr[fno][x] for x in sorted(fr[fno]))
                del fr[fno]; tot.pop(fno, None)
                yield fno, frame
            if len(fr) > 60:
                old = next(iter(fr)); del fr[old]; tot.pop(old, None)
        del buf[:i]

def main(argv=None):
    ap = argparse.ArgumentParser(prog='pc203 standalone',
                                 description='wake the camera and publish 1 RTSP feed')
    ap.add_argument('--rtsp', default='rtsp://127.0.0.1:8554/pc203')
    ap.add_argument('--fps',  type=float, default=15.0)
    ap.add_argument('--lib',  default=os.environ.get('PWSDK_LIB'))
    ap.add_argument('--quality', default=os.environ.get('PC203_QUALITY', 'main'),
                    help="main (1080p) | sub (640x360) | per lens, e.g. main,sub,main")
    ap.add_argument('--once', action='store_true', help='do not reconnect (testing)')
    args = ap.parse_args(argv)
    quality = parse_quality(args.quality)
    assert args.lib, 'set PWSDK_LIB or --lib'

    log('[*] loading libpwsdknative + keys...')
    dec = PwDecryptor(args.lib); dec.setup(*KEY_DEFAULT_OLD); dec.setup(*KEY_DEFAULT)

    fails = 0
    while True:
        stop = threading.Event(); mg = None; cam = None; proc = None; expired = False; n = 0
        try:
            token = login()
            mg = mgr_wake(token, stop, quality)
            cam = wait_cam(20)
            if not cam:
                log('[!] 16005 did not open'); raise RuntimeError('no cam')
            log('[+] 16005 connected')
            def start_ff():
                ff = ['ffmpeg', '-hide_banner', '-loglevel', 'warning', '-fflags', '+genpts',
                      '-r', str(args.fps), '-f', 'h264', '-i', 'pipe:0', '-c:v', 'copy',
                      '-f', 'rtsp', '-rtsp_transport', 'tcp', publish_url(args.rtsp)]
                return subprocess.Popen(ff, stdin=subprocess.PIPE)
            proc = start_ff()
            log(f'[*] publishing to {args.rtsp}')
            n = 0
            for fno, frame in stream_frames(cam, stop):
                clear = dec.decrypt(frame)
                try:
                    proc.stdin.write(clear); proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    # ffmpeg/mediamtx died: restart ONLY ffmpeg, keep the camera session
                    log('[!] ffmpeg died; restarting only ffmpeg (no re-wake)')
                    try: proc.stdin.close()
                    except Exception: pass
                    try: proc.wait(timeout=2)
                    except Exception: pass
                    proc = start_ff()
                    try: proc.stdin.write(clear); proc.stdin.flush()
                    except Exception: pass
                n += 1
                if n == 1 or n % 100 == 0: log(f'[*] {n} frames')
            log(f'[*] stream ended ({n} frames)')
        except KeyboardInterrupt:
            log('[*] shutting down'); stop.set(); break
        except LoginExpired as e:
            log(f'[!] {e}'); expired = True
        except Exception as e:
            log(f'[!] {e}')
        finally:
            stop.set()
            for c in (cam, mg):
                try: c and c.close()
                except Exception: pass
            if proc:
                try: proc.stdin.close()
                except Exception: pass
                proc.wait()
        if args.once: break
        fails = 0 if n > 0 else fails + 1
        retry_wait(fails, expired)

if __name__ == '__main__':
    main()
