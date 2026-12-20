#!/usr/bin/env python3
"""
pw_standalone.py — PC203: acorda a camera IPC360 Home pela nuvem (SEM o app),
puxa o stream 1080p, decripta e publica em RTSP pro Frigate/VLC.

Fluxo (tudo texto puro, sem TLS):
  1) LOGIN  18.230.172.57:19000  -> manda o frame 0x2789 capturado (pw_templates/login_2789.bin)
            -> resposta da SESS2 (fixa = <SESS2>) + um mgr-token fresco.
  2) MGR    54.232.194.52:19001  -> replica os pacotes capturados (pw_templates/mgr_tx.txt)
            byte-a-byte, com o timing original, so trocando o mgr-token no 1o pacote.
            Isso faz a camera abrir o listener local 16005. Mantem vivo com keepalive.
  3) CAM    192.168.1.240:16005  -> handshake (SESS2) -> stream 0x9c45 -> decripta -> ffmpeg RTSP.

Se os tokens guardados expirarem, recapture abrindo o app com o PCAPdroid e
regenere pw_templates/ (ver PROJETO_PC203.md).
"""
import os, sys, time, struct, socket, threading, subprocess, argparse, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)   # garante import do pw_decrypt mesmo com python -I
from pw_decrypt import PwDecryptor
try:
    import pw_config as CFG
except ImportError:
    sys.exit('Falta emu_home/pw_config.py — copie de pw_config.example.py e preencha '
             'com os dados da SUA camera (ver README).')

TPL  = os.path.join(HERE, 'pw_templates')
MAGIC = b'\xcc\xdd\xee\xff'

LOGIN  = ('18.230.172.57', 19000)
MGR    = ('54.232.194.52', 19001)
CAM_IP = CFG.CAM_IP   # IP local da camera (de credentials.json / env PC203_CAM_IP)

# handshake do 16005 (bytes na ordem do fio) — vindos de credentials.json (gitignored)
S1   = bytes.fromhex(CFG.SESS1)     # SESS1 = deviceId
S2   = bytes.fromhex(CFG.SESS2)     # SESS2 = token FIXO do device
DTOK = bytes.fromhex(CFG.DTOK)      # devtok do handshake
FLAG = bytes.fromhex('29000000')

KEY_DEFAULT     = (CFG.DECRYPT_KEY,     'default')
KEY_DEFAULT_OLD = (CFG.DECRYPT_KEY_OLD, 'default_old')

def log(m): print(f'{time.strftime("%H:%M:%S")} {m}', file=sys.stderr, flush=True)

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
    """Retorna o mgr-token fresco (bytes de 72). Confirma SESS2 fixa."""
    tx = open(os.path.join(TPL, 'login_2789.bin'), 'rb').read()
    s = socket.create_connection(LOGIN, timeout=8)
    s.sendall(tx); r = recvf(s, 8, 304); s.close()
    k = r.find(b'ZAAwA')
    if k < 0:
        raise RuntimeError('login falhou: token nao veio (tokens guardados expiraram?)')
    token = r[k:k+72]
    sess2 = r[4:8] if r[:4] != MAGIC else r[r.find(MAGIC)+20:r.find(MAGIC)+24]
    log(f'[LOGIN] ok; mgr-token fresco ({token[:16].decode("latin1")}...)')
    return token

def mgr_wake(token, stop):
    """Conecta no mgr, replica o trigger e mantem a conexao viva. Retorna o socket."""
    pkts = load_mgr_pkts()
    p0 = bytearray(pkts[0][1]); p0[40:40+72] = token.ljust(72, b'\x00'); pkts[0] = (pkts[0][0], bytes(p0))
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
    # replay do trigger (ate t=12), timing preservado (gaps <=2.5s)
    prev = pkts[0][0]
    for t, pay in pkts:
        if t > 12: break
        d = min(t - prev, 2.5); prev = t
        if d > 0: time.sleep(d)
        try: mg.sendall(pay)
        except OSError: break
    log('[MGR] trigger enviado; mantendo sessao viva (keepalive)')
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
    """Handshake + gera frames 1080p remontados do 16005 ate cair."""
    for _ in range(3): cam.sendall(mk(0x9c41, S1 + S2 + FLAG))
    cam.sendall(mk(0x9c4d, S2 + FLAG + b'\x01\x00\x01\x00' + S1))
    for _ in range(3): cam.sendall(mk(0x9c42, S1 + S2 + FLAG))
    log('[CAM] handshake enviado; recebendo stream...')
    buf = bytearray(); fr = collections.OrderedDict(); tot = {}; last_ka = time.time()
    cam.settimeout(5)
    while not stop.is_set():
        if time.time() - last_ka > 2:
            try: cam.sendall(mk(0x0001, b''))
            except OSError: pass
            last_ka = time.time()
        try: d = cam.recv(65536)
        except socket.timeout: continue
        if not d: log('[CAM] camera fechou'); return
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

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rtsp', default='rtsp://127.0.0.1:8554/pc203')
    ap.add_argument('--fps',  type=float, default=15.0)
    ap.add_argument('--lib',  default=os.environ.get('PWSDK_LIB'))
    ap.add_argument('--once', action='store_true', help='nao reconecta (teste)')
    args = ap.parse_args()
    assert args.lib, 'defina PWSDK_LIB ou --lib'

    log('[*] carregando libpwsdknative + chaves...')
    dec = PwDecryptor(args.lib); dec.setup(*KEY_DEFAULT_OLD); dec.setup(*KEY_DEFAULT)

    while True:
        stop = threading.Event(); mg = None; cam = None; proc = None
        try:
            token = login()
            mg = mgr_wake(token, stop)
            cam = wait_cam(20)
            if not cam:
                log('[!] 16005 nao abriu; tentando de novo em 5s'); raise RuntimeError('no cam')
            log('[+] 16005 conectado')
            def start_ff():
                ff = ['ffmpeg', '-hide_banner', '-loglevel', 'warning', '-fflags', '+genpts',
                      '-r', str(args.fps), '-f', 'h264', '-i', 'pipe:0', '-c:v', 'copy',
                      '-f', 'rtsp', '-rtsp_transport', 'tcp', args.rtsp]
                return subprocess.Popen(ff, stdin=subprocess.PIPE)
            proc = start_ff()
            log(f'[*] publicando em {args.rtsp}')
            n = 0
            for fno, frame in stream_frames(cam, stop):
                clear = dec.decrypt(frame)
                try:
                    proc.stdin.write(clear); proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    # ffmpeg/mediamtx caiu: reinicia SO o ffmpeg, mantem a sessao da camera
                    log('[!] ffmpeg caiu; reiniciando so o ffmpeg (sem re-wake)')
                    try: proc.stdin.close()
                    except Exception: pass
                    try: proc.wait(timeout=2)
                    except Exception: pass
                    proc = start_ff()
                    try: proc.stdin.write(clear); proc.stdin.flush()
                    except Exception: pass
                n += 1
                if n == 1 or n % 100 == 0: log(f'[*] {n} frames')
            log(f'[*] stream terminou ({n} frames)')
        except KeyboardInterrupt:
            log('[*] encerrando'); stop.set(); break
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
        log('[*] reconectando em 5s...'); time.sleep(5)

if __name__ == '__main__':
    main()
