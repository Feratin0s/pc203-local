#!/usr/bin/env python3
"""
pc203/cams3.py — PC203: acorda a camera, puxa o stream (que MULTIPLEXA as lentes num
socket so) e SEPARA em feeds RTSP estaveis (/pc203_1, /pc203_2, /pc203_3) pro Frigate.

Como funciona (descoberto por engenharia reversa do stream):
  A camera roda um encoder H.264 POR LENTE ativa e intercala os quadros das lentes
  num unico stream, SEM tag de lente no header do protocolo. Mas cada lente tem a
  sua propria cadeia de `frame_num` (campo do slice header do H.264): o IDR zera o
  frame_num e cada P-frame incrementa +1. Entao da pra DEMUXAR assim:
    - P-frame com frame_num F  -> pertence a lente cuja cadeia esta em last_fn == F-1
      (continuidade de cadeia; roteamento deterministico, sem "tela verde").
    - IDR (frame_num 0)        -> abre/reinicia a cadeia de UMA lente. Qual lente?
      decodifico um thumbnail do IDR (ele decodifica sozinho) e classifico por
      conteudo (24x24 RGB). Assim cada lente fisica fica SEMPRE no mesmo feed.
  So ha ambiguidade no "lockstep" do startup (as lentes comecam no mesmo frame_num);
  por isso cada feed so comeca a emitir a partir do 2o IDR da sua lente (warmup),
  garantindo que o Frigate receba uma cadeia limpa desde o primeiro quadro.

Reaproveita o wake/stream do pc203/standalone.py.
"""
import os, sys, time, struct, subprocess, argparse, threading
from .standalone import (login, mgr_wake, wait_cam, stream_frames,
                         KEY_DEFAULT, KEY_DEFAULT_OLD, log)
from .decrypt import PwDecryptor

# ---------------- parser minimo de H.264 (start codes + Exp-Golomb) ----------------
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
    """Lista (nal_type, rbsp) de cada NAL (start code 00 00 01)."""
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
    """log2_max_frame_num a partir do SPS (campo que define o modulo do frame_num)."""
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
    """(is_idr, frame_num) do access unit; frame_num=None se nao houver slice."""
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

# ---------------- classificacao de lente por conteudo do IDR ----------------
def idr_thumb(clear):
    """IDR -> 24x24 RGB (1728 bytes). O IDR decodifica sozinho, thumbnail confiavel."""
    p = subprocess.run(
        ['ffmpeg', '-nostdin', '-v', 'quiet', '-f', 'h264', '-i', 'pipe:0',
         '-frames:v', '1', '-vf', 'scale=24:24,format=rgb24', '-f', 'rawvideo', 'pipe:1'],
        input=clear, capture_output=True)
    return list(p.stdout) if len(p.stdout) == 1728 else None

def _dist(a, b):
    return sum((x - y) * (x - y) for x, y in zip(a, b)) // len(a)

# ---------------- roteador: demux por cadeia de frame_num ----------------
class Router:
    def __init__(self, rtsp_base, fps, thresh=3000, warmup=True, maxlens=3):
        self.base = rtsp_base; self.fps = fps; self.thresh = thresh
        self.warmup = warmup; self.maxlens = maxlens
        self.slots = []            # cada: dict(cen,last_fn,last_sz,idrs,live,proc,idx)
        self.log2fn = 8            # modulo do frame_num (lido do 1o SPS)
        self._have_sps = False
        self.collide = 0; self.orphan = 0; self.routed = 0

    def _ff(self, s):
        if s['proc'] is None:
            path = f"{self.base}_{s['idx'] + 1}"
            ff = ['ffmpeg', '-hide_banner', '-loglevel', 'error', '-fflags', '+genpts',
                  '-r', str(self.fps), '-f', 'h264', '-i', 'pipe:0', '-c:v', 'copy',
                  '-f', 'rtsp', '-rtsp_transport', 'tcp', path]
            s['proc'] = subprocess.Popen(ff, stdin=subprocess.PIPE)
            log(f"[+] lente {s['idx'] + 1} -> {path}")
        return s['proc']

    def _write(self, s, data):
        if self.warmup and not s['live']:
            return
        proc = self._ff(s)
        try:
            proc.stdin.write(data); proc.stdin.flush()
        except (BrokenPipeError, OSError):
            log(f"[!] ffmpeg da lente {s['idx'] + 1} caiu; reinicia no proximo quadro")
            try: proc.stdin.close()
            except Exception: pass
            s['proc'] = None

    def _classify(self, th):
        if th is None:
            return None
        best = None; bd = 1 << 60
        for s in self.slots:
            d = _dist(th, s['cen'])
            if d < bd: bd = d; best = s
        if best is not None and bd <= self.thresh:
            best['cen'] = [(c * 4 + n) // 5 for c, n in zip(best['cen'], th)]  # EMA lenta
            return best
        if len(self.slots) < self.maxlens:
            s = dict(cen=th, last_fn=-1, last_sz=0, idrs=0, live=False,
                     proc=None, idx=len(self.slots))
            self.slots.append(s); return s
        return best   # cheio: usa o mais proximo

    def feed(self, clear):
        if not self._have_sps:
            l2 = sps_log2fn(clear)
            if l2: self.log2fn = l2; self._have_sps = True
        is_idr, fn = frame_info(clear, self.log2fn)
        if fn is None:
            return
        if is_idr:
            s = self._classify(idr_thumb(clear))
            if s is None:
                return
            s['idrs'] += 1
            if s['idrs'] >= 2: s['live'] = True   # emite a partir do 2o IDR (warmup)
            s['last_fn'] = 0; s['last_sz'] = len(clear)
            self.routed += 1
            self._write(s, clear)
        else:
            cand = [s for s in self.slots if s['last_fn'] == (fn - 1) & 0xff]
            if not cand:
                self.orphan += 1; return           # sem cadeia: ignora (nao quebra)
            if len(cand) > 1:
                self.collide += 1
                s = min(cand, key=lambda s: abs(len(clear) - s['last_sz']))
            else:
                s = cand[0]
            s['last_fn'] = fn; s['last_sz'] = len(clear)
            self.routed += 1
            self._write(s, clear)

    def close(self):
        for s in self.slots:
            if s['proc']:
                try: s['proc'].stdin.close(); s['proc'].wait(timeout=3)
                except Exception: pass

def main(argv=None):
    ap = argparse.ArgumentParser(prog='pc203 cams3',
                                 description='separa as 3 lentes em 3 feeds RTSP')
    ap.add_argument('--rtsp-base', default='rtsp://127.0.0.1:8554/pc203')
    ap.add_argument('--fps', type=float, default=15.0)
    ap.add_argument('--lib', default=os.environ.get('PWSDK_LIB'))
    ap.add_argument('--thresh', type=int, default=3000,
                    help='limiar de distancia de cena p/ separar lentes (24x24 RGB)')
    ap.add_argument('--no-warmup', action='store_true',
                    help='emite desde o 1o IDR (startup pode ter ~1 GOP com artefato)')
    args = ap.parse_args(argv)
    assert args.lib, 'defina PWSDK_LIB ou --lib'

    log('[*] carregando libpwsdknative + chaves...')
    dec = PwDecryptor(args.lib); dec.setup(*KEY_DEFAULT_OLD); dec.setup(*KEY_DEFAULT)

    while True:
        stop = threading.Event(); mg = None; cam = None; router = None
        try:
            token = login(); mg = mgr_wake(token, stop)
            cam = wait_cam(20)
            if not cam:
                log('[!] 16005 nao abriu; retry em 5s'); raise RuntimeError('no cam')
            log('[+] 16005 conectado; demux por cadeia de frame_num...')
            router = Router(args.rtsp_base, args.fps, args.thresh, not args.no_warmup)
            n = 0
            for fno, frame in stream_frames(cam, stop):
                router.feed(dec.decrypt(frame))
                n += 1
                if n % 300 == 0:
                    lentes = ', '.join(f"{s['idx']+1}:{'on' if s['live'] else 'warmup'}"
                                       for s in router.slots)
                    log(f'[*] {n} quadros | lentes[{lentes}] | '
                        f'colisoes={router.collide} orfaos={router.orphan}')
        except KeyboardInterrupt:
            log('[*] encerrando'); stop.set(); break
        except Exception as e:
            log(f'[!] {e}')
        finally:
            stop.set()
            if router: router.close()
            for c in (cam, mg):
                try: c and c.close()
                except Exception: pass
        log('[*] reconectando em 5s...'); time.sleep(5)

if __name__ == '__main__':
    main()
