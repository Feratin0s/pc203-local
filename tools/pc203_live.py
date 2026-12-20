#!/usr/bin/env python3
"""
pc203_live.py — receiver PC203: decripta o stream da camera IPC360 Home e publica RTSP.

Fontes (source):
  --source replay:ARQ   reproduz frames ja capturados (bin de mensagens 0x9c45) p/ testar o pipeline
  --source live:IP:PORT  (FUTURO) conecta no 16005 da camera acordada

Saida: empurra H264 Annex-B -> ffmpeg -> rtsp://.../<path>  (servido pelo mediamtx)

Ex.:
  # terminal 1:  ./mediamtx
  # terminal 2:
  PWSDK_LIB=.../libpwsdknative.so python pc203_live.py \
      --source replay:/.../cam2app_s35.bin --rtsp rtsp://127.0.0.1:8554/pc203 --fps 10
"""
import os, sys, time, struct, collections, subprocess, argparse, signal, socket
# script legado/referencia: usa o pacote pc203 que fica um nivel acima (raiz do projeto)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pc203.decrypt import PwDecryptor
from pc203 import config as CFG

MAGIC = b'\xcc\xdd\xee\xff'

def mk_msg(typ, body, devtok):
    """Monta uma mensagem do protocolo do 16005: magic+type+devtok+totallen+0+body.
    devtok = 4 bytes na ordem do fio."""
    total = 20 + len(body)
    return MAGIC + struct.pack('<I', typ) + devtok + \
           struct.pack('<I', total) + b'\x00\x00\x00\x00' + body

def source_live(ip, port, s1, s2, devtok, fl):
    """Conecta no 16005 da camera (ja acordada), faz o handshake e gera frames remontados.
    s1/s2/devtok/fl sao bytes de 4 na ORDEM DO FIO (ex.: s2=b'\\x52\\x67\\xdd\\x01')."""
    sk = socket.create_connection((ip, port), timeout=10)
    sk.settimeout(15)
    print(f'[*] conectado em {ip}:{port}; enviando handshake...', file=sys.stderr)
    # 3x 0x9c41, 1x 0x9c4d, 3x 0x9c42  (igual ao app)
    for _ in range(3): sk.sendall(mk_msg(0x9c41, s1 + s2 + fl, devtok))
    sk.sendall(mk_msg(0x9c4d, s2 + fl + b'\x01\x00\x01\x00' + s1, devtok))
    for _ in range(3): sk.sendall(mk_msg(0x9c42, s1 + s2 + fl, devtok))
    # loop: recebe, extrai mensagens completas, remonta frames, manda keepalive
    buf = bytearray(); fr = collections.OrderedDict(); tot = {}
    last_ka = time.time()
    while True:
        if time.time() - last_ka > 2:
            try: sk.sendall(mk_msg(0x0001, b'', devtok))
            except OSError: pass
            last_ka = time.time()
        try:
            chunk = sk.recv(65536)
        except socket.timeout:
            continue
        if not chunk:
            print('[!] camera fechou a conexao', file=sys.stderr); break
        buf.extend(chunk)
        # extrai mensagens completas
        i = 0
        while len(buf) - i >= 20:
            if buf[i:i+4] != MAGIC:
                j = buf.find(MAGIC, i+1)
                if j < 0: i = len(buf); break
                i = j; continue
            total = struct.unpack_from('<I', buf, i+12)[0]
            if total < 20 or total > 4_000_000: i += 4; continue
            if len(buf) - i < total: break        # mensagem incompleta
            m = bytes(buf[i:i+total]); i += total
            typ = struct.unpack_from('<I', m, 4)[0]
            if typ != 0x9c45: continue
            if m[28] == 3: continue                 # audio
            fno = struct.unpack_from('<I', m, 32)[0]
            idx, t, vl = struct.unpack_from('<HHH', m, 40)
            fr.setdefault(fno, {})[idx] = m[48:48+vl]; tot[fno] = t
            if len(fr[fno]) == t:                    # frame completo
                frame = b''.join(fr[fno][x] for x in sorted(fr[fno]))
                del fr[fno]; del tot[fno]
                yield frame
            # limpa frames velhos presos (incompletos) p/ nao vazar memoria
            if len(fr) > 60:
                old = next(iter(fr)); del fr[old]; tot.pop(old, None)
        del buf[:i]

KEY_DEFAULT     = (CFG.DECRYPT_KEY,     'default')      # chave = conta[:6] + deviceId
KEY_DEFAULT_OLD = (CFG.DECRYPT_KEY_OLD, 'default_old')  # conta[:6] + uuid

def parse_messages(buf):
    """Gera mensagens 0x9c45 (fragmentos de video) de um buffer de bytes do 16005."""
    i = 0; n = len(buf)
    while i + 20 <= n:
        t  = struct.unpack_from('<H', buf, i + 4)[0]
        ln = struct.unpack_from('<I', buf, i + 12)[0]
        if ln < 20 or i + ln > n: break
        m = buf[i:i + ln]; i += ln
        if t == 0x9c45:
            yield m

def reassemble(messages):
    """Agrupa fragmentos por numero de frame (fno@32), junta por idx@40. Pula audio (chid==3)."""
    fr = collections.OrderedDict()
    tot = {}
    for m in messages:
        if m[28] == 3: continue  # audio
        fno = struct.unpack_from('<I', m, 32)[0]
        idx, t, ln = struct.unpack_from('<HHH', m, 40)
        fr.setdefault(fno, {})[idx] = m[48:48 + ln]
        tot[fno] = t
    for fno, parts in sorted(fr.items()):
        if len(parts) == tot[fno]:                       # so frames completos
            yield fno, b''.join(parts[x] for x in sorted(parts))

def source_replay(path):
    """Le um .bin de mensagens capturadas e devolve a lista de frames remontados."""
    data = open(path, 'rb').read()
    return [f for _, f in reassemble(parse_messages(data))]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', required=True, help='replay:ARQ  ou  live:IP:PORT')
    ap.add_argument('--rtsp',   default='rtsp://127.0.0.1:8554/pc203')
    ap.add_argument('--fps',    type=float, default=10.0)
    ap.add_argument('--lib',    default=os.environ.get('PWSDK_LIB'))
    ap.add_argument('--loop',   action='store_true', help='repete o replay em loop (teste)')
    ap.add_argument('--sess1',  default=CFG.SESS1, help='SESS1 = deviceId, 4 bytes ordem-do-fio (hex)')
    ap.add_argument('--sess2',  default=CFG.SESS2, help='SESS2 = token de sessao, 4 bytes ordem-do-fio (hex)')
    ap.add_argument('--devtok', default=CFG.DTOK,  help='devtok, 4 bytes ordem-do-fio (hex)')
    ap.add_argument('--flag',   default='29000000', help='flag, 4 bytes ordem-do-fio (hex)')
    ap.add_argument('--raw',    default=None, help='(debug) salva o stream cru recebido neste arquivo')
    args = ap.parse_args()
    assert args.lib, 'defina PWSDK_LIB ou --lib'

    print('[*] carregando libpwsdknative e instalando chaves...', file=sys.stderr)
    dec = PwDecryptor(args.lib)
    dec.setup(*KEY_DEFAULT_OLD)
    dec.setup(*KEY_DEFAULT)

    kind, _, arg = args.source.partition(':')
    live = (kind == 'live')

    # ffmpeg: le H264 Annex-B do stdin, publica RTSP (TCP) no mediamtx
    ff = ['ffmpeg', '-hide_banner', '-loglevel', 'warning', '-fflags', '+genpts']
    if live:
        ff += ['-use_wallclock_as_timestamps', '1']
    ff += ['-r', str(args.fps), '-f', 'h264', '-i', 'pipe:0',
           '-c:v', 'copy', '-f', 'rtsp', '-rtsp_transport', 'tcp', args.rtsp]

    if live:
        ip, _, port = arg.partition(':')
        s1 = bytes.fromhex(args.sess1); s2 = bytes.fromhex(args.sess2)
        dt_ = bytes.fromhex(args.devtok); fl = bytes.fromhex(args.flag)
        print(f'[*] LIVE {ip}:{port}  sess1={s1.hex()} sess2={s2.hex()} devtok={dt_.hex()} flag={fl.hex()}', file=sys.stderr)
        rawf = open(args.raw, 'wb') if args.raw else None
        print('[*] ffmpeg ->', args.rtsp, file=sys.stderr)
        proc = subprocess.Popen(ff, stdin=subprocess.PIPE)
        n = 0
        try:
            for frame in source_live(ip, int(port), s1, s2, dt_, fl):
                if rawf: rawf.write(frame)
                clear = dec.decrypt(frame)
                proc.stdin.write(clear); proc.stdin.flush()
                n += 1
                if n <= 3 or n % 50 == 0:
                    print(f'[*] frame {n} ({len(clear)}B)', file=sys.stderr)
        except (BrokenPipeError, KeyboardInterrupt):
            pass
        except OSError as e:
            print(f'[!] erro de socket: {e}', file=sys.stderr)
        finally:
            if rawf: rawf.close()
            try: proc.stdin.close()
            except Exception: pass
            proc.wait()
        print(f'[*] fim; {n} frames entregues', file=sys.stderr)
        return

    # --- replay ---
    frames = source_replay(arg)
    print(f'[*] replay: {len(frames)} frames remontados', file=sys.stderr)
    print('[*] ffmpeg ->', args.rtsp, file=sys.stderr)
    proc = subprocess.Popen(ff, stdin=subprocess.PIPE)
    period = 1.0 / args.fps
    try:
        while True:
            t_next = time.time()
            for d in frames:
                clear = dec.decrypt(d)
                proc.stdin.write(clear); proc.stdin.flush()
                t_next += period
                dt = t_next - time.time()
                if dt > 0: time.sleep(dt)
            if not args.loop: break
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    finally:
        try: proc.stdin.close()
        except Exception: pass
        proc.wait()

if __name__ == '__main__':
    main()
