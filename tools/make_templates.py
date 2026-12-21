#!/usr/bin/env python3
"""
tools/make_templates.py — build pw_templates/ and credentials.json from a PCAPdroid capture.

Capture (on the phone, NO root): PCAPdroid -> target app = IPC360 Home -> start capture ->
open the app, log in if asked and open the camera's LIVE VIEW for ~15 s -> stop -> export
the .pcap to this machine. (The :19000/:19001/:16005 traffic is plain TCP; TLS decryption
is not needed for this script.)

    python3 tools/make_templates.py capture.pcap                 # writes pw_templates/ + credentials.json
    python3 tools/make_templates.py capture.pcap --out /tmp/x    # write somewhere else
    python3 tools/make_templates.py capture.pcap --dry-run       # only print what it found

What it extracts (all from YOUR traffic):
  pw_templates/login_2789.bin  the app's 0x2789 login frame to :19000 (holds the stored account tokens)
  pw_templates/mgr_tx.txt      every phone->mgr(:19001) TCP payload, "<t>\\t<hex>", of the
                               connection that starts with the 0x4ee8 sign-in
  credentials.json             sess1/sess2/dtok/cam_ip from the 0x9c41 handshake to :16005,
                               decrypt_key(_old) from the device record on :19000
                               (account[:6] + deviceId / account[:6] + uuid)
"""
import argparse, json, os, re, struct, sys

MAGIC = b'\xcc\xdd\xee\xff'
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def tcp_packets(path):
    """Yield (t, src, sport, dst, dport, payload) for TCP packets with payload (pcap, raw IP)."""
    b = open(path, 'rb').read()
    magic = struct.unpack_from('<I', b, 0)[0]
    if magic not in (0xa1b2c3d4, 0xa1b23c4d):
        sys.exit('not a classic little-endian .pcap (export it from PCAPdroid as "PCAP file")')
    nano = magic == 0xa1b23c4d
    link = struct.unpack_from('<I', b, 20)[0]
    l2 = {101: 0, 228: 0, 1: 14, 113: 16}.get(link)
    if l2 is None:
        sys.exit(f'unsupported link type {link}')
    i = 24; t0 = None
    while i + 16 <= len(b):
        ts, frac, cl, _ = struct.unpack_from('<IIII', b, i)
        d = b[i + 16 + l2:i + 16 + cl]; i += 16 + cl
        t = ts + frac / (1e9 if nano else 1e6)
        t0 = t if t0 is None else t0
        if len(d) < 20 or d[0] >> 4 != 4 or d[9] != 6:
            continue
        ihl = (d[0] & 15) * 4; th = d[ihl:]
        if len(th) < 20:
            continue
        sp, dp = struct.unpack_from('>HH', th); pl = th[(th[12] >> 4) * 4:]
        if pl:
            yield (t - t0, '.'.join(map(str, d[12:16])), sp,
                   '.'.join(map(str, d[16:20])), dp, bytes(pl))


def pw_messages(stream):
    """Split a reassembled byte stream into PW messages (magic + type + .. + total len @12)."""
    i = 0
    while True:
        i = stream.find(MAGIC, i)
        if i < 0 or i + 20 > len(stream):
            return
        n = struct.unpack_from('<I', stream, i + 12)[0]
        if n < 20 or i + n > len(stream):
            i += 4; continue
        yield stream[i:i + n]; i += n


def cstr(b):
    return b.split(b'\0')[0].decode('latin1')


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[1])
    ap.add_argument('pcap')
    ap.add_argument('--out', default=ROOT, help='folder for pw_templates/ and credentials.json')
    ap.add_argument('--dry-run', action='store_true')
    a = ap.parse_args()

    pk = list(tcp_packets(a.pcap))
    tx = lambda port: [p for p in pk if p[4] == port]
    rx = lambda port: [p for p in pk if p[2] == port]

    # ---- login frame (phone -> :19000, type 0x2789) ----
    login = None
    for p in tx(19000):
        for m in pw_messages(p[5]):
            if struct.unpack_from('<H', m, 4)[0] == 0x2789:
                login = m; login_srv = p[3]; break
        if login: break
    if not login:
        sys.exit('no 0x2789 login frame to :19000 in this capture — open the app (fresh start) while capturing')

    # ---- mgr connection (phone -> :19001) that starts with the 0x4ee8 sign-in ----
    conns = {}
    for p in tx(19001):
        conns.setdefault((p[3], p[2]), []).append(p)
    mgr = next((c for c in conns.values() if c[0][5][:4] == MAGIC
                and struct.unpack_from('<H', c[0][5], 4)[0] == 0x4ee8), None)
    if not mgr:
        sys.exit('no :19001 connection starting with 0x4ee8 — open the LIVE VIEW while capturing')
    mgr_srv = mgr[0][3]

    # ---- 16005 handshake (phone -> camera, 0x9c41: body = SESS1 + SESS2 + flag) ----
    hs = None
    for p in tx(16005):
        for m in pw_messages(p[5]):
            if struct.unpack_from('<H', m, 4)[0] == 0x9c41 and len(m) >= 32:
                hs = (p[3], m); break
        if hs: break
    if not hs:
        sys.exit('no 0x9c41 handshake to :16005 — keep the LIVE VIEW open until video shows')
    cam_ip, m = hs
    dtok, sess1, sess2 = m[8:12], m[20:24], m[24:28]
    device_id = struct.unpack('<I', sess1)[0]

    # ---- device record (from :19000, any message type): owner account + uuid ----
    # reassemble each :19000 connection separately (the app opens several in parallel)
    streams = {}
    for p in rx(19000):
        streams.setdefault(p[4], bytearray()).extend(p[5])
    account = uuid = None
    for stream in streams.values():
        for m in pw_messages(bytes(stream)):
            body = m[20:]
            if (str(device_id).encode() not in body
                    and struct.pack('<I', device_id) not in body):
                continue
            strs = [s.decode() for s in re.findall(rb'[\x21-\x7e]{4,}', body)]
            for f in strs:
                mo = re.fullmatch(r'[^@]{1,63}@([A-Za-z0-9_\-]{6,})', f)   # "<name>@<owner account>"
                if mo and not account: account = mo.group(1)
            mu = re.search(rb'(?<![0-9A-Za-z])[0-9A-F]{12}(?![0-9A-Za-z])', body)
            if account and mu: uuid = mu.group(0).decode()
            if account: break
        if account: break

    cred = {'decrypt_key': '', 'decrypt_key_old': '', 'sess1': sess1.hex(), 'sess2': sess2.hex(),
            'dtok': dtok.hex(), 'cam_ip': cam_ip}
    if account:
        cred['decrypt_key'] = f'{account[:6]}{device_id}'
        if uuid: cred['decrypt_key_old'] = f'{account[:6]}{uuid}'

    print(f'login server : {login_srv}:19000   (0x2789 frame, {len(login)} B)')
    print(f'mgr server   : {mgr_srv}:19001   ({len(mgr)} packets)')
    print(f'camera       : {cam_ip}:16005   deviceId={device_id}')
    print(f'account      : {account or "NOT FOUND"}   uuid: {uuid or "not found"}')
    if (login_srv, mgr_srv) != ('18.230.172.57', '54.232.194.52'):
        print('WARNING: servers differ from the ones hard-coded in pc203/standalone.py '
              '(LOGIN/MGR) — update them there.')
    if not account:
        print('WARNING: owner account not found (no "<name>@<account>" device record). Fill decrypt_key by hand: '
              '<first 6 chars of the owner account> + <deviceId>.')
    if a.dry_run:
        return

    td = os.path.join(a.out, 'pw_templates'); os.makedirs(td, exist_ok=True)
    open(os.path.join(td, 'login_2789.bin'), 'wb').write(login)
    with open(os.path.join(td, 'mgr_tx.txt'), 'w') as f:
        for p in mgr:
            f.write(f'{p[0]:.4f}\t{p[5].hex()}\n')
    cp = os.path.join(a.out, 'credentials.json')
    if os.path.exists(cp):
        old = json.load(open(cp))
        for k, v in old.items():                  # never blank out a value we couldn't find
            if not cred.get(k): cred[k] = v
    json.dump(cred, open(cp, 'w'), indent=2); open(cp, 'a').write('\n')
    print(f'wrote {td}/ and {cp}')


if __name__ == '__main__':
    main()
