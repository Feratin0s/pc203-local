"""
pc203/decrypt.py — reusable decryptor for the IPC360 Home stream (PDS_DESECU::DeSecurity),
running the real libpwsdknative.so inside Unicorn (ARM64 emulator).

Usage:
    from pc203.decrypt import PwDecryptor
    dec = PwDecryptor('/path/libpwsdknative.so')
    dec.setup('<DECRYPT_KEY>', 'default')              # key = <ACCOUNT6>(account) + deviceId
    dec.setup('<DECRYPT_KEY_OLD>', 'default_old')      # (optional) 2nd slot
    clear_frame = dec.decrypt(frame_bytes)             # per reassembled frame
"""
import struct
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from unicorn import *
from unicorn.arm64_const import *

class PwDecryptor:
    def __init__(self, so_path):
        f = open(so_path, 'rb'); e = ELFFile(f)
        loads = [s for s in e.iter_segments() if s['p_type'] == 'PT_LOAD']
        maxv = max(s['p_vaddr'] + s['p_memsz'] for s in loads)
        img = bytearray(maxv)
        for s in loads:
            f.seek(s['p_offset']); d = f.read(s['p_filesz'])
            img[s['p_vaddr']:s['p_vaddr'] + len(d)] = d
        # offsets auto-derived from symbols (robust across any build)
        sym = e.get_section_by_name('.symtab') or e.get_section_by_name('.dynsym')
        def sv(n): return next(s['st_value'] for s in sym.iter_symbols() if s.name == n)
        self.CTOR   = sv('_ZN10PDS_DESECUC2Ev')
        self.RESETP = sv('_ZN10PDS_DESECU9ResetPswdEPcS0_')
        self.DESEC  = sv('_ZN10PDS_DESECU10DeSecurityEPhii')
        # relocations -> externs become sentinels
        SENT = 0xE0000000; self.externs = {}; ebn = {}; nx = [SENT]
        def gs(nm):
            if nm not in ebn:
                a = nx[0]; nx[0] += 8; ebn[nm] = a; self.externs[a] = nm
            return ebn[nm]
        for sec in e.iter_sections():
            if not isinstance(sec, RelocationSection): continue
            st = e.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                off = r['r_offset']; t = r['r_info_type']; si = r['r_info_sym']
                s = st.get_symbol(si) if si else None
                if t == 1027:
                    struct.pack_into('<Q', img, off, r['r_addend'] & (2**64 - 1))
                elif t in (1026, 1025, 257):
                    if s is not None and s['st_shndx'] != 'SHN_UNDEF' and s['st_value']:
                        struct.pack_into('<Q', img, off, s['st_value'])
                    else:
                        struct.pack_into('<Q', img, off, gs(s.name if s else '?'))
        # memory map
        self.STACK = 0x7fff0000; STKSZ = 0x400000
        self.HEAP = 0x90000000; HEAPSZ = 0x8000000
        self.SCR = 0xC0000000; self.RET = 0xDEAD0000
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        size = (len(img) + 0xfff) & ~0xfff
        uc.mem_map(0, size); uc.mem_write(0, bytes(img))
        uc.mem_map(self.STACK - STKSZ, STKSZ)
        uc.mem_map(self.HEAP, HEAPSZ)
        uc.mem_map(self.SCR, 0x400000)
        uc.mem_map(0xE0000000, 0x10000)
        self.uc = uc; self.brk = self.HEAP + 0x1000
        uc.hook_add(UC_HOOK_CODE, self._exth, begin=0xE0000000, end=0xE0010000)
        # working addresses
        self.PDS = self.SCR + 0x2000
        self.CODEA = self.SCR + 0x1100
        self.PSWA = self.SCR + 0x1000
        self.BUF = self.SCR + 0x10000
        self.BUFSZ = 0x380000  # up to ~3.6MB per frame

    def _exth(self, uc, addr, sz, ud):
        if not (0xE0000000 <= addr < 0xE0010000): return
        nm = self.externs.get(addr, '?')
        x0 = uc.reg_read(UC_ARM64_REG_X0); x1 = uc.reg_read(UC_ARM64_REG_X1); x2 = uc.reg_read(UC_ARM64_REG_X2)
        ret = 0
        if 'memcpy' in nm or 'memmove' in nm or '__memcpy_chk' in nm or '__memmove_chk' in nm:
            uc.mem_write(x0, bytes(uc.mem_read(x1, x2))); ret = x0
        elif 'memset' in nm or '__memset_chk' in nm:
            uc.mem_write(x0, bytes([x1 & 0xff]) * x2); ret = x0
        elif nm.startswith('memcmp'):
            ret = 0 if bytes(uc.mem_read(x0, x2)) == bytes(uc.mem_read(x1, x2)) else 1
        elif nm.startswith('strlen'):
            ret = bytes(uc.mem_read(x0, 2048)).split(b'\0')[0].__len__()
        elif nm.startswith('strcmp'):
            a = bytes(uc.mem_read(x0, 256)).split(b'\0')[0]; b = bytes(uc.mem_read(x1, 256)).split(b'\0')[0]
            ret = 0 if a == b else (1 if a > b else -1) & 0xffffffff
        elif nm.startswith('strncmp'):
            ret = 0 if bytes(uc.mem_read(x0, x2)) == bytes(uc.mem_read(x1, x2)) else 1
        elif nm.startswith('strcpy') or nm.startswith('__strcpy_chk'):
            d = bytes(uc.mem_read(x1, 2048)).split(b'\0')[0]; uc.mem_write(x0, d + b'\0'); ret = x0
        elif nm.startswith('strncpy') or nm.startswith('__strncpy_chk'):
            uc.mem_write(x0, bytes(uc.mem_read(x1, x2))); ret = x0
        elif 'malloc' in nm or nm.startswith('_Znwm') or nm.startswith('_Znam'):
            ret = self.brk; self.brk += (x0 + 15) & ~15
        elif 'calloc' in nm:
            n = x0 * x1; ret = self.brk; uc.mem_write(ret, b'\0' * n); self.brk += (n + 15) & ~15
        elif 'realloc' in nm:
            ret = self.brk; uc.mem_write(ret, bytes(uc.mem_read(x0, min(x1, 65536))) if x0 else b''); self.brk += (x1 + 15) & ~15
        elif 'free' in nm or nm.startswith('_ZdlPv') or nm.startswith('_ZdaPv'):
            ret = 0
        elif 'stack_chk' in nm:
            raise Exception('stack_chk_fail')
        # everything else (android_log, pthread, etc): no-op ret=0
        uc.reg_write(UC_ARM64_REG_X0, ret)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def _call(self, a, args):
        regs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4]
        for r, v in zip(regs, args): self.uc.reg_write(r, v & (2**64 - 1))
        self.uc.reg_write(UC_ARM64_REG_SP, self.STACK - 0x2000)
        self.uc.reg_write(UC_ARM64_REG_LR, self.RET)
        try:
            self.uc.emu_start(a, self.RET, count=80000000)
        except UcError:
            if self.uc.reg_read(UC_ARM64_REG_PC) != self.RET:
                return None
        return self.uc.reg_read(UC_ARM64_REG_X0)

    def setup(self, rawcode, codetype='default'):
        """Install the key. Call once per codetype (default and/or default_old)."""
        # ctor only on the first call
        if not getattr(self, '_ctor_done', False):
            self.uc.mem_write(self.PDS, b'\0' * 0x400)
            self._call(self.CTOR, [self.PDS])
            self._ctor_done = True
        self.uc.mem_write(self.CODEA, codetype.encode() + b'\0')
        self.uc.mem_write(self.PSWA, rawcode.encode() + b'\0')
        return self._call(self.RESETP, [self.PDS, self.PSWA, self.CODEA])

    def decrypt(self, frame):
        """Decrypt a reassembled frame (IDR or P) and return the cleartext bytes.

        The camera encrypts the slice of EVERY frame (even bytes of 8 x 16-byte regions per
        512-byte block, from the slice start code), but PDS_DESECU::DeSecurity only acts on
        frames that carry the long IDR SEI + an IDR slice (NAL 5). P-frames carry a short
        SEI and NAL 1, so the library returns them untouched -> they decode only the first
        rows and the rest is concealed (the "green half" artifact). Fix: graft the P slice,
        retyped as NAL 5, onto the last IDR's SEI/SPS/PPS header, decrypt, and restore the
        original NAL header byte.
        """
        k5 = frame.find(b'\x00\x00\x00\x01\x65')
        if k5 >= 0:
            self._hdr = bytes(frame[:k5])          # SEI+SPS+PPS (cleartext) of the last IDR
            return self._decrypt_raw(frame)
        hdr = getattr(self, '_hdr', None)
        k = frame.find(b'\x00\x00\x00\x01', 4)    # slice NAL (after the short SEI)
        if hdr is None or k < 0 or k + 5 > len(frame) or (frame[k + 4] & 0x1f) != 1:
            return self._decrypt_raw(frame)       # no IDR seen yet / unknown layout
        sl = bytearray(frame[k:]); h = sl[4]; sl[4] = (h & 0xe0) | 5
        out = bytearray(self._decrypt_raw(hdr + bytes(sl))[len(hdr):]); out[4] = h
        return bytes(frame[:k]) + bytes(out)

    def _decrypt_raw(self, frame):
        """One DeSecurity call on the buffer as-is."""
        n = len(frame)
        assert n <= self.BUFSZ, f'frame {n} > BUFSZ'
        self.uc.mem_write(self.BUF, bytes(frame) + b'\0' * 64)
        self._call(self.DESEC, [self.PDS, self.BUF, n, 1])
        return bytes(self.uc.mem_read(self.BUF, n))


if __name__ == '__main__':
    import os, sys, time, struct, collections
    lib = os.environ['PWSDK_LIB']; cam = sys.argv[1] if len(sys.argv) > 1 else os.environ['CAM_BIN']
    dec = PwDecryptor(lib)
    dec.setup('<DECRYPT_KEY_OLD>', 'default_old')
    dec.setup('<DECRYPT_KEY>', 'default')
    b = open(cam, 'rb').read(); i = 0; fr = collections.OrderedDict()
    while i + 20 <= len(b):
        t = struct.unpack_from('<H', b, i + 4)[0]; nn = struct.unpack_from('<I', b, i + 12)[0]
        if nn < 20 or i + nn > len(b): break
        m = b[i:i + nn]; i += nn
        if t != 0x9c45 or m[28] == 3: continue
        fno = struct.unpack_from('<I', m, 32)[0]; idx, tot, ln = struct.unpack_from('<HHH', m, 40)
        fr.setdefault(fno, {})[idx] = m[48:48 + ln]
    frames = [bytes(b''.join(p[x] for x in sorted(p))) for _, p in sorted(fr.items())][:40]
    t0 = time.time()
    for d in frames: dec.decrypt(d)
    dt = time.time() - t0
    print(f'{len(frames)} frames in {dt:.2f}s = {dt/len(frames)*1000:.0f} ms/frame (~{len(frames)/dt:.1f} fps)')
