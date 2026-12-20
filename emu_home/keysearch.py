import sys,struct,collections,os,subprocess
sys.argv=['x',os.environ.get('PWSDK_LIB','lib_so/libpwsdknative.so')]
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from unicorn import *
from unicorn.arm64_const import *
SO=sys.argv[1]; f=open(SO,'rb'); e=ELFFile(f)
loads=[s for s in e.iter_segments() if s['p_type']=='PT_LOAD']
maxv=max(s['p_vaddr']+s['p_memsz'] for s in loads); img=bytearray(maxv)
for s in loads:
    f.seek(s['p_offset']); d=f.read(s['p_filesz']); img[s['p_vaddr']:s['p_vaddr']+len(d)]=d
SENT=0xE0000000; externs={}; ebn={}; nx=[SENT]
def gs(nm):
    if nm not in ebn: a=nx[0]; nx[0]+=8; ebn[nm]=a; externs[a]=nm
    return ebn[nm]
dyn=e.get_section_by_name('.dynsym')
for sec in e.iter_sections():
    if not isinstance(sec,RelocationSection): continue
    st=e.get_section(sec['sh_link'])
    for r in sec.iter_relocations():
        off=r['r_offset']; t=r['r_info_type']; si=r['r_info_sym']
        sym=st.get_symbol(si) if si else None
        if t==1027: struct.pack_into('<Q',img,off,r['r_addend']&(2**64-1))
        elif t in(1026,1025,257):
            if sym is not None and sym['st_shndx']!='SHN_UNDEF' and sym['st_value']:
                struct.pack_into('<Q',img,off,sym['st_value'])
            else: struct.pack_into('<Q',img,off,gs(sym.name if sym else '?'))
syms={}
for s in dyn.iter_symbols():
    if s.name and s['st_value']: syms.setdefault(s.name,s['st_value'])
STACK=0x7fff0000; STKSZ=0x400000; HEAP=0x90000000; HEAPSZ=0x8000000; SCR=0xC0000000; RET=0xDEAD0000
RESET=0x5170e0; PASS=0x517894
uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
size=(len(img)+0xfff)&~0xfff; uc.mem_map(0,size); uc.mem_write(0,bytes(img))
uc.mem_map(STACK-STKSZ,STKSZ); uc.mem_map(HEAP,HEAPSZ); uc.mem_map(SCR,0x200000); uc.mem_map(0xE0000000,0x10000)
st={'brk':HEAP+0x1000}
def exth(uc,addr,sz,ud):
    if 0xE0000000<=addr<0xE0010000:
        nm=externs.get(addr,'?'); x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1);x2=uc.reg_read(UC_ARM64_REG_X2)
        ret=0
        if 'memcpy' in nm or 'memmove' in nm: uc.mem_write(x0,bytes(uc.mem_read(x1,x2))); ret=x0
        elif 'memset' in nm: uc.mem_write(x0,bytes([x1&0xff])*x2); ret=x0
        elif nm.startswith('strlen'): ret=bytes(uc.mem_read(x0,1024)).split(b'\0')[0].__len__()
        elif nm.startswith('strcmp'):
            a=bytes(uc.mem_read(x0,256)).split(b'\0')[0]; b=bytes(uc.mem_read(x1,256)).split(b'\0')[0]; ret=0 if a==b else (1 if a>b else -1)&0xffffffff
        elif nm.startswith('strncmp'):
            a=bytes(uc.mem_read(x0,x2)); b=bytes(uc.mem_read(x1,x2)); ret=0 if a==b else 1
        elif nm.startswith('strcpy'): d=bytes(uc.mem_read(x1,1024)).split(b'\0')[0]; uc.mem_write(x0,d+b'\0'); ret=x0
        elif nm.startswith('strncpy') or nm.startswith('__strncpy_chk'): d=bytes(uc.mem_read(x1,x2)); uc.mem_write(x0,d); ret=x0
        elif nm.startswith('__memcpy_chk'): uc.mem_write(x0,bytes(uc.mem_read(x1,x2))); ret=x0
        elif nm.startswith('__memset_chk'): uc.mem_write(x0,bytes([x1&0xff])*x2); ret=x0
        elif nm.startswith('__strcpy_chk'): d=bytes(uc.mem_read(x1,1024)).split(b'\0')[0]; uc.mem_write(x0,d+b'\0'); ret=x0
        elif 'malloc' in nm or nm.startswith('_Znwm') or nm.startswith('_Znam'): ret=st['brk']; st['brk']+=(x0+15)&~15
        elif 'calloc' in nm: n=x0*x1; ret=st['brk']; uc.mem_write(ret,b'\0'*n); st['brk']+=(n+15)&~15
        elif 'free' in nm or nm.startswith('_ZdlPv') or nm.startswith('_ZdaPv'): ret=0
        elif 'stack_chk' in nm: raise Exception('stkchk')
        elif nm.startswith('pthread_') or 'mutex' in nm or 'pthread_once' in nm or nm.startswith('__cxa_'): ret=0
        else: raise Exception('extern? '+nm)
        uc.reg_write(UC_ARM64_REG_X0,ret); uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_LR))
uc.hook_add(UC_HOOK_CODE,exth,begin=0xE0000000,end=0xE0010000)
def call(a,args):
    regs=[UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4]
    for r,v in zip(regs,args): uc.reg_write(r,v&(2**64-1))
    uc.reg_write(UC_ARM64_REG_SP,STACK-0x1000); uc.reg_write(UC_ARM64_REG_LR,RET)
    try: uc.emu_start(a,RET,count=50000000)
    except UcError:
        if uc.reg_read(UC_ARM64_REG_PC)!=RET: return None
    return uc.reg_read(UC_ARM64_REG_X0)
# frames merged by fno
b=open(os.environ.get('CAM_BIN','cam2app.bin'),'rb').read();i=0;fr=collections.OrderedDict()
while i+20<=len(b):
    t=struct.unpack_from('<H',b,i+4)[0];n=struct.unpack_from('<I',b,i+12)[0]
    if n<20 or i+n>len(b): break
    m=b[i:i+n];i+=n
    if t!=0x9c45 or m[28]==3: continue
    fno=struct.unpack_from('<I',m,32)[0];idx,tot,ln=struct.unpack_from('<HHH',m,40)
    fr.setdefault(fno,{})[idx]=m[48:48+ln]
ordered=[bytes(b''.join(p[x] for x in sorted(p))) for fno,p in sorted(fr.items())]
def seiflag(d):
    i=d.find(b'\x00\x00\x00\x01\x06')
    if i<0: return None
    f0=i+5
    return struct.unpack_from('<Q',d,f0+0x1a)[0] if f0+0x22<=len(d) else None
KSA=SCR+0x1000; CODEA=SCR+0x1100; H=SCR+0x3000; BUF=SCR+0x8000
CODE=b'default'; uc.mem_write(CODEA,CODE+b'\0')
inner=[0]
def setup(raw):
    uc.mem_write(H,b'\0'*256)            # zero this -> fresh inner alloc
    uc.mem_write(KSA,raw.encode()+b'\0')
    call(RESET,[H,KSA,CODEA])
    inner[0]=struct.unpack_from('<Q',bytes(uc.mem_read(H,8)),0)[0]
def set_stored(flag):
    s=flag&7; uc.mem_write(inner[0]+s*0x778+0x18,struct.pack('<Q',flag))
def dec(d):
    fl=seiflag(d)
    if fl is None: return d
    set_stored(fl); uc.mem_write(BUF,bytes(d)+b'\0'*64)
    call(PASS,[H,BUF,len(d),0x6,fl])
    return bytes(uc.mem_read(BUF,len(d)))
# test candidates: decode first I-frame + next 20 P-frames, count ffmpeg errors
testset=ordered[:25]
UUID='<UUID>'; DID='<DEVICE_ID>'; ACC='<ACCOUNT_ID>'; UID='<USER_ID>'
FK='123456'
cands=[UUID+DID, DID, UUID, ACC+DID, UUID.lower()+DID, DID+UUID, ACC, UID+DID,
       '00000PA42B0C0C-GMY_11'+DID, UUID+' '+DID,
       FK+DID, DID+FK, FK, FK+UUID, UUID+FK, FK+' '+DID,
       UUID+FK+DID, FK+UUID+DID, 'Entrance'+DID]
# also allow override
if os.environ.get('RAW'): cands=[os.environ['RAW']]
best=None
for raw in cands:
    setup(raw)
    out=bytearray()
    for d in testset: out+=dec(d)
    r=subprocess.run(['ffmpeg','-nostdin','-v','error','-f','h264','-i','pipe:0','-f','rawvideo','-pix_fmt','gray','pipe:1'],input=bytes(out),capture_output=True)
    nerr=r.stderr.decode().count('\n'); g=r.stdout
    std=0.0
    if len(g)>10000:
        sm=g[::97]; m=sum(sm)/len(sm); std=(sum((x-m)**2 for x in sm)/len(sm))**0.5
    print(f'raw={raw!r:40} ffmpeg_errlines={nerr:4} out_frames_bytes={len(g)} px_std={std:.1f}')
    if best is None or (nerr< best[1]): best=(raw,nerr,std)
print('BEST:',best)
