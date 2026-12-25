import subprocess, sys, os
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import offsets as O
fw = sys.argv[1]; art = sys.argv[2] if len(sys.argv) > 2 else 'kaslr_chain'
exe = os.path.join(HERE, 'dump_core.exe')
def get(cmd):
    out = subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()
    for l in out:
        p = l.split(' ', 2)
        if p[0] == fw and p[1] == art:
            return bytes.fromhex(p[2])
    return b''
c = get([exe, fw]); p = get([sys.executable, os.path.join(HERE, 'ref_dump.py'), fw])
print('lenC', len(c), 'lenP', len(p))
lc = O.LC_GADGETS[fw]; lk = O.LK_WRAPPERS[fw]; sn = O.SCENET[fw]
LC, LKb, N = 0x810000000, 0x820000000, 0x801000000
def label(v):
    for k, o in lc.items():
        if v == LC + o: return f'LC.{k}'
    for k, o in lk.items():
        if v == LKb + o: return f'LK.{k}'
    for k, o in sn.items():
        if isinstance(o, int) and v == N + o: return f'N.{k}'
    return ''
n = 0
for i in range(min(len(c), len(p)) // 8):
    a = int.from_bytes(c[i*8:i*8+8], 'little'); b = int.from_bytes(p[i*8:i*8+8], 'little')
    if a != b:
        print(f'qw{i} @0x{i*8:x}: C={a:#x}[{label(a)}] P={b:#x}[{label(b)}]')
        n += 1
        if n >= 6: break
