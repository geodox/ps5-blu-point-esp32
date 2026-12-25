#!/usr/bin/env python3
"""Byte-for-byte parity for the orchestrator's deterministic builders
(bootstrap chain, post_esc patch, repair args, mega2 arg block).

    python host_test/parity_orch.py
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BP = os.path.join(ROOT, 'components', 'blupoint')
sys.path.insert(0, ROOT)

from offsets import SCENET, LC_GADGETS, LK_WRAPPERS, KERNEL
from chains.relapse_offsets import RELAPSE_OFFSETS

POST_ESC = os.path.join(ROOT, 'external', 'post_esc.bin')
SRCS = ['bp_bytes.c', 'bp_fw.c', 'bp_rop.c', 'bp_offsets_gen.c',
        'bp_relapse_stages.c', 'bp_relapse.c']


def firmwares():
    common = (set(SCENET) & set(LC_GADGETS) & set(LK_WRAPPERS)
              & set(RELAPSE_OFFSETS) & set(KERNEL))
    return sorted(common, key=lambda v: [int(x) for x in v.split('.')])


def find_cc():
    for name in ('cc', 'gcc', 'clang'):
        if shutil.which(name):
            return [shutil.which(name)]
    if shutil.which('zig'):
        return [shutil.which('zig'), 'cc']
    if shutil.which('cl'):
        return ['cl']
    return None


def build(cc):
    out = os.path.join(HERE, 'dump_orch.exe' if os.name == 'nt' else 'dump_orch')
    srcs = [os.path.join(BP, s) for s in SRCS] + [os.path.join(HERE, 'dump_orch.c')]
    if cc[-1] == 'cl':
        cmd = cc + ['/nologo', f'/I{BP}'] + srcs + [f'/Fe{out}']
    else:
        cmd = cc + ['-std=c99', '-O1', f'-I{BP}'] + srcs + ['-o', out]
    print('build:', ' '.join(cmd))
    r = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stdout); print(r.stderr); sys.exit(1)
    return out


def run(cmd):
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        print('run failed:', cmd); print(r.stdout); print(r.stderr); sys.exit(1)
    return r.stdout.splitlines()


def main():
    cc = find_cc()
    if not cc:
        print('No host C compiler found.'); sys.exit(2)
    exe = build(cc)
    fws = firmwares()
    print(f'firmwares: {len(fws)}')

    c_lines = run([exe, POST_ESC] + fws)
    py_lines = run([sys.executable, os.path.join(HERE, 'ref_orch.py'), POST_ESC] + fws)

    cmap = {tuple(l.split(' ', 2)[:2]): l.split(' ', 2)[2] for l in c_lines if l}
    pmap = {tuple(l.split(' ', 2)[:2]): l.split(' ', 2)[2] for l in py_lines if l}

    keys = sorted(set(cmap) | set(pmap))
    mism = 0
    for k in keys:
        cv, pv = cmap.get(k), pmap.get(k)
        if cv != pv:
            mism += 1
            if mism <= 40:
                if cv is None:
                    print(f'  MISSING in C:  {k}')
                elif pv is None:
                    print(f'  MISSING in PY: {k}')
                else:
                    off = next((i for i in range(min(len(cv), len(pv))) if cv[i] != pv[i]), None)
                    print(f'  DIFF {k[0]} {k[1]}: lenC={len(cv)//2} lenPY={len(pv)//2} '
                          f'first-nibble-diff@{off}')
    if mism:
        print(f'\nFAIL: {mism}/{len(keys)} orchestrator artifacts differ')
        sys.exit(1)
    print(f'\nOK: {len(keys)} orchestrator artifacts identical across C and Python.')


if __name__ == '__main__':
    main()
