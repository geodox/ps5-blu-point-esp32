#!/usr/bin/env python3
"""Byte-for-byte parity for the relapse ROP stages: compile the portable C
stage builders on the host, run them and the Python RelapseOrchestrator stages
over every relapse-capable firmware, and diff their output.

    python host_test/parity_stages.py

Needs a host C compiler (gcc / cc / clang / zig cc / cl).
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BP = os.path.join(ROOT, 'components', 'blupoint')
sys.path.insert(0, ROOT)

from offsets import SCENET, LC_GADGETS, LK_WRAPPERS
from chains.relapse_offsets import RELAPSE_OFFSETS


def stage_firmwares():
    common = (set(SCENET) & set(LC_GADGETS) & set(LK_WRAPPERS)
              & set(RELAPSE_OFFSETS))
    return sorted(common, key=lambda v: [int(x) for x in v.split('.')])


SRCS = ['bp_bytes.c', 'bp_fw.c', 'bp_rop.c', 'bp_offsets_gen.c',
        'bp_relapse_stages.c']


def find_cc():
    for name in ('cc', 'gcc', 'clang'):
        p = shutil.which(name)
        if p:
            return [p]
    if shutil.which('zig'):
        return [shutil.which('zig'), 'cc']
    if shutil.which('cl'):
        return ['cl']
    return None


def build(cc):
    out = os.path.join(HERE, 'dump_stages.exe' if os.name == 'nt' else 'dump_stages')
    srcs = [os.path.join(BP, s) for s in SRCS] + [os.path.join(HERE, 'dump_stages.c')]
    if cc[-1] == 'cl':
        cmd = cc + ['/nologo', f'/I{BP}'] + srcs + [f'/Fe{out}']
    else:
        cmd = cc + ['-std=c99', '-O1', f'-I{BP}'] + srcs + ['-o', out]
    print('build:', ' '.join(cmd))
    r = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stdout); print(r.stderr)
        sys.exit(1)
    return out


def run(cmd):
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        print('run failed:', cmd); print(r.stdout); print(r.stderr)
        sys.exit(1)
    return r.stdout.splitlines()


def main():
    cc = find_cc()
    if not cc:
        print('No host C compiler found (tried cc/gcc/clang/zig/cl).')
        sys.exit(2)
    exe = build(cc)
    fws = stage_firmwares()
    print(f'firmwares: {len(fws)}')

    c_lines = run([exe] + fws)
    py_lines = run([sys.executable, os.path.join(HERE, 'ref_stages.py')] + fws)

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
        print(f'\nFAIL: {mism}/{len(keys)} stage artifacts differ')
        sys.exit(1)
    print(f'\nOK: {len(keys)} stage artifacts identical across C and Python.')


if __name__ == '__main__':
    main()
