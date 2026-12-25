#!/usr/bin/env python3
"""Reference dumper for the orchestrator's deterministic builders, using the
original Python code in chains/relapse.py. Diffed against dump_orch.c.

    python host_test/ref_orch.py <post_esc.bin path> <fw> [<fw> ...]
"""
import builtins
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_real_print = builtins.print
builtins.print = lambda *a, **k: None

import rop as rop_mod
import exploit
from rop import LK as LK_OFFSETS
import rop
from offsets import KERNEL
from chains.relapse import (build_chain_relapse, _patch_post_esc,
                            _pack_post_return_repair_args)
from chains.relapse_offsets import RELAPSE_OFFSETS

N = 0x801000000
LC = 0x810000000
LK = 0x820000000
KB = 0xFFFFFFFF80000000


def emit(fw, name, data):
    _real_print(f'{fw} {name} {data.hex()}')


def pack_mega2(fw):
    """Faithful copy of _run_exploit's mega2 arg packing (relapse.py)."""
    ro = RELAPSE_OFFSETS[fw]
    ko = KERNEL[fw]
    allproc_addr = KB + ko['allproc']
    oid_c_kind_addr = KB + ro['oid_c']['kind']
    oid_c_arg1_addr = KB + ro['oid_c']['arg1']
    oid_b_kind = KB + ro['oid_b']['kind']
    oid_b_arg1 = KB + ro['oid_b']['arg1']
    oid_a_kind = KB + ro['oid_a']['kind']
    oid_a_arg1 = KB + ro['oid_a']['arg1']

    fd_ptr, found_proc, ucred = 0x1000, 0x2000, 0x3000
    saved_oid_a_arg1 = [0x11, 0x12]
    saved_oid_b_arg1 = [0x21, 0x22]
    saved_oid_c_arg1 = [0x31, 0x32]
    mib_cpus = [1, 7, 2, 0]
    mib_maxcpus = [1, 7, 3, 0]
    mib_oidc = list(ro['oid_c']['mib'])
    mib_oidc_len = len(mib_oidc)
    kexp_staging, elfldr_staging = 0x40000, 0x50000
    kexp_len, elfldr_len = 0x1234, 0x5678
    orig_ucred = list(range(13))
    cleanup_ids = [0xA, 0xB, 0xC]
    valid_aio_fds = [4, 5, 6, 7]

    args = bytearray()
    args += struct.pack('<Q', LK + LK_OFFSETS['sysctl'])
    args += struct.pack('<Q', LK + LK_OFFSETS['pipe2'])
    args += struct.pack('<Q', LK + LK_OFFSETS['close'])
    args += struct.pack('<Q', LK + LK_OFFSETS['aio_multi_cancel'])
    args += struct.pack('<4i', *mib_cpus[:4])
    args += struct.pack('<4i', *mib_maxcpus[:4])
    oidc_padded = list(mib_oidc) + [0] * (4 - len(mib_oidc))
    args += struct.pack('<4i', *oidc_padded[:4])
    args += struct.pack('<IIII', 3, 3, mib_oidc_len, 0)
    args += struct.pack('<QQ', fd_ptr, found_proc)
    args += struct.pack('<II', ro['proc_aio_info'], ro['aio_group']['waiters'])
    args += struct.pack('<II', ro['oid_original_kind'], 0)
    args += struct.pack('<QQ', oid_c_kind_addr, oid_c_arg1_addr)
    args += struct.pack('<II', saved_oid_c_arg1[0], saved_oid_c_arg1[1])
    args += struct.pack('<QQ', oid_b_kind, oid_b_arg1)
    args += struct.pack('<II', saved_oid_b_arg1[0], saved_oid_b_arg1[1])
    args += struct.pack('<QQ', oid_a_kind, oid_a_arg1)
    args += struct.pack('<II', saved_oid_a_arg1[0], saved_oid_a_arg1[1])
    args += struct.pack('<II', len(cleanup_ids), len(valid_aio_fds))
    args += struct.pack('<Q', LK + LK_OFFSETS['jitshm_create'])
    args += struct.pack('<Q', LK + LK_OFFSETS['mmap'])
    args += struct.pack('<Q', N + rop.N_PLT_PTHREAD_CREATE)
    args += struct.pack('<Q', N + rop.N_PLT_PTHREAD_JOIN)
    args += struct.pack('<Q', N + rop.N_PLT_MEMCPY)
    args += struct.pack('<Q', allproc_addr)
    args += struct.pack('<Q', kexp_staging)
    args += struct.pack('<II', kexp_len, elfldr_len)
    args += struct.pack('<Q', elfldr_staging)
    args += struct.pack('<Q', ucred)
    for v in orig_ucred:
        args += struct.pack('<I', v)
    args += struct.pack('<III', 0, 0, 0)
    for cid in cleanup_ids:
        args += struct.pack('<I', cid)
    for fd in valid_aio_fds:
        args += struct.pack('<I', fd)
    args += b'\x00' * 0x38
    return bytes(args)


def dump_fw(fw, pe_bin):
    if fw not in RELAPSE_OFFSETS or fw not in KERNEL:
        return
    rop_mod.set_firmware(fw)
    exploit._load_exploit_offsets(fw)

    base = N + rop.N_BUF_RECV + 0x50
    emit(fw, 'bootstrap',
         build_chain_relapse(N, LC, LK, base, KB, KERNEL[fw]))
    emit(fw, 'post_esc_patch', _patch_post_esc(pe_bin))
    emit(fw, 'mega2_args', pack_mega2(fw))


if __name__ == '__main__':
    pe_path = sys.argv[1]
    pe_bin = open(pe_path, 'rb').read()

    ra = _pack_post_return_repair_args(
        0x1111, 0x2222, (4, 5, 6, 7), 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD)
    emit('-', 'repair_args', ra)

    for fw in sys.argv[2:]:
        dump_fw(fw, pe_bin)
