#!/usr/bin/env python3
"""Compiler-free parity check: re-parse the generated C offset tables and
compare every value, field by field, against the Python source dicts.

Parses struct field order from bp_offsets.h and row values from
bp_offsets_gen.c independently, so a mismatch between the two (or against
Python) is caught. Covers the flat tables (SCENET, LC, LK, KERNEL) and the
flat scalars + nested structs of the relapse table.

    python tools/verify_c_offsets.py
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from offsets import SCENET, LC_GADGETS, LK_WRAPPERS, KERNEL
from chains.relapse_offsets import RELAPSE_OFFSETS, RELAPSE_TUNE

BP = os.path.join(ROOT, 'components', 'blupoint')
HDR = open(os.path.join(BP, 'bp_offsets.h')).read()
SRC = open(os.path.join(BP, 'bp_offsets_gen.c')).read()

RENAME = {'__sysctl': 'sysctl_mib'}
UNRENAME = {v: k for k, v in RENAME.items()}
ABSENT = (1 << 64) - 1

fails = []


def struct_fields(typename):
    """Ordered C field names of a typedef struct ... <typename>; (flat uint64 only)."""
    m = re.search(r'typedef struct \{([^{}]*)\}\s*' + re.escape(typename) + r';', HDR, re.S)
    assert m, typename
    fields = []
    for line in m.group(1).splitlines():
        line = line.strip()
        mm = re.match(r'uint64_t\s+(.+);', line)
        if not mm:
            continue
        for nm in mm.group(1).split(','):
            fields.append(nm.strip())
    return fields


def row_values(tblname):
    """List of rows; each row is the list of top-level brace-group tokens."""
    m = re.search(r'static const bp_' + tblname + r'_t ' + tblname +
                  r'_tbl\[\] = \{(.*?)\n\};', SRC, re.S)
    assert m, tblname
    rows = []
    for line in m.group(1).splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        body = line[1:line.rfind('}')]
        rows.append(split_tokens(body))
    return rows


def split_tokens(body):
    """Split a comma list at top level, keeping { ... } groups intact."""
    toks, depth, cur = [], 0, ''
    for ch in body:
        if ch == '{':
            depth += 1; cur += ch
        elif ch == '}':
            depth -= 1; cur += ch
        elif ch == ',' and depth == 0:
            toks.append(cur.strip()); cur = ''
        else:
            cur += ch
    if cur.strip():
        toks.append(cur.strip())
    return toks


def val(tok):
    tok = tok.strip()
    if tok == 'BP_ABSENT':
        return ABSENT
    return int(tok.replace('ULL', ''), 16)


def fwsort(vs):
    return sorted(vs, key=lambda v: [int(x) for x in v.split('.')])


def check_flat(tblname, typename, table, tuple_key=None):
    fields = struct_fields(typename)
    rows = row_values(tblname)
    fws = fwsort(table.keys())
    if len(rows) != len(fws):
        fails.append(f'{tblname}: row count {len(rows)} != {len(fws)}')
        return
    for f, toks in zip(fws, rows):
        # Flatten expected (field order from header) to compare positionally.
        exp = []
        i = 0
        while i < len(fields):
            fld = fields[i]
            if tuple_key and fld == tuple_key + '_lo':
                t = table[f].get(tuple_key)
                exp.append(ABSENT if t is None else t[0])
                exp.append(ABSENT if t is None else t[1])
                i += 2
                continue
            pykey = UNRENAME.get(fld, fld)
            v = table[f].get(pykey)
            exp.append(ABSENT if v is None else v)
            i += 1
        got = [val(t) for t in toks]
        if got != exp:
            for j, (a, b) in enumerate(zip(got, exp)):
                if a != b:
                    fails.append(f'{tblname} {f} field#{j}: C=0x{a:x} PY=0x{b:x}')
    print(f'  {tblname}: {len(fws)} fw x {len(fields)} fields checked')


def check_relapse():
    # Field order as emitted by the generator.
    scalars = ['oid_original_kind', 'oid_writable_kind', 'walk_counter',
               'node_mutex', 'rodata_probe', 'proc_aio_info']
    nested = [
        ('oid_a', ['kind', 'kindByte3', 'arg1', 'arg1Byte1', 'arg1Value', 'deadSink'], None),
        ('oid_b', ['kind', 'kindByte3', 'arg1', 'arg1Value', 'visible'], None),
        ('oid_c', ['kind', 'arg1', 'arg1Value'], 'mib'),
        ('aio_group', ['num', 'state', 'waiters'], None),
        ('aio_id_table', ['pages', 'slot_stride', 'entry_type'], None),
        ('pipe', ['count', 'in_', 'out', 'size', 'buffer', 'pair', 'default_size'], None),
        ('filedesc', ['files', 'cdir', 'rdir', 'jdir'], None),
        ('fdt', ['nfiles', 'ofiles', 'stride', 'data'], None),
        ('dynlib', ['syscall_start', 'syscall_end', 'status', 'eboot',
                    'segments', 'seg_addr', 'seg_size'], None),
    ]
    rows = row_values('relapse')
    fws = fwsort(RELAPSE_OFFSETS.keys())
    for f, toks in zip(fws, rows):
        r = RELAPSE_OFFSETS[f]
        i = 0
        for k in scalars:
            if val(toks[i]) != r[k]:
                fails.append(f'relapse {f} {k}: C=0x{val(toks[i]):x} PY=0x{r[k]:x}')
            i += 1
        for field, keys, arrkey in nested:
            sub = split_tokens(toks[i][1:toks[i].rfind('}')])
            r_sub = r[field]
            j = 0
            for k in keys:
                if val(sub[j]) != r_sub[k]:
                    fails.append(f'relapse {f} {field}.{k}')
                j += 1
            if arrkey:
                arr = [int(x) for x in split_tokens(sub[j][1:sub[j].rfind("}")])]
                if arr != list(r_sub[arrkey]):
                    fails.append(f'relapse {f} {field}.{arrkey}: C={arr} PY={r_sub[arrkey]}')
            i += 1
        # rodata_text[16]
        rt = [int(x, 16) for x in split_tokens(toks[i][1:toks[i].rfind('}')])]
        if bytes(rt) != r['rodata_text']:
            fails.append(f'relapse {f} rodata_text')
        i += 1
        wm = [int(x) for x in split_tokens(toks[i][1:toks[i].rfind('}')])]
        if wm != list(r['walk_counter_mib']):
            fails.append(f'relapse {f} walk_counter_mib')
    print(f'  relapse: {len(fws)} fw checked (scalars + {len(nested)} nested structs)')


def check_tune():
    m = re.search(r'const bp_tune_t bp_relapse_tune = \{(.*?)\};', SRC, re.S)
    toks = split_tokens(m.group(1))
    keys = sorted(RELAPSE_TUNE.keys())
    for k, t in zip(keys, toks):
        if val(t) != RELAPSE_TUNE[k]:
            fails.append(f'tune {k}: C=0x{val(t):x} PY=0x{RELAPSE_TUNE[k]:x}')
    print(f'  relapse_tune: {len(keys)} fields checked')


print('Verifying generated C offset tables against Python source:')
check_flat('scenet', 'bp_scenet_t', SCENET, tuple_key='n_range')
check_flat('lc', 'bp_lc_t', LC_GADGETS)
check_flat('lk', 'bp_lk_t', LK_WRAPPERS)
check_flat('kernel', 'bp_kernel_t', KERNEL)
check_relapse()
check_tune()

if fails:
    print(f'\nFAIL ({len(fails)} mismatches):')
    for x in fails[:40]:
        print('  ', x)
    sys.exit(1)
print('\nOK — all C offset tables match Python byte-for-byte.')
