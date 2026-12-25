#!/usr/bin/env python3
"""Generate C offset tables (bp_offsets.h / bp_offsets_gen.c) from the Python
offset dictionaries, for the WT32-ETH01 ESP32 port.

The emitted C is byte-for-byte authoritative: every value comes from offsets.py
and chains/relapse_offsets.py. Run after any offset change:

    python tools/gen_offsets.py

Output goes to components/blupoint/. Absent optional keys are emitted as
BP_ABSENT (0xFFFFFFFFFFFFFFFF), matching Python's dict.get(...) is None checks.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from offsets import SCENET, LC_GADGETS, LK_WRAPPERS, KERNEL
from chains.relapse_offsets import RELAPSE_OFFSETS, RELAPSE_TUNE

OUT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       'components', 'blupoint')
ABSENT = 'BP_ABSENT'

# Python key -> C field name (only where the key is not a valid/safe C ident)
RENAME = {'__sysctl': 'sysctl_mib'}


def cident(k):
    return RENAME.get(k, k)


def fwsort(versions):
    return sorted(versions, key=lambda v: [int(x) for x in v.split('.')])


def union_keys(table):
    ks = set()
    for v in table.values():
        ks |= set(v.keys())
    return sorted(ks)


def h(v):
    """Hex literal for a 64-bit unsigned value, handling Python ints incl. negatives."""
    return '0x%XULL' % (v & 0xFFFFFFFFFFFFFFFF)


# ─── Flat scalar table (SCENET / LC / LK / KERNEL) ────────────────────────

def emit_flat_struct(name, table, special_tuple=None):
    """special_tuple: key whose value is a 2-tuple, split into <key>_lo/<key>_hi."""
    keys = union_keys(table)
    lines = [f'typedef struct {{']
    for k in keys:
        if special_tuple and k == special_tuple:
            lines.append(f'    uint64_t {cident(k)}_lo, {cident(k)}_hi;')
        else:
            lines.append(f'    uint64_t {cident(k)};')
    lines.append(f'}} bp_{name}_t;')
    return '\n'.join(lines), keys


def emit_flat_data(name, table, special_tuple=None):
    keys = union_keys(table)
    fws = fwsort(table.keys())
    out = [f'static const char *const {name}_fw[] = {{']
    out.append('    ' + ', '.join('"%s"' % f for f in fws) + ',')
    out.append('};')
    out.append(f'static const bp_{name}_t {name}_tbl[] = {{')
    for f in fws:
        row = table[f]
        vals = []
        for k in keys:
            if special_tuple and k == special_tuple:
                t = row.get(k)
                if t is None:
                    vals.append(f'{ABSENT}, {ABSENT}')
                else:
                    vals.append(f'{h(t[0])}, {h(t[1])}')
            else:
                v = row.get(k)
                vals.append(ABSENT if v is None else h(v))
        out.append(f'    {{ {", ".join(vals)} }}, /* {f} */')
    out.append('};')
    out.append(f'const bp_{name}_t *bp_{name}(const char *fw) {{')
    out.append(f'    for (size_t i = 0; i < sizeof({name}_fw)/sizeof({name}_fw[0]); i++)')
    out.append(f'        if (bp_streq(fw, {name}_fw[i])) return &{name}_tbl[i];')
    out.append('    return NULL;')
    out.append('}')
    return '\n'.join(out)


# ─── Relapse table (nested dicts + fixed arrays) ──────────────────────────

NESTED = {  # field -> (c sub-struct name, ordered keys)
    'oid_a': ('bp_oid_a_t', ['kind', 'kindByte3', 'arg1', 'arg1Byte1', 'arg1Value', 'deadSink']),
    'oid_b': ('bp_oid_b_t', ['kind', 'kindByte3', 'arg1', 'arg1Value', 'visible']),
    'oid_c': ('bp_oid_c_t', ['kind', 'arg1', 'arg1Value']),  # mib handled as array
    'aio_group': ('bp_aio_group_t', ['num', 'state', 'waiters']),
    'aio_id_table': ('bp_aio_id_table_t', ['pages', 'slot_stride', 'entry_type']),
    'pipe': ('bp_pipe_t', ['count', 'in_', 'out', 'size', 'buffer', 'pair', 'default_size']),
    'filedesc': ('bp_filedesc_t', ['files', 'cdir', 'rdir', 'jdir']),
    'fdt': ('bp_fdt_t', ['nfiles', 'ofiles', 'stride', 'data']),
    'dynlib': ('bp_dynlib_t', ['syscall_start', 'syscall_end', 'status', 'eboot',
                               'segments', 'seg_addr', 'seg_size']),
}
RELAPSE_SCALARS = ['oid_original_kind', 'oid_writable_kind', 'walk_counter',
                   'node_mutex', 'rodata_probe', 'proc_aio_info']


def emit_relapse_types():
    out = []
    for field, (cname, keys) in NESTED.items():
        out.append(f'typedef struct {{ ' +
                   ' '.join(f'uint64_t {cident(k)};' for k in keys) +
                   (' uint32_t mib[2];' if field == 'oid_c' else '') +
                   f' }} {cname};')
    out.append('typedef struct {')
    for k in RELAPSE_SCALARS:
        out.append(f'    uint64_t {k};')
    for field, (cname, _) in NESTED.items():
        out.append(f'    {cname} {field};')
    out.append('    uint8_t  rodata_text[16];')
    out.append('    uint32_t walk_counter_mib[2];')
    out.append('} bp_relapse_t;')
    return '\n'.join(out)


def emit_relapse_data():
    fws = fwsort(RELAPSE_OFFSETS.keys())
    out = [f'static const char *const relapse_fw[] = {{']
    out.append('    ' + ', '.join('"%s"' % f for f in fws) + ',')
    out.append('};')
    out.append('static const bp_relapse_t relapse_tbl[] = {')
    for f in fws:
        r = RELAPSE_OFFSETS[f]
        parts = []
        for k in RELAPSE_SCALARS:
            parts.append(h(r[k]))
        for field, (_, keys) in NESTED.items():
            sub = r[field]
            sv = [h(sub[k]) for k in keys]
            if field == 'oid_c':
                mib = sub['mib']
                sv.append('{ %s }' % ', '.join(str(x) for x in mib))
            parts.append('{ %s }' % ', '.join(sv))
        rt = r['rodata_text']
        parts.append('{ %s }' % ', '.join('0x%02X' % b for b in rt))
        wm = r['walk_counter_mib']
        parts.append('{ %s }' % ', '.join(str(x) for x in wm))
        out.append(f'    {{ {", ".join(parts)} }}, /* {f} */')
    out.append('};')
    out.append('const bp_relapse_t *bp_relapse(const char *fw) {')
    out.append('    for (size_t i = 0; i < sizeof(relapse_fw)/sizeof(relapse_fw[0]); i++)')
    out.append('        if (bp_streq(fw, relapse_fw[i])) return &relapse_tbl[i];')
    out.append('    return NULL;')
    out.append('}')
    return '\n'.join(out)


def emit_tune():
    keys = sorted(RELAPSE_TUNE.keys())
    typ = 'typedef struct { ' + ' '.join(f'uint64_t {k};' for k in keys) + ' } bp_tune_t;'
    data = ('const bp_tune_t bp_relapse_tune = { ' +
            ', '.join(h(RELAPSE_TUNE[k]) for k in keys) + ' };')
    return typ, data


def main():
    os.makedirs(OUT_DIR, exist_ok=True)

    sc_t, _ = emit_flat_struct('scenet', SCENET, special_tuple='n_range')
    lc_t, _ = emit_flat_struct('lc', LC_GADGETS)
    lk_t, _ = emit_flat_struct('lk', LK_WRAPPERS)
    kn_t, _ = emit_flat_struct('kernel', KERNEL)
    tune_t, tune_d = emit_tune()

    header = f'''/* AUTO-GENERATED by tools/gen_offsets.py — DO NOT EDIT.
 * Firmware offset tables for the PS5 DHCPv6 exploit, ported to C.
 * Source of truth: offsets.py, chains/relapse_offsets.py.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>

#define BP_ABSENT 0xFFFFFFFFFFFFFFFFULL

{sc_t}

{lc_t}

{lk_t}

{kn_t}

{emit_relapse_types()}

{tune_t}

/* Lookup by firmware string (e.g. "13.20"); NULL if that table lacks the version. */
const bp_scenet_t  *bp_scenet(const char *fw);
const bp_lc_t      *bp_lc(const char *fw);
const bp_lk_t      *bp_lk(const char *fw);
const bp_kernel_t  *bp_kernel(const char *fw);
const bp_relapse_t *bp_relapse(const char *fw);
extern const bp_tune_t bp_relapse_tune;
'''

    source = f'''/* AUTO-GENERATED by tools/gen_offsets.py — DO NOT EDIT. */
#include "bp_offsets.h"

static int bp_streq(const char *a, const char *b) {{
    while (*a && *a == *b) {{ a++; b++; }}
    return *a == *b;
}}

{emit_flat_data('scenet', SCENET, special_tuple='n_range')}

{emit_flat_data('lc', LC_GADGETS)}

{emit_flat_data('lk', LK_WRAPPERS)}

{emit_flat_data('kernel', KERNEL)}

{emit_relapse_data()}

{tune_d}
'''

    with open(os.path.join(OUT_DIR, 'bp_offsets.h'), 'w', newline='\n') as f:
        f.write(header)
    with open(os.path.join(OUT_DIR, 'bp_offsets_gen.c'), 'w', newline='\n') as f:
        f.write(source)

    print('wrote bp_offsets.h and bp_offsets_gen.c to', OUT_DIR)
    print(f'  SCENET {len(SCENET)}  LC {len(LC_GADGETS)}  LK {len(LK_WRAPPERS)}'
          f'  KERNEL {len(KERNEL)}  RELAPSE {len(RELAPSE_OFFSETS)}')


if __name__ == '__main__':
    main()
