/* Active-firmware binding: resolves the four offset tables for one version.
 * Port of rop.set_firmware() — but kept as an explicit context instead of
 * module globals, so multiple firmwares can be exercised in one process
 * (the host parity harness builds chains for all 44 in a loop). */
#pragma once
#include "bp_offsets.h"

typedef struct {
    const char        *fw;
    const bp_scenet_t *sn;
    const bp_lc_t     *lc;
    const bp_lk_t     *lk;
    const bp_kernel_t *kn;   /* NULL for versions lacking a KERNEL entry */
    const bp_relapse_t *rp;  /* NULL for versions lacking a RELAPSE entry */
} bp_fw_t;

/* Bind all tables for `fw`. Returns 0 on success, -1 if SCENET/LC/LK are
 * missing for that version (the minimum needed to build any chain). kn/rp
 * may be NULL and are checked by callers that need them. */
int bp_fw_bind(bp_fw_t *f, const char *fw);

static inline int bp_present(uint64_t v) { return v != BP_ABSENT; }
