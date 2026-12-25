#include "bp_fw.h"

int bp_fw_bind(bp_fw_t *f, const char *fw) {
    f->fw = fw;
    f->sn = bp_scenet(fw);
    f->lc = bp_lc(fw);
    f->lk = bp_lk(fw);
    f->kn = bp_kernel(fw);
    f->rp = bp_relapse(fw);
    if (!f->sn || !f->lc || !f->lk) return -1;
    return 0;
}
