/* Host parity dumper for the orchestrator's deterministic builders:
 * bootstrap chain, post_esc patch, repair args, and the mega2 arg block.
 * Emits "<fw> <artifact> <hex>" lines; diffed against ref_orch.py.
 *
 * argv: <post_esc.bin path> <fw> [<fw> ...]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bp_fw.h"
#include "bp_relapse.h"

#define TEST_N  0x801000000ULL
#define TEST_LC 0x810000000ULL
#define TEST_LK 0x820000000ULL
#define TEST_KB 0xFFFFFFFF80000000ULL

static uint8_t pe_in[0x2000];
static size_t  pe_len;

static void emit(const char *fw, const char *name, const uint8_t *p, size_t n) {
    printf("%s %s ", fw, name);
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

static void dump_fw(const char *fw) {
    bp_fw_t f;
    if (bp_fw_bind(&f, fw) != 0 || !f.rp || !f.kn) return;

    /* bootstrap chain */
    static uint8_t boot[0x2000];
    uint64_t base = TEST_N + f.sn->buf_recv + 0x50;
    size_t bl = bp_relapse_bootstrap_chain(&f, TEST_N, TEST_LC, TEST_LK, base,
                                           boot, sizeof(boot));
    emit(fw, "bootstrap", boot, bl);

    /* post_esc patch */
    static uint8_t pe_out[0x2000];
    if (bp_relapse_patch_post_esc(&f, pe_in, pe_len, pe_out) == 0)
        emit(fw, "post_esc_patch", pe_out, pe_len);

    /* mega2 args */
    uint32_t orig_ucred[13]; for (int i = 0; i < 13; i++) orig_ucred[i] = i;
    uint32_t cleanup_ids[3] = { 0xA, 0xB, 0xC };
    uint32_t valid_fds[4] = { 4, 5, 6, 7 };
    bp_mega2_in in; memset(&in, 0, sizeof(in));
    in.N = TEST_N; in.LC = TEST_LC; in.LK_base = TEST_LK; in.kbase = TEST_KB;
    in.fd_ptr = 0x1000; in.found_proc = 0x2000; in.ucred = 0x3000;
    in.allproc_addr = TEST_KB + f.kn->allproc;
    in.oid_c_kind_addr = TEST_KB + f.rp->oid_c.kind;
    in.oid_c_arg1_addr = TEST_KB + f.rp->oid_c.arg1;
    in.oid_b_kind = TEST_KB + f.rp->oid_b.kind;
    in.oid_b_arg1 = TEST_KB + f.rp->oid_b.arg1;
    in.oid_a_kind = TEST_KB + f.rp->oid_a.kind;
    in.oid_a_arg1 = TEST_KB + f.rp->oid_a.arg1;
    in.saved_oid_a_arg1[0]=0x11; in.saved_oid_a_arg1[1]=0x12;
    in.saved_oid_b_arg1[0]=0x21; in.saved_oid_b_arg1[1]=0x22;
    in.saved_oid_c_arg1[0]=0x31; in.saved_oid_c_arg1[1]=0x32;
    in.mib_cpus[0]=1; in.mib_cpus[1]=7; in.mib_cpus[2]=2; in.mib_cpus[3]=0;
    in.mib_maxcpus[0]=1; in.mib_maxcpus[1]=7; in.mib_maxcpus[2]=3; in.mib_maxcpus[3]=0;
    in.mib_oidc[0]=(int32_t)f.rp->oid_c.mib[0]; in.mib_oidc[1]=(int32_t)f.rp->oid_c.mib[1];
    in.mib_oidc_len = 2;
    in.kexp_staging = 0x40000; in.elfldr_staging = 0x50000;
    in.kexp_size = 0x1234; in.elfldr_size = 0x5678;
    in.orig_ucred = orig_ucred;
    in.cleanup_ids = cleanup_ids; in.cleanup_n = 3;
    in.valid_aio_fds = valid_fds; in.aio_fds_n = 4;
    static uint8_t args[0x800];
    size_t al = bp_relapse_pack_mega2_args(&f, &in, args, sizeof(args));
    emit(fw, "mega2_args", args, al);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) { fprintf(stderr, "open %s failed\n", argv[1]); return 2; }
    pe_len = fread(pe_in, 1, sizeof(pe_in), fp);
    fclose(fp);

    /* repair args (not fw-dependent) */
    int32_t fds[4] = { 4, 5, 6, 7 };
    uint8_t ra[BP_REPAIR_ARGS_LEN];
    bp_relapse_pack_repair_args(0x1111, 0x2222, fds, 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD, ra);
    emit("-", "repair_args", ra, sizeof(ra));

    for (int i = 2; i < argc; i++) dump_fw(argv[i]);
    return 0;
}
