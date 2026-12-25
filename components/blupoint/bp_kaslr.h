/* KASLR leak chain — port of kaslr_leak.build_kaslr_leak().
 *
 * Operate on an already-initialized bp_rop (init with base, default conn_fd).
 * After calling, the caller finalizes with bp_rop_build(r, 0, &len) — this chain
 * pivots to the payload and must NOT get an auto ending (auto_ending=False). */
#pragma once
#include "bp_rop.h"

void bp_kaslr_build(bp_rop *r, uint64_t conn_fd_addr, uint64_t payload_dest);
