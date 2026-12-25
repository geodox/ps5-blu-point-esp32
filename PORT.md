# WT32-ETH01 (ESP32) standalone port

Goal: turn the PC-hosted Python exploit into a self-contained jailbreak dongle on
a **WT32-ETH01** (ESP32 + LAN8720 RMII PHY). Plug it between a switch/cable and the
PS5; it runs the rogue DHCPv6 server, the full chain (ASLR → GOT leak → ROP → KASLR
→ relapse kernel exploit), and serves `elfldr` on TCP 9021 itself. No PC.

## Why ESP-IDF (not Arduino)
Needs raw L2 frame TX (ICMPv6 Router Advertisement to `33:33:00:00:00:01`), a UDP
server on :547 with link-local + `ff02::1:2` multicast, and TCP servers on :9020/:9021.
ESP-IDF gives the ethernet L2 TAP + lwIP raw/socket API for all three; Arduino does not.

## Hardware notes (WT32-ETH01)
- PHY: LAN8720, RMII. `ETH_PHY_ADDR = 1`, MDC = GPIO23, MDIO = GPIO18,
  `ETH_CLK` = 50 MHz **input** on GPIO0 (`ETH_CLOCK_GPIO0_IN`), PHY power EN = GPIO16.
- No PSRAM. ~320 KB usable DRAM. 4 MB flash.
- GPIO1/GPIO3 are the only free UART for logs (USB-TTL on TX0/RX0).

## Memory budget
- `elfldr.elf` 394 KB, `wobkot-kexp.bin` 17 KB, `post_esc.bin` 4.9 KB,
  `post_return_repair.bin` 1 KB → all `EMBED_FILES` in flash, streamed from flash.
- ROP chains / packets built in a few KB of DRAM.
- The relapse orchestrator receives leak data over TCP, computes, and streams the
  next chain — same loop as `chains/relapse.py`, but in C on the device.

## Layout
```
components/blupoint/        portable exploit core — NO esp-idf deps, host-compilable
  bp_offsets.h/.c (GEN)     firmware tables, generated from offsets.py
  bp_bytes.h/.c             growable byte buffer + LE/BE helpers (struct.pack)
  bp_rop.h/.c               Rop builder (port of rop.py)
  bp_packets.h/.c           DHCPv6 crafters (port of poc.py + exploit.py)
  bp_kaslr.h/.c             KASLR leak chain (port of kaslr_leak.py)
  bp_relapse.h/.c           relapse orchestrator + stages (port of chains/*)
  bp_fw.h/.c                active-firmware offset binding (port of rop.set_firmware)
main/                       esp-idf app
  eth.c                     LAN8720 RMII bring-up
  net_ra.c                  raw ICMPv6 Router Advertisement TX (L2 TAP)
  dhcp6_srv.c               UDP :547 server loop (port of poc.main / exploit.main)
  tcp_pivot.c               :9020 KASLR+payload, :9021 elfldr host
  app_main.c
host_test/                  PC parity harness (gcc/clang/cl/zig)
  dump_core.c               emits packets/ROP chains as hex for a given fw+inputs
  ref_dump.py               same via the Python originals
  parity.py                 diff C vs Python, byte-for-byte, all firmwares
tools/
  gen_offsets.py            regenerate bp_offsets.{h,c}
  verify_c_offsets.py       compiler-free check: generated C == Python tables
```

## Correctness strategy (no device needed)
Every byte the device sends is produced by `components/blupoint/`. The host harness
compiles that same code on the PC and diffs its output against the original Python
for all 44 firmware versions. Byte-identical output ⇒ the port is faithful before any
hardware exists. `tools/verify_c_offsets.py` already proves the offset tables match
with no compiler.

## Status
- [x] Offset tables generated + verified byte-for-byte (`verify_c_offsets.py`)
- [x] ESP-IDF project scaffold (CMake, partitions, sdkconfig, embedded payloads)
- [x] bp_bytes, bp_fw
- [x] bp_rop (rop.py)
- [x] bp_packets (OOB advertise, GOT-leak-direct, ROP overwrite, short reply, notif)
- [x] bp_kaslr
- [x] **host parity GREEN: 309 artifacts identical across C and Python, all 44 firmwares**
- [x] bp_relapse_stages (all 28 `stage_*` builders) — **host parity GREEN: 1292 stage artifacts identical across C and Python, all 34 relapse firmwares**
- [x] bp_relapse orchestrator `run()` state machine (relocate → park → setup → arm/steer OIDs → kernel R/W → priv-esc → mega shellcode load/launch → ShellCore segment repair). Deterministic builders (bootstrap chain, post_esc patch, repair args, mega2 arg block) **host parity GREEN: 103 artifacts identical**. The interactive TCP flow itself needs hardware to validate.
- [ ] ESP-IDF net layer (eth / RA / dhcp6 / tcp) — written, needs hardware to validate

### Parity note (intentional divergence, one fix)
`kaslr_leak.py` does `from rop import *`, freezing `N_SENDNOTIF`/`N_PLT_MEMCPY`
at the 13.20 import-time default; `set_firmware()` never refreshes them, so the
shipped tool emits 13.20's sendnotif/memcpy in the KASLR stage on every other
firmware (only 13.20 was live-tested). The C port uses correct per-firmware
values; `host_test/ref_dump.py` reloads `kaslr_leak` after `set_firmware` so the
reference is correct too. This is the one place the C is deliberately *more*
correct than the Python.

### Relapse port plan
`chains/relapse_stages.py` (~25 `stage_*` ROP builders) ports onto `bp_rop`
directly and is host-parity testable the same way. `chains/relapse.py`'s
`run()` is the TCP state machine; it ports onto the `bp_transport` callback in
`bp_relapse.h`. Build order: stages first (verify each), then the orchestrator.
Stages are done and verified (`host_test/dump_stages.c` + `ref_stages.py`, run
by `host_test/parity_stages.py`). The orchestrator `run()` is ported in
`bp_relapse.c`; its deterministic builders are verified by
`host_test/parity_orch.py` (`dump_orch.c` + `ref_orch.py`). What remains is
on-device validation of the interactive TCP conversation and the standalone
:9021 homebrew push.

## Not yet decided / needs hardware
- Whether LAN8720 50 MHz clock is input (GPIO0) on this board revision — confirm on device.
- Timing of the delayed-timer/TCP-pivot windows on real silicon vs the Python sleeps.
