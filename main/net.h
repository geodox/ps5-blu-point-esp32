/* Device net layer shared decls. The exploit logic lives in components/blupoint;
 * this layer only moves its bytes over real ethernet. */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include "esp_eth.h"

/* Our interface identity, set during eth bring-up. */
extern uint8_t  g_mac[6];
extern esp_eth_handle_t g_eth;

/* Bring up LAN8720 over RMII; blocks until link + our static IPv6 is ready. */
void eth_start(void);

/* Transmit one crafted ICMPv6 Router Advertisement (raw L2 frame). */
void ra_send(void);

/* Main driver: run the full exchange loop and, on success, land relapse and
 * serve elfldr on :9021. Never returns on the happy path (serves payload). */
void run_exploit(const char *firmware);

/* TCP pivot helpers (tcp_pivot.c). */
int  tcp_pivot_accept_and_leak(const char *firmware, uint64_t N, uint64_t LC,
                               uint64_t LK);
void elfldr_server_9021(void);

/* Embedded payloads (EMBED_FILES). */
extern const uint8_t kexp_start[]        asm("_binary_wobkot_kexp_bin_start");
extern const uint8_t kexp_end[]          asm("_binary_wobkot_kexp_bin_end");
extern const uint8_t elfldr_start[]      asm("_binary_wobkot_elfldr_elf_start");
extern const uint8_t elfldr_end[]        asm("_binary_wobkot_elfldr_elf_end");
extern const uint8_t post_esc_start[]    asm("_binary_post_esc_bin_start");
extern const uint8_t post_esc_end[]      asm("_binary_post_esc_bin_end");
extern const uint8_t post_repair_start[] asm("_binary_post_return_repair_bin_start");
extern const uint8_t post_repair_end[]   asm("_binary_post_return_repair_bin_end");
