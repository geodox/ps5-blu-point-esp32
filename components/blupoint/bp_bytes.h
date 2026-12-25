/* Growable byte buffer + struct.pack-style helpers.
 * Mirrors Python bytearray semantics used by the exploit crafters. */
#pragma once
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} bp_buf;

void bp_buf_init(bp_buf *b);
void bp_buf_free(bp_buf *b);
void bp_buf_reset(bp_buf *b);

/* Ensure total capacity >= need (bytes). */
void bp_reserve(bp_buf *b, size_t need);
/* Grow logical length to at least n, zero-filling new bytes (like bytearray(n)). */
void bp_resize_zero(bp_buf *b, size_t n);

void bp_append(bp_buf *b, const void *p, size_t n);
void bp_zeros(bp_buf *b, size_t n);

/* Little-endian appends (struct.pack('<...')). */
void bp_u8(bp_buf *b, uint8_t v);
void bp_le16(bp_buf *b, uint16_t v);
void bp_le32(bp_buf *b, uint32_t v);
void bp_le64(bp_buf *b, uint64_t v);
/* Big-endian appends (struct.pack('>...')). */
void bp_be16(bp_buf *b, uint16_t v);
void bp_be32(bp_buf *b, uint32_t v);

/* In-place writes at an absolute offset (struct.pack_into). The buffer must
 * already be long enough; callers grow it first (resize_zero) as Python does. */
void bp_set_le64(bp_buf *b, size_t off, uint64_t v);
void bp_set_le32(bp_buf *b, size_t off, uint32_t v);
void bp_set_le16(bp_buf *b, size_t off, uint16_t v);
void bp_set_be32(bp_buf *b, size_t off, uint32_t v);
void bp_set_be16(bp_buf *b, size_t off, uint16_t v);
void bp_set_u8 (bp_buf *b, size_t off, uint8_t v);
void bp_set_bytes(bp_buf *b, size_t off, const void *p, size_t n);

/* Standalone LE/BE encoders into a caller buffer (for fixed structs). */
static inline void bp_wle64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static inline void bp_wle32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static inline void bp_wle16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static inline void bp_wbe32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[3 - i] = (uint8_t)(v >> (8 * i));
}
static inline void bp_wbe16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}
static inline uint32_t bp_rle32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t bp_rle64(const uint8_t *p) {
    return (uint64_t)bp_rle32(p) | ((uint64_t)bp_rle32(p + 4) << 32);
}
static inline uint32_t bp_rbe32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline uint16_t bp_rbe16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
