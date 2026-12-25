#include "bp_bytes.h"
#include <stdlib.h>
#include <string.h>

void bp_buf_init(bp_buf *b) { b->data = NULL; b->len = 0; b->cap = 0; }
void bp_buf_free(bp_buf *b) { free(b->data); b->data = NULL; b->len = b->cap = 0; }
void bp_buf_reset(bp_buf *b) { b->len = 0; }

void bp_reserve(bp_buf *b, size_t need) {
    if (need <= b->cap) return;
    size_t cap = b->cap ? b->cap : 64;
    while (cap < need) cap *= 2;
    uint8_t *p = (uint8_t *)realloc(b->data, cap);
    /* On the device, allocation failure is fatal for the exploit; abort loudly. */
    if (!p) abort();
    b->data = p;
    b->cap = cap;
}

void bp_resize_zero(bp_buf *b, size_t n) {
    if (n > b->len) {
        bp_reserve(b, n);
        memset(b->data + b->len, 0, n - b->len);
    }
    b->len = n;
}

void bp_append(bp_buf *b, const void *p, size_t n) {
    bp_reserve(b, b->len + n);
    memcpy(b->data + b->len, p, n);
    b->len += n;
}

void bp_zeros(bp_buf *b, size_t n) {
    bp_reserve(b, b->len + n);
    memset(b->data + b->len, 0, n);
    b->len += n;
}

void bp_u8 (bp_buf *b, uint8_t v)  { bp_append(b, &v, 1); }
void bp_le16(bp_buf *b, uint16_t v){ uint8_t t[2]; bp_wle16(t, v); bp_append(b, t, 2); }
void bp_le32(bp_buf *b, uint32_t v){ uint8_t t[4]; bp_wle32(t, v); bp_append(b, t, 4); }
void bp_le64(bp_buf *b, uint64_t v){ uint8_t t[8]; bp_wle64(t, v); bp_append(b, t, 8); }
void bp_be16(bp_buf *b, uint16_t v){ uint8_t t[2]; bp_wbe16(t, v); bp_append(b, t, 2); }
void bp_be32(bp_buf *b, uint32_t v){ uint8_t t[4]; bp_wbe32(t, v); bp_append(b, t, 4); }

void bp_set_le64(bp_buf *b, size_t off, uint64_t v){ bp_wle64(b->data + off, v); }
void bp_set_le32(bp_buf *b, size_t off, uint32_t v){ bp_wle32(b->data + off, v); }
void bp_set_le16(bp_buf *b, size_t off, uint16_t v){ bp_wle16(b->data + off, v); }
void bp_set_be32(bp_buf *b, size_t off, uint32_t v){ bp_wbe32(b->data + off, v); }
void bp_set_be16(bp_buf *b, size_t off, uint16_t v){ bp_wbe16(b->data + off, v); }
void bp_set_u8 (bp_buf *b, size_t off, uint8_t v) { b->data[off] = v; }
void bp_set_bytes(bp_buf *b, size_t off, const void *p, size_t n){ memcpy(b->data + off, p, n); }
