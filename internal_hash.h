#ifndef CCTH_INTERNAL_HASH_H
#define CCTH_INTERNAL_HASH_H

#include "ccth.h"

// Our internal definition
#define CCTH_INT static CCTH_ERROR

static inline uint64_t cc_ch(uint64_t x, uint64_t y, uint64_t z) { return (x & y) ^ (~x & z); }
static inline uint64_t cc_parity(uint64_t x, uint64_t y, uint64_t z) { return (x ^ y ^ z); }
static inline uint64_t cc_maj(uint64_t x, uint64_t y, uint64_t z) { return (x & y) ^ (x & z) ^ (y & z); }

static inline uint32_t cc_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint64_t cc_load_be64(const uint8_t *p)
{
    return ((uint64_t)cc_load_be32(p) << 32) | cc_load_be32(p + 4);
}

static inline void cc_store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static inline void cc_store_be64(uint8_t *p, uint64_t v)
{
    cc_store_be32(p, (uint32_t)(v >> 32));
    cc_store_be32(p + 4, (uint32_t)v);
}

#endif
