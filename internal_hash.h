#ifndef CCTH_INTERNAL_HASH_H
#define CCTH_INTERNAL_HASH_H

#include "ccth.h"

#define CCTH_INT static CCTH_ERROR
#define CCTH_INL static inline

#define CCTH_ZERO(ptr) memset(ptr, 0, sizeof(ptr))

CCTH_INL uint64_t cc_ch(uint64_t x, uint64_t y, uint64_t z) { return (x & y) ^ (~x & z); }
CCTH_INL uint64_t cc_parity(uint64_t x, uint64_t y, uint64_t z) { return (x ^ y ^ z); }
CCTH_INL uint64_t cc_maj(uint64_t x, uint64_t y, uint64_t z) { return (x & y) ^ (x & z) ^ (y & z); }

CCTH_INL uint32_t cc_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

CCTH_INL uint64_t cc_load_be64(const uint8_t *p)
{
    return ((uint64_t)cc_load_be32(p) << 32) | cc_load_be32(p + 4);
}

CCTH_INL void cc_store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

CCTH_INL void cc_store_be64(uint8_t *p, uint64_t v)
{
    cc_store_be32(p, (uint32_t)(v >> 32));
    cc_store_be32(p + 4, (uint32_t)v);
}

CCTH_INL uint64_t cc_load_le64(const uint8_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

CCTH_INL void cc_store_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

CCTH_INL void cc_store_le64(uint8_t *p, uint64_t v)
{
    cc_store_le32(p, (uint32_t)v);
    cc_store_le32(p + 4, (uint32_t)(v >> 32));
}

extern const cc_digest_ops cc_sha1_ops;
extern const cc_digest_ops cc_sha256_ops;
extern const cc_digest_ops cc_sha512_ops;
extern const cc_digest_ops cc_sha3_ops;

#endif
