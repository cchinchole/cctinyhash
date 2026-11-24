#include "internal_hash.h"
#include <string.h>

#define SHA1_BLOCK_SIZE 64
#define SHA1_DIGEST_SIZE 20
#define SHA1_NUM_WORDS 16
#define SHA1_ROUNDS 80
#define SHA1_ROTL(value, bits) (((value) << (bits)) | ((value) >> (sizeof(uint32_t) * 8 - (bits))))

/* TODO: Should compute the exact W[t] and SHA_K[t] rounds similar to SHA3 */
#define SHA1_ROUND(f, k, t)                                                                                            \
    do {                                                                                                               \
        if ((t) >= SHA1_NUM_WORDS)                                                                                     \
            W[(t)] = SHA1_ROTL(W[(t) - 3] ^ W[(t) - 8] ^ W[(t) - 14] ^ W[(t) - 16], 1);                                \
        uint32_t tmp = SHA1_ROTL(a, 5) + (uint32_t)(f) + e + (k) + W[(t)];                                             \
        e = d;                                                                                                         \
        d = c;                                                                                                         \
        c = SHA1_ROTL(b, 30);                                                                                          \
        b = a;                                                                                                         \
        a = tmp;                                                                                                       \
    } while (0)

static const uint32_t SHA1_H[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};

typedef struct sha1_state
{
    uint64_t msg_length;
    uint32_t h[5];
    uint8_t block[SHA1_BLOCK_SIZE];
    size_t block_cursor;
} sha1_state;

CCTH_INT sha1_init(void *state, CC_DIGEST_ALG alg)
{
    /* Will ignore the algorithm for sha1 */
    (void)alg;

    if (state == NULL)
        return CCTH_NULL_PTR;

    sha1_state *pstate = state;
    memcpy(pstate->h, SHA1_H, sizeof(SHA1_H));
    pstate->msg_length = 0;
    pstate->block_cursor = 0;
    return CCTH_SUCCESS;
}

static void sha1_process(uint32_t h[5], const uint8_t *block)
{
    /* Using the full message schedule in accordance to FIPS 180-4 6.1.2 */
    uint32_t W[SHA1_ROUNDS];

    /* Step 1: Preparing the message schedule; W[16] onwards is filled in by the round macro as each round needs it */
    for (int i = 0; i < SHA1_NUM_WORDS; i++)
        W[i] = cc_load_be32(block + i * sizeof(uint32_t));


    /* Step 2: Initialize working vars */
    uint32_t a = h[0];
    uint32_t b = h[1];
    uint32_t c = h[2];
    uint32_t d = h[3];
    uint32_t e = h[4];

    /* Step 3: 80 rounds, split by f()/K so there is no per-round branching */
    for (int t = 0; t < 20; t++)
        SHA1_ROUND(cc_ch(b, c, d), 0x5a827999, t);
    for (int t = 20; t < 40; t++)
        SHA1_ROUND(cc_parity(b, c, d), 0x6ed9eba1, t);
    for (int t = 40; t < 60; t++)
        SHA1_ROUND(cc_maj(b, c, d), 0x8f1bbcdc, t);
    for (int t = 60; t < 80; t++)
        SHA1_ROUND(cc_parity(b, c, d), 0xca62c1d6, t);

    /* Step 4: compute intermediate hash value */
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

CCTH_INT sha1_update(const uint8_t *data, size_t len, void *state)
{
    if (state == NULL)
        return CCTH_NULL_PTR;

    if (data == NULL && len != 0)
        return CCTH_BAD_INPUT;

    sha1_state *pstate = state;
    /* Make sure the bits are not exceeding 2^64 */
    // TODO: Perhaps this should be an unique error?
    if (len > (UINT64_MAX - pstate->msg_length) / 8)
        return CCTH_BAD_INPUT;

    if (len == 0)
        return CCTH_SUCCESS;

    const uint8_t *src = data;
    pstate->msg_length += (uint64_t)len * 8;

    /* Finish a partially filled block first */
    if (pstate->block_cursor > 0) {
        size_t n = SHA1_BLOCK_SIZE - pstate->block_cursor;
        if (n > len)
            n = len;
        memcpy(pstate->block + pstate->block_cursor, src, n);
        pstate->block_cursor += n;
        src += n;
        len -= n;
        if (pstate->block_cursor < SHA1_BLOCK_SIZE)
            return CCTH_SUCCESS;
        sha1_process(pstate->h, pstate->block);
        pstate->block_cursor = 0;
    }

    /* Whole blocks are compressed straight from the caller's buffer */
    for (; len >= SHA1_BLOCK_SIZE; src += SHA1_BLOCK_SIZE, len -= SHA1_BLOCK_SIZE)
        sha1_process(pstate->h, src);

    /* Buffer the tail for the next update/final */
    memcpy(pstate->block, src, len);
    pstate->block_cursor = len;
    return CCTH_SUCCESS;
}

CCTH_INT sha1_final(uint8_t *output, size_t output_len, void *state)
{
    if (output == NULL || state == NULL)
        return CCTH_NULL_PTR;

    if (output_len < SHA1_DIGEST_SIZE)
        return CCTH_BAD_OUTPUT;

    sha1_state *pstate = state;

    size_t cursor = pstate->block_cursor;

    /* Set the first bit to 1 (0b10000000) */
    pstate->block[cursor++] = 0x80;

    /* If the 64-bit message length no longer fits, pad out the remaining block and process it first */
    if (cursor > SHA1_BLOCK_SIZE - sizeof(uint64_t)) {
        memset(pstate->block + cursor, 0, SHA1_BLOCK_SIZE - cursor);
        sha1_process(pstate->h, pstate->block);
        cursor = 0;
    }

    /* Zero until the length field, then append the bit length */
    memset(pstate->block + cursor, 0, SHA1_BLOCK_SIZE - sizeof(uint64_t) - cursor);
    cc_store_be64(pstate->block + SHA1_BLOCK_SIZE - sizeof(uint64_t), pstate->msg_length);

    /* Process the final message */
    sha1_process(pstate->h, pstate->block);
    pstate->block_cursor = 0;

    for (size_t i = 0; i < SHA1_DIGEST_SIZE / sizeof(uint32_t); i++)
        cc_store_be32(output + i * sizeof(uint32_t), pstate->h[i]);

    return CCTH_SUCCESS;
}

const cc_digest_ops cc_sha1_ops = {
    .state_size = sizeof(sha1_state),
    .init = sha1_init,
    .update = sha1_update,
    .final = sha1_final,
    .final_xof = NULL,
};
