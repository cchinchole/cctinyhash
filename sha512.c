#include "internal_hash.h"
#include <assert.h>
#include <string.h>

#define SHA512_BLOCK_SIZE 128
#define SHA512_NUM_WORDS 16
#define SHA512_ROUNDS 80
#define SHA512_LEN_BYTES (2 * sizeof(uint64_t))
#define SHA512_ROTR(value, bits) (((value) >> (bits)) | ((value) << (sizeof(uint64_t) * 8 - (bits))))
#define SHA512_SHR(value, bits) ((value) >> (bits))

/* TODO: Should compute the exact W[t] and SHA_K[t] rounds similar to SHA3 */
#define SHA512_ROUND(t)                                                                                                \
    do {                                                                                                               \
        if ((t) >= SHA512_NUM_WORDS)                                                                                   \
            W[(t)] = sigma1_512(W[(t) - 2]) + W[(t) - 7] + sigma0_512(W[(t) - 15]) + W[(t) - 16];                    \
        uint64_t tmp1 = h + summat1_512(e) + cc_ch(e, f, g) + SHA512_K[(t)] + W[(t)];                                  \
        uint64_t tmp2 = summat0_512(a) + cc_maj(a, b, c);                                                              \
        h = g;                                                                                                         \
        g = f;                                                                                                         \
        f = e;                                                                                                         \
        e = d + tmp1;                                                                                                  \
        d = c;                                                                                                         \
        c = b;                                                                                                         \
        b = a;                                                                                                         \
        a = tmp1 + tmp2;                                                                                               \
    } while (0)

static const uint64_t SHA512_H[8] = {0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
                                     0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179};
static const uint64_t SHA384_H[8] = {0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
                                     0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4};
static const uint64_t SHA512256_H[8] = {0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
                                        0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2};
static const uint64_t SHA512224_H[8] = {0x8c3d37c819544da2, 0x73e1996689dcd4d6, 0x1dfab7ae32ff9c82, 0x679dd514582f9fcf,
                                        0x0f6d2b697bd44da8, 0x77e36f7304c48942, 0x3f9d85a86a1d36c8, 0x1112e6ad91d692a1};
static const uint64_t SHA512_K[SHA512_ROUNDS] = {
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538,
    0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe,
    0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235,
    0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x983e5152ee66dfab,
    0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218,
    0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53,
    0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c,
    0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6,
    0x113f9804bef90dae, 0x1b710b35131c471b, 0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817};

typedef struct sha512_state
{
    uint64_t msg_length[2];
    uint64_t h[8];
    uint8_t block[SHA512_BLOCK_SIZE];
    size_t block_cursor;
    uint8_t digest_size;
} sha512_state;

CCTH_INT sha512_init(void *state, CC_DIGEST_ALG alg)
{
    if (state == NULL)
        return CCTH_NULL_PTR;

    sha512_state *pstate = state;

    switch (alg) {
    case DIGEST_ALG_SHA512_224:
        memcpy(pstate->h, SHA512224_H, sizeof(SHA512224_H));
        pstate->digest_size = (224 / 8);
        break;
    case DIGEST_ALG_SHA512_256:
        memcpy(pstate->h, SHA512256_H, sizeof(SHA512256_H));
        pstate->digest_size = (256 / 8);
        break;
    case DIGEST_ALG_SHA384:
        memcpy(pstate->h, SHA384_H, sizeof(SHA384_H));
        pstate->digest_size = (384 / 8);
        break;
    case DIGEST_ALG_SHA512:
        memcpy(pstate->h, SHA512_H, sizeof(SHA512_H));
        pstate->digest_size = (512 / 8);
        break;
    default:
        assert("Unreachable code" && 0);
        return CCTH_UNREACHABLE_CODE;
    }
    pstate->msg_length[0] = 0;
    pstate->msg_length[1] = 0;
    pstate->block_cursor = 0;
    return CCTH_SUCCESS;
}

static uint64_t summat0_512(uint64_t x) { return SHA512_ROTR(x, 28) ^ SHA512_ROTR(x, 34) ^ SHA512_ROTR(x, 39); }

static uint64_t summat1_512(uint64_t x) { return SHA512_ROTR(x, 14) ^ SHA512_ROTR(x, 18) ^ SHA512_ROTR(x, 41); }

static uint64_t sigma0_512(uint64_t x) { return SHA512_ROTR(x, 1) ^ SHA512_ROTR(x, 8) ^ SHA512_SHR(x, 7); }

static uint64_t sigma1_512(uint64_t x) { return SHA512_ROTR(x, 19) ^ SHA512_ROTR(x, 61) ^ SHA512_SHR(x, 6); }

static void sha512_process(uint64_t H[8], const uint8_t *block)
{
    /* Using the full message schedule in accordance to FIPS 180-4 6.4.2 */
    uint64_t W[SHA512_ROUNDS];

    /* Step 1: Preparing the message schedule; W[16] onwards is filled in by the round macro as each round needs it */
    for (int i = 0; i < SHA512_NUM_WORDS; i++)
        W[i] = cc_load_be64(block + i * sizeof(uint64_t));


    /* Step 2: Initialize working vars */
    uint64_t a = H[0];
    uint64_t b = H[1];
    uint64_t c = H[2];
    uint64_t d = H[3];
    uint64_t e = H[4];
    uint64_t f = H[5];
    uint64_t g = H[6];
    uint64_t h = H[7];

    /* Step 3: 80 rounds */
    for (int t = 0; t < SHA512_ROUNDS; t++)
        SHA512_ROUND(t);

    /* Step 4: compute intermediate hash value */
    H[0] += a;
    H[1] += b;
    H[2] += c;
    H[3] += d;
    H[4] += e;
    H[5] += f;
    H[6] += g;
    H[7] += h;
}

CCTH_INT sha512_update(const uint8_t *data, size_t len, void *state)
{
    if (state == NULL)
        return CCTH_NULL_PTR;

    if (data == NULL && len != 0)
        return CCTH_BAD_INPUT;

    sha512_state *pstate = state;
    /* 
     * Make sure the bits are not exceeding 2^128. msg_length[0] is the low word, msg_length[1] the high word;
     * len >> 61 is the part of len * 8 that does not fit in the low word. 
     */
    uint64_t bits = (uint64_t)len << 3;
    uint64_t carry = (pstate->msg_length[0] + bits < bits) + ((uint64_t)len >> 61);
    if (carry > UINT64_MAX - pstate->msg_length[1])
        return CCTH_BAD_INPUT;

    if (len == 0)
        return CCTH_SUCCESS;

    const uint8_t *src = data;
    pstate->msg_length[0] += bits;
    pstate->msg_length[1] += carry;

    /* Finish a partially filled block first */
    if (pstate->block_cursor > 0) {
        size_t n = SHA512_BLOCK_SIZE - pstate->block_cursor;
        if (n > len)
            n = len;
        memcpy(pstate->block + pstate->block_cursor, src, n);
        pstate->block_cursor += n;
        src += n;
        len -= n;
        if (pstate->block_cursor < SHA512_BLOCK_SIZE)
            return CCTH_SUCCESS;
        sha512_process(pstate->h, pstate->block);
        pstate->block_cursor = 0;
    }

    /* Whole blocks are compressed straight from the caller's buffer */
    for (; len >= SHA512_BLOCK_SIZE; src += SHA512_BLOCK_SIZE, len -= SHA512_BLOCK_SIZE)
        sha512_process(pstate->h, src);

    /* Buffer the tail for the next update/final */
    memcpy(pstate->block, src, len);
    pstate->block_cursor = len;
    return CCTH_SUCCESS;
}

CCTH_INT sha512_final(uint8_t *output, size_t output_len, void *state)
{
    if (output == NULL || state == NULL)
        return CCTH_NULL_PTR;

    sha512_state *pstate = state;

    if (output_len < pstate->digest_size)
        return CCTH_BAD_OUTPUT;

    size_t cursor = pstate->block_cursor;

    /* Set the first bit to 1 (0b10000000) */
    pstate->block[cursor++] = 0x80;

    /* If the 128-bit message length no longer fits, pad out the remaining block and process it first */
    if (cursor > SHA512_BLOCK_SIZE - SHA512_LEN_BYTES) {
        memset(pstate->block + cursor, 0, SHA512_BLOCK_SIZE - cursor);
        sha512_process(pstate->h, pstate->block);
        cursor = 0;
    }

    /* Zero until the length field, then append the bit length (high word first) */
    memset(pstate->block + cursor, 0, SHA512_BLOCK_SIZE - SHA512_LEN_BYTES - cursor);
    cc_store_be64(pstate->block + SHA512_BLOCK_SIZE - SHA512_LEN_BYTES, pstate->msg_length[1]);
    cc_store_be64(pstate->block + SHA512_BLOCK_SIZE - sizeof(uint64_t), pstate->msg_length[0]);

    /* Process the final message */
    sha512_process(pstate->h, pstate->block);
    pstate->block_cursor = 0;

    /* SHA-512/224 ends on half a word, so the last partial word goes through a temp buffer */
    size_t full_words = pstate->digest_size / sizeof(uint64_t);
    size_t tail_bytes = pstate->digest_size % sizeof(uint64_t);
    for (size_t i = 0; i < full_words; i++)
        cc_store_be64(output + i * sizeof(uint64_t), pstate->h[i]);
    if (tail_bytes) {
        uint8_t last[sizeof(uint64_t)];
        cc_store_be64(last, pstate->h[full_words]);
        memcpy(output + full_words * sizeof(uint64_t), last, tail_bytes);
    }

    return CCTH_SUCCESS;
}

const cc_digest_ops cc_sha512_ops = {
    .state_size = sizeof(sha512_state),
    .init = sha512_init,
    .update = sha512_update,
    .final = sha512_final,
    .final_xof = NULL,
};
