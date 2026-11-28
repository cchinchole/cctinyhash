#include "ccth.h"
#include <string.h>

/* Just using the maxxes for the padding and inner array */
#define HMAC_MAX_BLOCK 144
#define HMAC_MAX_DIGEST 64

#define HMAC_IPAD 0x36 /* Inner padding */
#define HMAC_OPAD 0x5c /* Outer padding */

static size_t hmac_block_size(CC_DIGEST_ALG alg)
{
    switch (alg) {
    case DIGEST_ALG_SHA1:
    case DIGEST_ALG_SHA224:
    case DIGEST_ALG_SHA256:
        return 64;
    case DIGEST_ALG_SHA384:
    case DIGEST_ALG_SHA512_224:
    case DIGEST_ALG_SHA512_256:
    case DIGEST_ALG_SHA512:
        return 128;
    case DIGEST_ALG_SHA3_224:
        return 144;
    case DIGEST_ALG_SHA3_256:
        return 136;
    case DIGEST_ALG_SHA3_384:
        return 104;
    case DIGEST_ALG_SHA3_512:
        return 72;
    default:
        return 0;
    }
}

/*
 * FIPS 198-1
 * MAC = H((K0 ^ opad) || H((K0 ^ ipad) || text))
 */
CCTH_ERROR hmac_digest(CC_DIGEST_ALG alg, uint8_t *output, size_t output_len, const uint8_t *data, size_t data_len,
                       const uint8_t *key, size_t key_len)
{
    size_t block_len = hmac_block_size(alg);
    if (block_len == 0)
        return CCTH_BAD_ALGORITHM;

    size_t digest_len = (size_t)cc_digest_size(alg);

    if (output == NULL)
        return CCTH_NULL_PTR;

    if ((data == NULL && data_len > 0) || (key == NULL && key_len > 0))
        return CCTH_BAD_INPUT;

    if (output_len < digest_len)
        return CCTH_BAD_OUTPUT;

    CCTH_ERROR ret;
    cc_digest_ctx *ctx;

    /* Can skip checking if we need to free the context, cc_new_digest_ctx will free for us */
    if ((ret = cc_new_digest_ctx(&ctx, alg)) != CCTH_SUCCESS)
        return ret;

    uint8_t pad[HMAC_MAX_BLOCK] = {0};
    uint8_t inner[HMAC_MAX_DIGEST];

    /*
     * Steps 1-3: 
     * K0 is key or H(key) when the key is longer than a block
     */
    if (key_len > block_len) {
        if ((ret = cc_digest_update(ctx, key, key_len)) != CCTH_SUCCESS ||
            (ret = cc_digest_final(ctx, pad, sizeof(pad))) != CCTH_SUCCESS)
            goto ENDING;
    } else if (key_len > 0) {
        memcpy(pad, key, key_len);
    }

    /*
     * Steps 4-6:
     * inner = H((K0 ^ ipad) || text)
     */
    for (size_t i = 0; i < block_len; i++)
        pad[i] ^= HMAC_IPAD;

    if ((ret = cc_digest_update(ctx, pad, block_len)) != CCTH_SUCCESS ||
        (ret = cc_digest_update(ctx, data, data_len)) != CCTH_SUCCESS ||
        (ret = cc_digest_final(ctx, inner, sizeof(inner))) != CCTH_SUCCESS)
        goto ENDING;

    /*
     * Steps 7-9:
     * MAC = H((K0 ^ opad) || inner)
     */
    for (size_t i = 0; i < block_len; i++)
        pad[i] ^= HMAC_IPAD ^ HMAC_OPAD;

    if ((ret = cc_digest_update(ctx, pad, block_len)) != CCTH_SUCCESS ||
        (ret = cc_digest_update(ctx, inner, digest_len)) != CCTH_SUCCESS)
        goto ENDING;

    ret = cc_digest_final(ctx, output, output_len);

ENDING:
    cc_digest_free(ctx);
    return ret;
}
