#include "ccth.h"
#include "internal_hash.h"
#include <string.h>
#include <stdlib.h>

/*
 * TODO: 
 * Should correct digest contexts to be proper byte size, size_t is too large 
 * Optimize this function
 */

/* FIPS 198-1 */
CCTH_ERROR hmac_digest(CC_DIGEST_ALG alg, uint8_t *output, size_t output_len, uint8_t *data, size_t data_len, uint8_t *key, size_t key_len)
{
    if(output_len < cc_digest_size(alg))
        return CCTH_BAD_OUTPUT;

    uint8_t len_block = 0;
    switch(alg)
    {
        case DIGEST_ALG_SHA1:
        case DIGEST_ALG_SHA224:
        case DIGEST_ALG_SHA256:
            len_block = 64;
            break;
        case DIGEST_ALG_SHA384:
        case DIGEST_ALG_SHA512_224:
        case DIGEST_ALG_SHA512_256:
        case DIGEST_ALG_SHA512:
            len_block = 128;
            break;
        case DIGEST_ALG_SHA3_224:
            len_block = 144;
            break;
        case DIGEST_ALG_SHA3_256:
            len_block = 136;
            break;
        case DIGEST_ALG_SHA3_384:
            len_block = 104;
            break;
        case DIGEST_ALG_SHA3_512:
            len_block = 72;
            break;
        case DIGEST_ALG_SHAKE128:
        case DIGEST_ALG_SHAKE256:
        default:
            return CCTH_BAD_ALGORITHM;
    }

    CCTH_ERROR ret;
    cc_digest_ctx *ctx;
    size_t len_return = cc_digest_size(alg);
    if((ret = cc_new_digest_ctx(&ctx, alg)) != CCTH_SUCCESS)
        return ret;


    size_t outer_keysize = len_block + len_return;
    size_t inner_keysize = len_block + data_len;

    /* Init and clear the keys */
    uint8_t outer_key[outer_keysize];
    uint8_t inner_key[inner_keysize];
    CCTH_ZERO(outer_key);
    CCTH_ZERO(inner_key);

    /* If our key takes more than one block then we need to digest this into
     * it's own message */
    if (key_len > len_block)
    {
        /* TODO: Add checks here */
        uint8_t tmp[cc_digest_size(alg)];
        cc_digest_update(ctx, key, key_len);
        cc_digest_final(ctx, tmp, sizeof(tmp));

        /* Find the minimum length for the key to be copied with */
        if (len_block < len_return)
        {
            memcpy(outer_key, tmp, len_block);
            memcpy(inner_key, tmp, len_block);

        }
        else
        {
            memcpy(outer_key, tmp, len_return);
            memcpy(inner_key, tmp, len_return);
        }
    }
    else
    {
        /* The key can fit within a message */
        memcpy(outer_key, key, key_len);
        memcpy(inner_key, key, key_len);
    }

    for (int i = 0; i < len_block; i++)
    {
        outer_key[i] ^= 0x5c;
        inner_key[i] ^= 0x36;
    }

    /* Digest the inner with message */
    uint8_t tmp[cc_digest_size(alg)];

    memcpy(inner_key+len_block, data, data_len);
    if((ret = cc_digest_update(ctx, inner_key, inner_keysize)) != CCTH_SUCCESS)
        goto ENDING;


    if((ret = cc_digest_final(ctx, tmp, sizeof(tmp))) != CCTH_SUCCESS)
        goto ENDING;


    /* Digest the outer now with the previous result */
    memcpy(outer_key+len_block, tmp, len_return);
    
    if((ret = cc_digest_update(ctx, outer_key, outer_keysize)) != CCTH_SUCCESS)
        goto ENDING;

    if((ret = cc_digest_final(ctx, tmp, sizeof(tmp))) != CCTH_SUCCESS)
        goto ENDING;

    memcpy(output, tmp, len_return);

    ENDING:
    cc_digest_free(ctx);
    return ret;
}
