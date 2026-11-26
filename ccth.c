#include "internal_hash.h"
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct cc_digest_ctx
{
    CC_DIGEST_ALG algorithm;
    const cc_digest_ops *operations;
    max_align_t state[];
} cc_digest_ctx;

int cc_digest_size(CC_DIGEST_ALG alg)
{
    switch (alg) {
    case DIGEST_ALG_SHA1:
        return 160 / 8;
    case DIGEST_ALG_SHA224:
    case DIGEST_ALG_SHA3_224:
    case DIGEST_ALG_SHA512_224:
        return 224 / 8;
    case DIGEST_ALG_SHA256:
    case DIGEST_ALG_SHA3_256:
    case DIGEST_ALG_SHA512_256:
        return 256 / 8;
    case DIGEST_ALG_SHA384:
    case DIGEST_ALG_SHA3_384:
        return 384 / 8;
    case DIGEST_ALG_SHA512:
    case DIGEST_ALG_SHA3_512:
        return 512 / 8;
    case DIGEST_ALG_SHAKE128:
    case DIGEST_ALG_SHAKE256:
        return CCTH_SHAKE_DIGEST_SIZE;
    default:
        return CCTH_BAD_ALGORITHM;
    }
}

CCTH_ERROR cc_new_digest_ctx(cc_digest_ctx **ctx, CC_DIGEST_ALG alg)
{
    if (ctx == NULL)
        return CCTH_NULL_PTR;
    *ctx = NULL;

    const cc_digest_ops *operations;

    switch (alg) {
    case DIGEST_ALG_SHA1:
        operations = &cc_sha1_ops;
        break;
    case DIGEST_ALG_SHA224:
    case DIGEST_ALG_SHA256:
        operations = &cc_sha256_ops;
        break;
    case DIGEST_ALG_SHA384:
    case DIGEST_ALG_SHA512:
    case DIGEST_ALG_SHA512_224:
    case DIGEST_ALG_SHA512_256:
        operations = &cc_sha512_ops;
        break;
    case DIGEST_ALG_SHA3_224:
    case DIGEST_ALG_SHA3_256:
    case DIGEST_ALG_SHA3_384:
    case DIGEST_ALG_SHA3_512:
    case DIGEST_ALG_SHAKE128:
    case DIGEST_ALG_SHAKE256:
        operations = &cc_sha3_ops;
        break;
    default:
        return CCTH_BAD_ALGORITHM;
        break;
    }

    cc_digest_ctx *new_ctx = malloc(sizeof(*new_ctx) + operations->state_size);

    if (new_ctx == NULL)
        return CCTH_FAILED_ALLOCATION;

    CCTH_ERROR ret;
    if ((ret = operations->init(new_ctx->state, alg)) != CCTH_SUCCESS) {
        free(new_ctx);
        return ret;
    }

    new_ctx->algorithm = alg;
    new_ctx->operations = operations;

    *ctx = new_ctx;
    return CCTH_SUCCESS;
}

/*
 * TODO:
 * We are doing bounds and input checking multiple times
 * each of these callers bound checks then our algorithm functions also do
 * Perhaps, would be better to place all the bound checking within the
 * functions themselves to not enforce inputs for custom algorithms.
 */

CCTH_ERROR cc_digest_update(cc_digest_ctx *ctx, const uint8_t *data, size_t len)
{
    if (ctx == NULL || ctx->operations == NULL || ctx->operations->update == NULL)
        return CCTH_NULL_PTR;
    if (data == NULL && len > 0)
        return CCTH_BAD_INPUT;
    return ctx->operations->update(ctx->state, data, len);
}

CCTH_ERROR cc_digest_final(cc_digest_ctx *ctx, uint8_t *output, size_t output_len)
{
    if (ctx == NULL || ctx->operations == NULL || ctx->operations->final == NULL || output == NULL)
        return CCTH_NULL_PTR;

    int ret = ctx->operations->final(ctx->state, output, output_len);

    if (ret == CCTH_SUCCESS)
        return ctx->operations->init(ctx->state, ctx->algorithm);

    return ret;
}

CCTH_ERROR cc_digest_final_xof(cc_digest_ctx *ctx, uint8_t *output, size_t output_len, size_t len)
{
    if (ctx == NULL || ctx->operations == NULL || ctx->operations->final_xof == NULL || output == NULL)
        return CCTH_NULL_PTR;

    if (output_len < len)
        return CCTH_BAD_OUTPUT;

    int ret = ctx->operations->final_xof(ctx->state, output, output_len, len);

    if (ret == CCTH_SUCCESS)
        return ctx->operations->init(ctx->state, ctx->algorithm);

    return ret;
}

/*
 * Breaking change:
 * output and data parameters were swapped to fit more like the 'dest' 'src' schema
 */
CCTH_ERROR cc_hash(CC_DIGEST_ALG alg, uint8_t *output, size_t output_len,const uint8_t *data, size_t len,
                   size_t digest_bytes)
{
    bool is_xof = cc_digest_size(alg) == CCTH_SHAKE_DIGEST_SIZE;

    if (output == NULL)
        return CCTH_NULL_PTR;

    if ((data == NULL && len > 0) || (is_xof != (digest_bytes != 0)))
        return CCTH_BAD_INPUT;

    cc_digest_ctx *ctx = NULL;
    CCTH_ERROR ret;

    if ((ret = cc_new_digest_ctx(&ctx, alg)) != CCTH_SUCCESS)
        return ret;

    if ((ret = cc_digest_update(ctx, data, len)) == CCTH_SUCCESS)
        ret = is_xof ? cc_digest_final_xof(ctx, output, output_len, digest_bytes)
                     : cc_digest_final(ctx, output, output_len);
    cc_digest_free(ctx);
    return ret;
}

void cc_digest_free(cc_digest_ctx *ctx) { free(ctx); }

#define CCTH_ERROR_CASE(code) case code: return #code;

const char *ccth_error_name(int code)
{
    /*
     * DO NOT ADD DEFAULT HERE.
     * Better to use -Wswitch to catch incorrect error codes placed here
     */
    switch ((CCTH_ERROR)code) {
        CCTH_ERROR_CASE(CCTH_SUCCESS)
        CCTH_ERROR_CASE(CCTH_FAILED_ALLOCATION)
        CCTH_ERROR_CASE(CCTH_NULL_PTR)
        CCTH_ERROR_CASE(CCTH_BAD_INPUT)
        CCTH_ERROR_CASE(CCTH_BAD_OUTPUT)
        CCTH_ERROR_CASE(CCTH_BAD_ALGORITHM)
        CCTH_ERROR_CASE(CCTH_SHAKE_DIGEST_SIZE)
        CCTH_ERROR_CASE(CCTH_UNREACHABLE_CODE)
    }
    return "CCTH_UNKNOWN_ERROR";
}

CCTH_ERROR hmac_digest(CC_DIGEST_ALG alg, uint8_t *output, size_t output_len, uint8_t *data, size_t data_len, uint8_t *key, size_t key_len);
