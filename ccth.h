#ifndef CCTH_H
#define CCTH_H

#include <inttypes.h>
#include <limits.h>
#include <stddef.h>

/* Functions are labeled with CCTH versus CC to avoid collision within my libraries */

typedef struct cc_digest_ctx cc_digest_ctx;

typedef enum CCTH_ERROR
{
    CCTH_SUCCESS = 0,
    CCTH_FAILED_ALLOCATION = -1,
    CCTH_NULL_PTR = -2,
    CCTH_BAD_INPUT = -3,
    CCTH_BAD_OUTPUT = -4,
    CCTH_BAD_ALGORITHM = -5,
    CCTH_SHAKE_DIGEST_SIZE = -99,
    CCTH_UNREACHABLE_CODE = INT_MAX * -1
} CCTH_ERROR;

typedef enum CC_DIGEST_ALG
{
    DIGEST_ALG_SHA1,
    DIGEST_ALG_SHA224,
    DIGEST_ALG_SHA256,
    DIGEST_ALG_SHA384,
    DIGEST_ALG_SHA512_224,
    DIGEST_ALG_SHA512_256,
    DIGEST_ALG_SHA512,
    DIGEST_ALG_SHA3_224,
    DIGEST_ALG_SHA3_256,
    DIGEST_ALG_SHA3_384,
    DIGEST_ALG_SHA3_512,
    DIGEST_ALG_SHAKE128,
    DIGEST_ALG_SHAKE256,
} CC_DIGEST_ALG;

typedef struct cc_digest_ops
{
    size_t state_size;
    int (*init)(void *state, CC_DIGEST_ALG alg);
    int (*update)(void *state, const uint8_t *data, size_t len);
    int (*final)(void *state, uint8_t *output, size_t output_len);
    int (*final_xof)(void *state, uint8_t *output, size_t output_len, size_t len);
} cc_digest_ops;

/*
 * @param: digest_alg
 * @notes: This is only to be used with the supplied digest algorithms. Will not work with a custom one.
 * Returns the size a digest should be. When passing an XOF function, will return CCTH_SHAKE_DIGEST_SIZE. Invalid
 * algorithm aborts.
 */
int cc_digest_size(CC_DIGEST_ALG alg);

/*
 * Create a new context
 * @param: ctx -> Receives the new context on success, set to NULL on failure. Free with cc_digest_free.
 * @param: digest_alg
 */
CCTH_ERROR cc_new_digest_ctx(cc_digest_ctx **ctx, CC_DIGEST_ALG alg);

/*
 * Updates the context with the data supplied
 * @param: digest_ctx -> Context from cc_new_digest_ctx
 * @param: data -> input buffer, cannot be NULL with length != 0
 * @param: len -> size of the input buffer (in bytes)
 */
CCTH_ERROR cc_digest_update(cc_digest_ctx *ctx, const uint8_t *data, size_t len);

/*
 * Finalizes the digest and outputs the hash.
 * @param: digest_ctx -> Context from cc_new_digest_ctx; Should be updated by cc_digest_update first.
 * @param: output -> output hash in size of cc_digest_size(alg), must be allocated first.
 * @param: output_len -> size of the output buffer
 * @notes: For use with non XOF hashes.
 */
CCTH_ERROR cc_digest_final(cc_digest_ctx *ctx, uint8_t *output, size_t output_len);

/*
 * Finalizes the digest and outputs the hash for an XOF function.
 * @param: digest_ctx -> Context from cc_new_digest_ctx; Should be updated by cc_digest_update first.
 * @param: output -> output hash in size of len, must be allocated first.
 * @param: output_len -> size of the output buffer
 * @param: len -> size of the hash (in bytes) to output must be > 0
 * @notes: For use with XOF hashes.
 */
CCTH_ERROR cc_digest_final_xof(cc_digest_ctx *ctx, uint8_t *output, size_t output_len, size_t len);

/*
 * One-shot hashing function
 * @param: digest_alg
 * @param: data -> input buffer, cannot be NULL with length != 0
 * @param: len -> size of the input buffer (in bytes)
 * @param: output -> Pointer to the output array.
 * @param: output_len -> size of the output buffer
 * @param: digest_bytes -> Digest size for XOF functions (in bytes). Must be set to 0 if you are using a non XOF
 * function.
 */
CCTH_ERROR cc_hash(CC_DIGEST_ALG alg, uint8_t *output, size_t output_len, const uint8_t *data, size_t len,
                   size_t digest_bytes);

/*
 * Frees the context
 * @param: digest_ctx-> Context from cc_new_digest_ctx
 */
void cc_digest_free(cc_digest_ctx *ctx);

/*
 * @param: code -> value returned by any library function
 * @notes: The string is static and must not be freed.
 * @notes: Unknown codes return "CCTH_UNKNOWN_ERROR".
 * Returns the name of a return code as a string
 */
const char *ccth_error_name(int code);

/*
 * HMAC digest (FIPS 198-1)
 * @param: alg -> any non XOF digest algorithm
 * @param: output -> receives the MAC, cc_digest_size(alg) bytes
 * @param: output_len -> size of the output buffer, must be >= cc_digest_size(alg)
 * @param: data -> message, cannot be NULL with data_len != 0
 * @param: data_len -> size of the message (in bytes)
 * @param: key -> key, cannot be NULL with key_len != 0
 * @param: key_len -> size of the key (in bytes)
 */
CCTH_ERROR hmac_digest(CC_DIGEST_ALG alg, uint8_t *output, size_t output_len, const uint8_t *data, size_t data_len,
                       const uint8_t *key, size_t key_len);
#endif
