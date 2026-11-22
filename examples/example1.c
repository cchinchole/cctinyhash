#include <stdio.h>
#include <ccth.h>

void print_arr(uint8_t *array, size_t length)
{
    for (size_t i = 0; i < length; ++i)
        printf("%02x", array[i]);
    printf("\n");
}

int main()
{
    uint8_t input[] = {'H', 'e', 'l', 'l', 'o',',',' ', 'W', 'o', 'r', 'l', 'd', '!'};
    uint8_t output[cc_digest_size(DIGEST_ALG_SHA512)];
    cc_digest_ctx *ctx;
    CCTH_ERROR ret;

    /* Returns CCTH_SUCCESS (0) on success and a negative CCTH_ERROR on failure. */
    if( (ret = cc_new_digest_ctx(&ctx, DIGEST_ALG_SHA512))==CCTH_SUCCESS &&
        (ret = cc_digest_update(ctx, input, sizeof(input)))==CCTH_SUCCESS &&
        (ret = cc_digest_final(ctx, output, sizeof(output)))==CCTH_SUCCESS)
    {
        print_arr(output, sizeof(output));
    }
    else
    {
        printf("Failed to perform sha512 hash: %s\n", ccth_error_name(ret));
    }

    cc_digest_free(ctx);

    uint8_t shake_output[256];
    if( (ret = cc_new_digest_ctx(&ctx, DIGEST_ALG_SHAKE128))==CCTH_SUCCESS &&
        (ret = cc_digest_update(ctx, input, sizeof(input)))==CCTH_SUCCESS &&
        (ret = cc_digest_final_xof(ctx, shake_output, sizeof(shake_output), 256))==CCTH_SUCCESS)
    {
        print_arr(shake_output, 256);
    }
    else
    {
        printf("Failed to perform shake hash: %s\n", ccth_error_name(ret));
    }
    cc_digest_free(ctx);


    return 0;
}
