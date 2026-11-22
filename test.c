/*
 * Bounds, input and robustness tests for the ccth public API, ran through cc_hash.
 * Algorithm correctness is covered by NIST's ACVP vectors (not in the repo), these only check for general issues.
 * Expected digests were computed with Python's hashlib.
 */

#include "ccth.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/*
 * Every test writes into main_output_buffer. It is filled with the canary byte before each call so bytes are confirmed
 * to be written by the library and do not exceed their digest length (or no bytes for an error).
 *
 * All tests will read from the input_buffer_patterned. This is filled with bytes 00..ff to check for boundary edges
 * on reading.
 */
#define OUT_BUF_SIZE 512
#define CANARY_BYTE 0xaa
#define TSTRING(s) .input = (const uint8_t *)(s), .input_len = sizeof(s) - 1

typedef struct test_case
{
    const char *name;
    CC_DIGEST_ALG alg;
    CCTH_ERROR expect;
    const uint8_t *input;
    size_t input_len;
    bool null_output;
    size_t output_len;
    size_t digest_bytes;
    const char *md;
    const char *skip;
} test_case;

static uint8_t main_input_buffer_patterned[256];
static uint8_t main_output_buffer[OUT_BUF_SIZE];

#define SHAKE128_ABC                                                                                                   \
    "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc844c50af32acd3f2cdd066568706f509b"                 \
    "c1bdde58295dae3f891a9a0fca5783789a41f8611214ce612394df286a62d1a2252aa94db9c538956c717dc2bed4f232"                 \
    "a0294c857c730aa16067ac1062f1201fb0d377cfb9cde4c63599b27f3462bba4a0ed296c801f9ff7f57302bb3076ee14"                 \
    "5f97a32ae68e76ab66c48d51675bd49acc29082f5647584e6a"
#define SHAKE256_ABC                                                                                                   \
    "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa"                 \
    "9f8726e462a12a4feb06bd8801e751e41385141204f329979fd3047a13c5657724ada64d2470157b3cdc288620944d78"                 \
    "dbcddbd912993f0913f164fb2ce95131a2d09a3e6d51cbfc622720d7a75c6334e8a2d7ec71a7cc29cf0ea610eeff1a58"                 \
    "8290a53000faa79932becec0bd3cd0b33a7e5d397fed1ada9442b99903f4dcfd8559ed3950faf40fe6f3b5d710ed3b67"                 \
    "7513771af6bfe11934817e8762d9896ba579d88d84ba7aa3cdc7055f6796f195bd9ae788f2f5bb96100d6bbaff7fbc6e"                 \
    "ea24d4449a2477d172a5507dcc931412fc346b1bb39b878330e026b12ddf384af3334560ea1d363966caa7d8ddcbec7d"                 \
    "a52b42215c11d5f8ee57f341e399343ce63a752fc5edec99124a0eb314403e5f358b8b83d05be2d2970099284b00dcc3"                 \
    "3d7c753d1f752ab743325bc53d91aa671e50f9c3f93abf6e9662f90145c61954f2abbd26edad1553ea3a626f359e8f79"                 \
    "ade16384e151755c47e822fc74c5d7100fd31f667564c6debc7d20d99e109f22abcbb8c86c0c1146333903422252a5d3"                 \
    "4a896770b6cb99a1f33935bf87a8e47b0549dc2539de9e6a9d1e596111b660cb6b3e0040b4d4916f886dd0b6f1a70284"                 \
    "9440b99d6088e20203aebafa8e9dffa94ed35ef1"

static const test_case TEST_CASES[] = {
    {.name = "SHA-1 \"abc\"",
     .alg = DIGEST_ALG_SHA1,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 20,
     .md = "a9993e364706816aba3e25717850c26c9cd0d89d"},
    {.name = "SHA2-224 \"abc\"",
     .alg = DIGEST_ALG_SHA224,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 28,
     .md = "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"},
    {.name = "SHA2-256 \"abc\"",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 32,
     .md = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
    {.name = "SHA2-384 \"abc\"",
     .alg = DIGEST_ALG_SHA384,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 48,
     .md = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"},
    {.name = "SHA2-512/224 \"abc\"",
     .alg = DIGEST_ALG_SHA512_224,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 28,
     .md = "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"},
    {.name = "SHA2-512/256 \"abc\"",
     .alg = DIGEST_ALG_SHA512_256,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 32,
     .md = "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"},
    {.name = "SHA2-512 \"abc\"",
     .alg = DIGEST_ALG_SHA512,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 64,
     .md = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd"
           "454d4423643ce80e2a9ac94fa54ca49f"},
    {.name = "SHA3-224 \"abc\"",
     .alg = DIGEST_ALG_SHA3_224,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 28,
     .md = "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"},
    {.name = "SHA3-256 \"abc\"",
     .alg = DIGEST_ALG_SHA3_256,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 32,
     .md = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"},
    {.name = "SHA3-384 \"abc\"",
     .alg = DIGEST_ALG_SHA3_384,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 48,
     .md = "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"},
    {.name = "SHA3-512 \"abc\"",
     .alg = DIGEST_ALG_SHA3_512,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 64,
     .md = "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e39340"
           "57340b4cf408d5a56592f8274eec53f0"},
    {.name = "SHAKE-128 \"abc\", 32-byte output",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 32,
     .digest_bytes = 32,
     .md = SHAKE128_ABC},
    {.name = "SHAKE-256 \"abc\", 64-byte output",
     .alg = DIGEST_ALG_SHAKE256,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 64,
     .digest_bytes = 64,
     .md = SHAKE256_ABC},
    {.name = "SHA-1 empty message, NULL input pointer",
     .alg = DIGEST_ALG_SHA1,
     .expect = CCTH_SUCCESS,
     .output_len = 20,
     .md = "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
    {.name = "SHA2-256 empty message, NULL input pointer",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_SUCCESS,
     .output_len = 32,
     .md = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {.name = "SHA2-512 empty message, NULL input pointer",
     .alg = DIGEST_ALG_SHA512,
     .expect = CCTH_SUCCESS,
     .output_len = 64,
     .md = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f"
           "63b931bd47417a81a538327af927da3e"},
    {.name = "SHA3-256 empty message, NULL input pointer",
     .alg = DIGEST_ALG_SHA3_256,
     .expect = CCTH_SUCCESS,
     .output_len = 32,
     .md = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"},
    {.name = "SHAKE-128 empty message, NULL input pointer",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_SUCCESS,
     .output_len = 32,
     .digest_bytes = 32,
     .md = "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"},
    {.name = "SHAKE-256 empty message, NULL input pointer",
     .alg = DIGEST_ALG_SHAKE256,
     .expect = CCTH_SUCCESS,
     .output_len = 64,
     .digest_bytes = 64,
     .md = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6"
           "fc821c49479ab48640292eacb3b7c4be"},
    {.name = "SHA2-256 empty message, non-NULL input pointer",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_SUCCESS,
     TSTRING(""),
     .output_len = 32,
     .md = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {.name = "SHA-1 55-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA1,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 55,
     .output_len = 20,
     .md = "8ae2d46729cfe68ff927af5eec9c7d1b66d65ac2"},
    {.name = "SHA-1 56-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA1,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 56,
     .output_len = 20,
     .md = "636e2ec698dac903498e648bd2f3af641d3c88cb"},
    {.name = "SHA-1 63-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA1,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 63,
     .output_len = 20,
     .md = "6d942da0c4392b123528f2905c713a3ce28364bd"},
    {.name = "SHA-1 64-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA1,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 64,
     .output_len = 20,
     .md = "c6138d514ffa2135bfce0ed0b8fac65669917ec7"},
    {.name = "SHA-1 65-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA1,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 65,
     .output_len = 20,
     .md = "69bd728ad6e13cd76ff19751fde427b00e395746"},
    {.name = "SHA2-256 55-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 55,
     .output_len = 32,
     .md = "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59"},
    {.name = "SHA2-256 56-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 56,
     .output_len = 32,
     .md = "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562"},
    {.name = "SHA2-256 63-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 63,
     .output_len = 32,
     .md = "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488"},
    {.name = "SHA2-256 64-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 64,
     .output_len = 32,
     .md = "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108"},
    {.name = "SHA2-256 65-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 65,
     .output_len = 32,
     .md = "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781"},
    {.name = "SHA2-512 111-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA512,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 111,
     .output_len = 64,
     .md = "a1a111449b198d9b1f538bad7f3fc1022b3a5b1a5e90a0bc860de8512746cbc31599e6c834de3a3235327af0b51ff57b"
           "f7acf1974a73014d9c3953812edc7c8d"},
    {.name = "SHA2-512 112-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA512,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 112,
     .output_len = 64,
     .md = "c5fbd731d19d2ae1180f001be72c2c1aaba1d7b094b3748880e24593b8e117a750e11c1bd867cc2f96dace8c8b74abd2"
           "d5c4f236be444e77d30d1916174070b9"},
    {.name = "SHA2-512 127-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA512,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 127,
     .output_len = 64,
     .md = "eab89674feaa34e27aebeeff3c0a4d70070bb872d5e9f186cf1dbbdee517b6e35724d629ff025a5b07185e911ada7e3c"
           "8acf830aa0e4f71777bd2d44f504f7f0"},
    {.name = "SHA2-512 128-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA512,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 128,
     .output_len = 64,
     .md = "1dffd5e3adb71d45d2245939665521ae001a317a03720a45732ba1900ca3b8351fc5c9b4ca513eba6f80bc7b1d1fdad4"
           "abd13491cb824d61b08d8c0e1561b3f7"},
    {.name = "SHA2-512 129-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA512,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 129,
     .output_len = 64,
     .md = "1d9da57fbbdab09afb3506ab2d223d06109d65c1c8ad197f50138f714bc4c3f2fe5787922639c680acad1c651f955990"
           "425954ce2cba0c5cc83f2667d878eb0f"},
    {.name = "SHA3-256 135-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA3_256,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 135,
     .output_len = 32,
     .md = "fded8fd9d6551c601eeb3b7c6bc5e5cfd8aad1d015b7e9aaa9c9b9475231d5e2"},
    {.name = "SHA3-256 136-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA3_256,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 136,
     .output_len = 32,
     .md = "cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5"},
    {.name = "SHA3-256 137-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA3_256,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 137,
     .output_len = 32,
     .md = "ce9d7dc90913ee5d92745019479a5352c6d6279bef18ed07dc0a83ee8084daca"},
    {.name = "SHA3-512 71-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA3_512,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 71,
     .output_len = 64,
     .md = "3ccc850d53a1287af7b4560b2ef0d43eb5d9a80d62a0e9cf1dbc040135921104d4395168e90bfc871773ebb34bca1bd6"
           "7056e1cc7dc7a48ff7c3167d389f117c"},
    {.name = "SHA3-512 72-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA3_512,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 72,
     .output_len = 64,
     .md = "5d63f2bbe971a983ac6847480106e4e1264ee3a0befd79954914e1d86e795b2e18238f12fc5e46cb9cc78efdec610a93"
           "647cc04e1c23d8caaa6a58c21dd26c07"},
    {.name = "SHA3-512 73-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHA3_512,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 73,
     .output_len = 64,
     .md = "921d9b7b2b0f3066a1646dbb058c979cb3925dec0f8c269faaa7f9648e73465ae55ec527257d5d5e1cfdbf5d6799bea1"
           "004b6186f5108c74e3b92fe924166558"},
    {.name = "SHAKE-128 167-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 167,
     .output_len = 32,
     .digest_bytes = 32,
     .md = "1e552791cc4e93a0d4a8dc47ae49228c2faa869e40e628f6ace477aec3f1ca7a"},
    {.name = "SHAKE-128 168-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 168,
     .output_len = 32,
     .digest_bytes = 32,
     .md = "f15277eb61c4908d44a2853f3cde071ae2ed7a23461fbe162a1a98cf6875059c"},
    {.name = "SHAKE-128 169-byte message (block/padding boundary)",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_SUCCESS,
     .input = main_input_buffer_patterned,
     .input_len = 169,
     .output_len = 32,
     .digest_bytes = 32,
     .md = "015be3338c986d9846affa0f94b4afc2a76bc289c709e1a596ec9eccf090a773"},
    {.name = "SHA2-256 output buffer larger than the digest: only 32 bytes may be written",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 64,
     .md = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
    {.name = "SHA-1 output buffer one byte too small",
     .alg = DIGEST_ALG_SHA1,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 19},
    {.name = "SHA2-224 output buffer one byte too small",
     .alg = DIGEST_ALG_SHA224,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 27},
    {.name = "SHA2-256 output buffer one byte too small",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 31},
    {.name = "SHA2-384 output buffer one byte too small",
     .alg = DIGEST_ALG_SHA384,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 47},
    {.name = "SHA2-512/224 output buffer one byte too small",
     .alg = DIGEST_ALG_SHA512_224,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 27},
    {.name = "SHA2-512 output buffer one byte too small",
     .alg = DIGEST_ALG_SHA512,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 63},
    {.name = "SHA3-224 output buffer one byte too small",
     .alg = DIGEST_ALG_SHA3_224,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 27},
    {.name = "SHA3-512 output buffer one byte too small",
     .alg = DIGEST_ALG_SHA3_512,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 63},
    {.name = "SHA2-256 zero-length output buffer",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 0},
    {.name = "SHA3-256 zero-length output buffer",
     .alg = DIGEST_ALG_SHA3_256,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 0},
    {.name = "SHA2-256 NULL output",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_NULL_PTR,
     TSTRING("abc"),
     .null_output = true,
     .output_len = 32},
    {.name = "SHA3-256 NULL output",
     .alg = DIGEST_ALG_SHA3_256,
     .expect = CCTH_NULL_PTR,
     TSTRING("abc"),
     .null_output = true,
     .output_len = 32},
    {.name = "SHAKE-128 NULL output",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_NULL_PTR,
     TSTRING("abc"),
     .null_output = true,
     .output_len = 32,
     .digest_bytes = 32},
    {.name = "SHA2-256 NULL input with non-zero length",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_BAD_INPUT,
     .input_len = 3,
     .output_len = 32},
    {.name = "SHA3-256 NULL input with non-zero length",
     .alg = DIGEST_ALG_SHA3_256,
     .expect = CCTH_BAD_INPUT,
     .input_len = 3,
     .output_len = 32},
    {.name = "SHAKE-256 NULL input with non-zero length",
     .alg = DIGEST_ALG_SHAKE256,
     .expect = CCTH_BAD_INPUT,
     .input_len = 3,
     .output_len = 64,
     .digest_bytes = 64},
    {.name = "SHA2-256 with digestBytes != 0",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_BAD_INPUT,
     TSTRING("abc"),
     .output_len = 32,
     .digest_bytes = 32},
    {.name = "SHA3-256 with digestBytes != 0",
     .alg = DIGEST_ALG_SHA3_256,
     .expect = CCTH_BAD_INPUT,
     TSTRING("abc"),
     .output_len = 32,
     .digest_bytes = 32},
    {.name = "SHAKE-128 with digestBytes == 0",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_BAD_INPUT,
     TSTRING("abc"),
     .output_len = 32},
    {.name = "SHAKE-256 with digestBytes == 0",
     .alg = DIGEST_ALG_SHAKE256,
     .expect = CCTH_BAD_INPUT,
     TSTRING("abc"),
     .output_len = 64},
    {.name = "SHAKE-128 smallest output (1 byte)",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 1,
     .digest_bytes = 1,
     .md = SHAKE128_ABC},
    {.name = "SHAKE-128 output exactly one rate (168 bytes)",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 168,
     .digest_bytes = 168,
     .md = SHAKE128_ABC},
    {.name = "SHAKE-128 output one byte past the rate (169 bytes)",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 169,
     .digest_bytes = 169,
     .md = SHAKE128_ABC},
    {.name = "SHAKE-256 long output across several squeezes (500 bytes)",
     .alg = DIGEST_ALG_SHAKE256,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 500,
     .digest_bytes = 500,
     .md = SHAKE256_ABC},
    {.name = "SHAKE-128 output buffer larger than digestBytes: only 32 bytes may be written",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_SUCCESS,
     TSTRING("abc"),
     .output_len = 64,
     .digest_bytes = 32,
     .md = SHAKE128_ABC},
    {.name = "SHAKE-128 output buffer one byte smaller than digestBytes",
     .alg = DIGEST_ALG_SHAKE128,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 31,
     .digest_bytes = 32},
    {.name = "SHAKE-256 digestBytes = SIZE_MAX with a small buffer",
     .alg = DIGEST_ALG_SHAKE256,
     .expect = CCTH_BAD_OUTPUT,
     TSTRING("abc"),
     .output_len = 64,
     .digest_bytes = SIZE_MAX},
    {.name = "SHA-1 length of 2^61 bytes (2^64 bits) exceeds the limit",
     .alg = DIGEST_ALG_SHA1,
     .expect = CCTH_BAD_INPUT,
     .input = (const uint8_t *)"abc",
     .input_len = (size_t)1 << 61,
     .output_len = 20},
    {.name = "SHA2-256 length of SIZE_MAX bytes exceeds the limit",
     .alg = DIGEST_ALG_SHA256,
     .expect = CCTH_BAD_INPUT,
     .input = (const uint8_t *)"abc",
     .input_len = SIZE_MAX,
     .output_len = 32},
    {.name = "Invalid algorithm value is rejected",
     .alg = (CC_DIGEST_ALG)99,
     .expect = CCTH_BAD_ALGORITHM,
     TSTRING("abc"),
     .output_len = 64},
};

static bool run_test(const test_case *test)
{
    memset(main_output_buffer, CANARY_BYTE, sizeof(main_output_buffer));

    int ret = cc_hash(test->alg, test->input, test->input_len, test->null_output ? NULL : main_output_buffer,
                      test->output_len, test->digest_bytes);
    if (ret != (int)test->expect) {
        printf("[FAIL] %s: returned %s (%d), expected %s\n", test->name, ccth_error_name(ret), ret,
               ccth_error_name(test->expect));
        return false;
    }

    /* On success the digest must match, nothing past it may be written and nothing at all on an error */
    size_t written = 0;
    if (test->expect == CCTH_SUCCESS) {
        written = test->digest_bytes ? test->digest_bytes : strlen(test->md) / 2;

        char hex[2 * OUT_BUF_SIZE + 1];
        for (size_t i = 0; i < written; i++)
            snprintf(hex + 2 * i, 3, "%02x", main_output_buffer[i]);

        if (strlen(test->md) < 2 * written || strncmp(hex, test->md, 2 * written) != 0) {
            printf("[FAIL] %s: wrong output\n  got:      %s\n  expected: %.*s\n", test->name, hex, (int)(2 * written),
                   test->md);
            return false;
        }
    }

    for (size_t i = written; i < OUT_BUF_SIZE; i++) {
        if (main_output_buffer[i] != CANARY_BYTE) {
            printf("[FAIL] %s: byte %zu was written outside the expected output\n", test->name, i);
            return false;
        }
    }
    return true;
}

int main(void)
{
    for (size_t i = 0; i < sizeof(main_input_buffer_patterned); i++)
        main_input_buffer_patterned[i] = (uint8_t)i;

    size_t count = sizeof(TEST_CASES) / sizeof(TEST_CASES[0]);
    size_t failed = 0;
    size_t skipped = 0;

    for (size_t i = 0; i < count; i++) {
        if (TEST_CASES[i].skip != NULL) {
            printf("[SKIP] %s: %s\n", TEST_CASES[i].name, TEST_CASES[i].skip);
            skipped++;
        } else if (!run_test(&TEST_CASES[i])) {
            failed++;
        }
    }

    printf("%zu/%zu passed", count - skipped - failed, count - skipped);
    if (skipped)
        printf(", %zu skipped", skipped);
    printf("\n");

    return failed ? -1 : 0;
}
