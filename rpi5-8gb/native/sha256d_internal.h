#ifndef LOTTERYPI_SHA256D_INTERNAL_H
#define LOTTERYPI_SHA256D_INTERNAL_H

#include "sha256d.h"

#include <stdatomic.h>

#if defined(__ELF__)
#define SHA256D_HIDDEN __attribute__((visibility("hidden")))
#else
#define SHA256D_HIDDEN
#endif
#if defined(__GNUC__)
#define SHA256D_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define SHA256D_UNLIKELY(x) (x)
#endif
#define SHA256D_LANES 4
#define SHA256D_NEON_WIDE_LANES 4
#define SHA256D_NEON_HYBRID_LANES 13
#define SHA256D_NEON_HYBRID_BATCH_GROUPS 32
#define SHA256D_CRYPTO_CHUNK_NONCES 16384

enum {
    SHA256D_CRYPTO_VAR_DEFAULT = 0,
    SHA256D_CRYPTO_VAR_BASELINE = 1,
    SHA256D_CRYPTO_VAR_2WAY = 2,
    SHA256D_CRYPTO_VAR_3WAY = 3,
    SHA256D_CRYPTO_VAR_4WAY = 4,
    SHA256D_CRYPTO_VAR_2WAY_EARLY = 5,
    SHA256D_CRYPTO_VAR_3WAY_EARLY = 6,
    SHA256D_CRYPTO_VAR_4WAY_EARLY = 7,
    SHA256D_CRYPTO_VAR_3WAY_ASM = 8,
    SHA256D_CRYPTO_VAR_3WAY_ASM_R55 = 9,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S31 = 10,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S35 = 11,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S36 = 12,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S40 = 13,
    SHA256D_CRYPTO_VAR_3WAY_ASM_V2 = 14,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S31_V2 = 15,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V2 = 16,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V3 = 17,
    SHA256D_CRYPTO_VAR_3WAY_ASM_V4 = 18,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S31_V4 = 19,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V3X = 20,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V4 = 21,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S31_R3 = 22,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S35_R3 = 23,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S36_R3 = 24,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S40_R3 = 25,
    SHA256D_CRYPTO_VAR_3WAY_ASM_S44_R3 = 26,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S31_PP = 27,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S35_PP = 28,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP = 29,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP = 30,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP = 31,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP2 = 32,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP2 = 33,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP2 = 34,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP2 = 35,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP2 = 36,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP3 = 37,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP3 = 38,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP3 = 39,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP3 = 40,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S43_PP3 = 41,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP4 = 42,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP4 = 43,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP4 = 44,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S43_PP4 = 45,
    SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP4 = 46,
    SHA256D_CRYPTO_VAR_COUNT = 47
};

extern SHA256D_HIDDEN const uint32_t sha256d_round_constants[64];
extern SHA256D_HIDDEN const uint32_t sha256d_initial_state[8];

typedef void (*sha256d_compress_fn)(uint32_t state[8], const uint32_t block[16]);
typedef int (*sha256d_hit_cb)(void *user, uint32_t nonce, const uint8_t hash[32]);

static inline int sha256d_should_stop(const atomic_bool *stop_flag,
                                      const volatile int *abort_flag)
{
    if (atomic_load_explicit(stop_flag, memory_order_relaxed))
        return 1;
    if (abort_flag != NULL && *abort_flag != 0)
        return 1;
    return 0;
}

struct sha256d_midstate_ctx {
    _Alignas(64) uint32_t midstate[8];
    uint32_t state3[8];
    uint32_t r3_a_base;
    uint32_t r3_e_base;
    uint32_t r4_hk;
    uint32_t r5_hk;
    uint32_t r6_hk;
    uint32_t r4_bc_xor;
    uint32_t r4_bc_and;
    uint32_t r4_fg_xor;
    uint32_t w16;
    uint32_t w17;
    uint32_t w18_base;
    uint32_t w19_base;
    uint32_t w16_k16;
    uint32_t w17_k17;
    uint32_t w18_k18;
    uint32_t w19_k19;
    uint32_t w16_k23;
    uint32_t w17_k24;
    uint32_t w31_base;
    uint32_t w32_base;
    uint32_t w31_k31;
    uint32_t w32_k32;
#if defined(__aarch64__)
    _Alignas(16) uint32_t pi4_tables[64 + 33 * 4];
#endif
};

#define SHA256D_H0 UINT32_C(0x6a09e667)
#define SHA256D_H1 UINT32_C(0xbb67ae85)
#define SHA256D_H2 UINT32_C(0x3c6ef372)
#define SHA256D_H3 UINT32_C(0xa54ff53a)
#define SHA256D_H4 UINT32_C(0x510e527f)
#define SHA256D_H5 UINT32_C(0x9b05688c)
#define SHA256D_H6 UINT32_C(0x1f83d9ab)
#define SHA256D_H7 UINT32_C(0x5be0cd19)

#define SHA256D_SIGMA0_640        UINT32_C(0x00a00055)
#define SHA256D_SIGMA1_640        UINT32_C(0x01100000)
#define SHA256D_SIGMA0_0x80000000 UINT32_C(0x11002000)
#define SHA256D_SIGMA0_256        UINT32_C(0x00400022)
#define SHA256D_SIGMA1_256        UINT32_C(0x00a00000)

#define SHA256D_PASS2_R0_E_BASE   UINT32_C(0x98c7e2a2)
#define SHA256D_PASS2_R0_A_BASE   UINT32_C(0xfc08884d)
#define SHA256D_PASS2_R1_HK       UINT32_C(0x90bb1e3c)
#define SHA256D_PASS2_R2_HK       UINT32_C(0x50c6645b)
#define SHA256D_PASS2_R3_HK       UINT32_C(0x3ac42e24)
#define SHA256D_PASS2_R1_BC_XOR   UINT32_C(0xd16e48e2)
#define SHA256D_PASS2_R1_BC_AND   UINT32_C(0x2a01a605)
#define SHA256D_PASS2_R1_FG_XOR   UINT32_C(0xca0b3af3)
#define SHA256D_PASS2_K8_W8       UINT32_C(0x5807aa98)
#define SHA256D_PASS2_K15_W15     UINT32_C(0xc19bf274)
#define SHA256D_PASS2_K60_H7      UINT32_C(0xec9fcd13)

#if defined(__aarch64__)
struct sha256d_crypto_prep {
    _Alignas(64) uint32_t abcd4_base[4];
    _Alignas(16) uint32_t efgh4_base[4];
    _Alignas(16) uint32_t w16_19_base[4];
    _Alignas(16) uint32_t p1_su0_w3[4];
    _Alignas(16) uint32_t midstate_abcd[4];
    _Alignas(16) uint32_t midstate_efgh[4];
    uint32_t r3_a_base;
    uint32_t r3_e_base;
    uint32_t w18_base;
    uint32_t w19_base;
    uint32_t w32_base;
    uint32_t _pad[3];
    _Alignas(16) uint32_t midstate_abcd_k0[4];
    uint32_t _pad2[12];
};

SHA256D_HIDDEN unsigned sha256d_c3_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                     uint32_t nonce, uint32_t stride,
                                                     uint32_t groups, uint32_t target_top,
                                                     uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_r55_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                     uint32_t nonce, uint32_t stride,
                                                     uint32_t groups, uint32_t target_top,
                                                     uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s31_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s35_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s36_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s40_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_v2_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s31_v2_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                            uint32_t nonce, uint32_t stride,
                                                            uint32_t groups, uint32_t target_top,
                                                            uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s35_v2_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                            uint32_t nonce, uint32_t stride,
                                                            uint32_t groups, uint32_t target_top,
                                                            uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s35_v3_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                            uint32_t nonce, uint32_t stride,
                                                            uint32_t groups, uint32_t target_top,
                                                            uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_v4_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s31_v4_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                            uint32_t nonce, uint32_t stride,
                                                            uint32_t groups, uint32_t target_top,
                                                            uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s35_v3x_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                             uint32_t nonce, uint32_t stride,
                                                             uint32_t groups, uint32_t target_top,
                                                             uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s35_v4_r60_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                            uint32_t nonce, uint32_t stride,
                                                            uint32_t groups, uint32_t target_top,
                                                            uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s31_r3_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s35_r3_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s36_r3_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s40_r3_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c3_s44_r3_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s31_pp_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s35_pp_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s36_pp_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s40_pp_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s44_pp_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                        uint32_t nonce, uint32_t stride,
                                                        uint32_t groups, uint32_t target_top,
                                                        uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s36_pp2_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s40_pp2_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s41_pp2_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s42_pp2_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s44_pp2_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s36_pp3_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s40_pp3_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s41_pp3_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s42_pp3_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s43_pp3_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s40_pp4_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s41_pp4_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s42_pp4_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s43_pp4_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN unsigned sha256d_c4_s44_pp4_chunk_aarch64(const struct sha256d_crypto_prep *prep,
                                                         uint32_t nonce, uint32_t stride,
                                                         uint32_t groups, uint32_t target_top,
                                                         uint32_t *groups_done);
SHA256D_HIDDEN void sha256d_compress_neon(uint32_t state[8],
                                          const uint32_t block[16]);
SHA256D_HIDDEN void sha256d_compress_crypto(uint32_t state[8],
                                            const uint32_t block[16]);
SHA256D_HIDDEN void sha256d_compress_midstate_crypto(const struct sha256d_midstate_ctx *ctx,
                                                     uint32_t w3_word,
                                                     uint32_t out[8]);
SHA256D_HIDDEN unsigned sha256d_nonces2_crypto(const struct sha256d_midstate_ctx *ctx,
                                               uint32_t nonce, uint32_t stride,
                                               uint32_t target_top, uint8_t hashes[2][32]);
SHA256D_HIDDEN uint64_t sha256d_scan_crypto(const struct sha256d_midstate_ctx *ctx,
                                            uint32_t nonce, uint32_t count,
                                            uint32_t stride,
                                            const uint8_t target[32],
                                            const atomic_bool *stop_flag,
                                            const volatile int *abort_flag,
                                            sha256d_hit_cb on_hit,
                                            void *hit_user,
                                            int variant);
SHA256D_HIDDEN uint32_t sha256d_n4_chunk_aarch64(const struct sha256d_midstate_ctx *ctx,
                                                 uint32_t nonce_start, uint32_t stride,
                                                 uint32_t groups, uint32_t target_top,
                                                 uint32_t *groups_done);
SHA256D_HIDDEN uint32_t sha256d_h13_chunk_aarch64(const struct sha256d_midstate_ctx *ctx,
                                                  uint32_t nonce_start, uint32_t stride,
                                                  uint32_t groups, uint32_t target_top,
                                                  uint32_t *groups_done);
SHA256D_HIDDEN uint64_t sha256d_scan_neon(const struct sha256d_midstate_ctx *ctx,
                                          uint32_t nonce, uint32_t count,
                                          uint32_t stride,
                                          const uint8_t target[32],
                                          const atomic_bool *stop_flag,
                                          const volatile int *abort_flag,
                                          sha256d_hit_cb on_hit,
                                          void *hit_user,
                                          int *stopped_on_hit);
SHA256D_HIDDEN uint64_t sha256d_scan_neon_hybrid(const struct sha256d_midstate_ctx *ctx,
                                                 uint32_t nonce, uint32_t count,
                                                 uint32_t stride,
                                                 const uint8_t target[32],
                                                 const atomic_bool *stop_flag,
                                                 const volatile int *abort_flag,
                                                 sha256d_hit_cb on_hit,
                                                 void *hit_user,
                                                 int *stopped_on_hit);
#endif

static inline uint32_t sha256d_rotr(uint32_t value, unsigned bits)
{
    return (value >> bits) | (value << (32 - bits));
}

static inline uint32_t sha256d_sigma0(uint32_t x)
{
    return sha256d_rotr(x, 7) ^ sha256d_rotr(x, 18) ^ (x >> 3);
}

static inline uint32_t sha256d_sigma1(uint32_t x)
{
    return sha256d_rotr(x, 17) ^ sha256d_rotr(x, 19) ^ (x >> 10);
}

static inline uint32_t sha256d_load_be(const uint8_t bytes[4])
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | bytes[3];
}

static inline void sha256d_store_be(uint8_t bytes[4], uint32_t word)
{
    bytes[0] = (uint8_t)(word >> 24);
    bytes[1] = (uint8_t)(word >> 16);
    bytes[2] = (uint8_t)(word >> 8);
    bytes[3] = (uint8_t)word;
}

static inline uint32_t sha256d_swap_word(uint32_t word)
{
    return (word >> 24) | ((word >> 8) & UINT32_C(0x0000ff00)) |
           ((word << 8) & UINT32_C(0x00ff0000)) | (word << 24);
}

#endif
