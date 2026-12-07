#ifndef LOTTERYPI_SHA256D_INTERNAL_H
#define LOTTERYPI_SHA256D_INTERNAL_H

#include "sha256d.h"

#include <stdatomic.h>

#if defined(__ELF__)
#define SHA256D_HIDDEN __attribute__((visibility("hidden")))
#else
#define SHA256D_HIDDEN
#endif
#define SHA256D_LANES 4
#define SHA256D_NEON_WIDE_LANES 8
#define SHA256D_NEON_HYBRID_LANES 9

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
    uint32_t midstate[8];
    uint32_t state3[8];
    uint32_t r3_a_base;
    uint32_t r3_e_base;
    uint32_t w16;
    uint32_t w17;
    uint32_t w18_base;
    uint32_t w19_base;
    uint32_t w16_k16;
    uint32_t w17_k17;
    uint32_t w31_base;
    uint32_t w32_base;
};

#if defined(__aarch64__)
SHA256D_HIDDEN void sha256d_compress_neon(uint32_t state[8],
                                          const uint32_t block[16]);
SHA256D_HIDDEN void sha256d_compress_crypto(uint32_t state[8],
                                            const uint32_t block[16]);
SHA256D_HIDDEN void sha256d_compress_midstate_crypto(const struct sha256d_midstate_ctx *ctx,
                                                     uint32_t w3_word,
                                                     uint32_t out[8]);
SHA256D_HIDDEN void sha256d_nonces2_crypto(const struct sha256d_midstate_ctx *ctx,
                                           uint32_t nonce, uint32_t stride,
                                           uint8_t hashes[2][32]);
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
