#ifndef LOTTERYPI_SHA256D_INTERNAL_H
#define LOTTERYPI_SHA256D_INTERNAL_H

#include "sha256d.h"

#if defined(__ELF__)
#define SHA256D_HIDDEN __attribute__((visibility("hidden")))
#else
#define SHA256D_HIDDEN
#endif
#define SHA256D_LANES 4

extern SHA256D_HIDDEN const uint32_t sha256d_round_constants[64];
extern SHA256D_HIDDEN const uint32_t sha256d_initial_state[8];

typedef void (*sha256d_compress_fn)(uint32_t state[8], const uint32_t block[16]);

#if defined(__aarch64__)
SHA256D_HIDDEN void sha256d_compress_neon(uint32_t state[8],
                                          const uint32_t block[16]);
SHA256D_HIDDEN void sha256d_compress_crypto(uint32_t state[8],
                                            const uint32_t block[16]);
SHA256D_HIDDEN void sha256d_nonces_neon(const uint32_t midstate[8],
                                        const uint32_t block[16],
                                        uint32_t nonce, uint32_t stride,
                                        uint8_t hashes[SHA256D_LANES][32]);
#endif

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
