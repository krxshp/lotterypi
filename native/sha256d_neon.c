#include "sha256d_internal.h"

#include <arm_neon.h>
#include <string.h>

/*
 * Optimized ARMv8 NEON SHA-256d for Raspberry Pi 4 (BCM2711 / Cortex-A72).
 *
 * Processes 8 nonces per iteration (2x4-lane interleaved) to hide the 18-cycle
 * round latency on Cortex-A72 and saturate both ASIMD pipelines, with a 4-lane
 * fallback for 4..7 leftover nonces. Exploits first-block midstate reuse,
 * sparse message schedules for fixed padding words in both passes, precomputed
 * pass-2 round 0, and round-60 early target-top rejection.
 */

static const uint32_t neon_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define NEON_H0 UINT32_C(0x6a09e667)
#define NEON_H1 UINT32_C(0xbb67ae85)
#define NEON_H2 UINT32_C(0x3c6ef372)
#define NEON_H3 UINT32_C(0xa54ff53a)
#define NEON_H4 UINT32_C(0x510e527f)
#define NEON_H5 UINT32_C(0x9b05688c)
#define NEON_H6 UINT32_C(0x1f83d9ab)
#define NEON_H7 UINT32_C(0x5be0cd19)

#define NEON_SIGMA0_640        UINT32_C(0x00a00055)
#define NEON_SIGMA0_0x80000000 UINT32_C(0x11002000)
#define NEON_SIGMA0_256        UINT32_C(0x00400022)
#define NEON_SIGMA1_256        UINT32_C(0x00a00000)
#define NEON_PASS2_R0_E_BASE   UINT32_C(0x98c7e2a2)
#define NEON_PASS2_R0_A_BASE   UINT32_C(0xfc08884d)

/* Each lane holds the same word position in a different message. */
#define ROR(x, n) vsriq_n_u32(vshlq_n_u32((x), 32 - (n)), (x), (n))

static inline uint32x4_t neon_sigma0(uint32x4_t x)
{
    return veorq_u32(veorq_u32(ROR(x, 7), ROR(x, 18)), vshrq_n_u32(x, 3));
}

static inline uint32x4_t neon_sigma1(uint32x4_t x)
{
    return veorq_u32(veorq_u32(ROR(x, 17), ROR(x, 19)), vshrq_n_u32(x, 10));
}

static inline uint32x4_t neon_sum0(uint32x4_t x)
{
    return veorq_u32(veorq_u32(ROR(x, 2), ROR(x, 13)), ROR(x, 22));
}

static inline uint32x4_t neon_sum1(uint32x4_t x)
{
    return veorq_u32(veorq_u32(ROR(x, 6), ROR(x, 11)), ROR(x, 25));
}

static inline uint32x4_t neon_w_next(uint32x4_t w0, uint32x4_t w1,
                                     uint32x4_t w9, uint32x4_t w14)
{
    return vaddq_u32(vaddq_u32(w0, neon_sigma0(w1)),
                     vaddq_u32(w9, neon_sigma1(w14)));
}

/*
 * Single 4-lane SHA-256 round. Updates (d, h) in place to become next (e, a).
 * Majority uses BSL(a ^ b, c, a) (2 ops vs 4) and t1 is re-associated so
 * (h + wk + ch) overlaps with sum1(e).
 */
#define ROUND1(a, b, c, d, e, f, g, h, wk) do { \
    uint32x4_t _ch = vbslq_u32((e), (f), (g)); \
    uint32x4_t _t1 = vaddq_u32(vaddq_u32((h), (wk)), _ch); \
    _t1 = vaddq_u32(_t1, neon_sum1(e)); \
    uint32x4_t _maj = vbslq_u32(veorq_u32((a), (b)), (c), (a)); \
    (d) = vaddq_u32((d), _t1); \
    (h) = vaddq_u32(_t1, vaddq_u32(neon_sum0(a), _maj)); \
} while (0)

/* 8-lane (2x4-way interleaved) SHA-256 round across two independent streams. */
#define ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, wk0, a1,b1,c1,d1,e1,f1,g1,h1, wk1) do { \
    uint32x4_t _ch0 = vbslq_u32((e0), (f0), (g0)); \
    uint32x4_t _ch1 = vbslq_u32((e1), (f1), (g1)); \
    uint32x4_t _t10 = vaddq_u32(vaddq_u32((h0), (wk0)), _ch0); \
    uint32x4_t _t11 = vaddq_u32(vaddq_u32((h1), (wk1)), _ch1); \
    uint32x4_t _s10 = neon_sum1(e0); \
    uint32x4_t _s11 = neon_sum1(e1); \
    _t10 = vaddq_u32(_t10, _s10); \
    _t11 = vaddq_u32(_t11, _s11); \
    uint32x4_t _mj0 = vbslq_u32(veorq_u32((a0), (b0)), (c0), (a0)); \
    uint32x4_t _mj1 = vbslq_u32(veorq_u32((a1), (b1)), (c1), (a1)); \
    (d0) = vaddq_u32((d0), _t10); \
    (d1) = vaddq_u32((d1), _t11); \
    uint32x4_t _s00 = neon_sum0(a0); \
    uint32x4_t _s01 = neon_sum0(a1); \
    (h0) = vaddq_u32(_t10, vaddq_u32(_s00, _mj0)); \
    (h1) = vaddq_u32(_t11, vaddq_u32(_s01, _mj1)); \
} while (0)

#define W_STEP1(w, s) \
    ((w)[(s)] = neon_w_next((w)[(s)], (w)[((s) + 1) & 15], \
                            (w)[((s) + 9) & 15], (w)[((s) + 14) & 15]))

#define FULL1_ROUND(a, b, c, d, e, f, g, h, w, s, r) do { \
    W_STEP1((w), (s)); \
    ROUND1(a, b, c, d, e, f, g, h, vaddq_u32((w)[(s)], vdupq_n_u32(neon_k[(r)]))); \
} while (0)

#define FULL1_8_LO(w, r) do { \
    FULL1_ROUND(a, b, c, d, e, f, g, h, (w), 0, (r) + 0); \
    FULL1_ROUND(h, a, b, c, d, e, f, g, (w), 1, (r) + 1); \
    FULL1_ROUND(g, h, a, b, c, d, e, f, (w), 2, (r) + 2); \
    FULL1_ROUND(f, g, h, a, b, c, d, e, (w), 3, (r) + 3); \
    FULL1_ROUND(e, f, g, h, a, b, c, d, (w), 4, (r) + 4); \
    FULL1_ROUND(d, e, f, g, h, a, b, c, (w), 5, (r) + 5); \
    FULL1_ROUND(c, d, e, f, g, h, a, b, (w), 6, (r) + 6); \
    FULL1_ROUND(b, c, d, e, f, g, h, a, (w), 7, (r) + 7); \
} while (0)

#define FULL1_8_HI(w, r) do { \
    FULL1_ROUND(a, b, c, d, e, f, g, h, (w),  8, (r) + 0); \
    FULL1_ROUND(h, a, b, c, d, e, f, g, (w),  9, (r) + 1); \
    FULL1_ROUND(g, h, a, b, c, d, e, f, (w), 10, (r) + 2); \
    FULL1_ROUND(f, g, h, a, b, c, d, e, (w), 11, (r) + 3); \
    FULL1_ROUND(e, f, g, h, a, b, c, d, (w), 12, (r) + 4); \
    FULL1_ROUND(d, e, f, g, h, a, b, c, (w), 13, (r) + 5); \
    FULL1_ROUND(c, d, e, f, g, h, a, b, (w), 14, (r) + 6); \
    FULL1_ROUND(b, c, d, e, f, g, h, a, (w), 15, (r) + 7); \
} while (0)

#define FULL2_ROUND(a0,b0,c0,d0,e0,f0,g0,h0, a1,b1,c1,d1,e1,f1,g1,h1, w0, w1, s, r) do { \
    uint32x4_t _k = vdupq_n_u32(neon_k[(r)]); \
    W_STEP1((w0), (s)); \
    W_STEP1((w1), (s)); \
    ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, vaddq_u32((w0)[(s)], _k), \
           a1,b1,c1,d1,e1,f1,g1,h1, vaddq_u32((w1)[(s)], _k)); \
} while (0)

#define FULL2_8_LO(w0, w1, r) do { \
    FULL2_ROUND(a0,b0,c0,d0,e0,f0,g0,h0, a1,b1,c1,d1,e1,f1,g1,h1, (w0),(w1), 0, (r) + 0); \
    FULL2_ROUND(h0,a0,b0,c0,d0,e0,f0,g0, h1,a1,b1,c1,d1,e1,f1,g1, (w0),(w1), 1, (r) + 1); \
    FULL2_ROUND(g0,h0,a0,b0,c0,d0,e0,f0, g1,h1,a1,b1,c1,d1,e1,f1, (w0),(w1), 2, (r) + 2); \
    FULL2_ROUND(f0,g0,h0,a0,b0,c0,d0,e0, f1,g1,h1,a1,b1,c1,d1,e1, (w0),(w1), 3, (r) + 3); \
    FULL2_ROUND(e0,f0,g0,h0,a0,b0,c0,d0, e1,f1,g1,h1,a1,b1,c1,d1, (w0),(w1), 4, (r) + 4); \
    FULL2_ROUND(d0,e0,f0,g0,h0,a0,b0,c0, d1,e1,f1,g1,h1,a1,b1,c1, (w0),(w1), 5, (r) + 5); \
    FULL2_ROUND(c0,d0,e0,f0,g0,h0,a0,b0, c1,d1,e1,f1,g1,h1,a1,b1, (w0),(w1), 6, (r) + 6); \
    FULL2_ROUND(b0,c0,d0,e0,f0,g0,h0,a0, b1,c1,d1,e1,f1,g1,h1,a1, (w0),(w1), 7, (r) + 7); \
} while (0)

#define FULL2_8_HI(w0, w1, r) do { \
    FULL2_ROUND(a0,b0,c0,d0,e0,f0,g0,h0, a1,b1,c1,d1,e1,f1,g1,h1, (w0),(w1),  8, (r) + 0); \
    FULL2_ROUND(h0,a0,b0,c0,d0,e0,f0,g0, h1,a1,b1,c1,d1,e1,f1,g1, (w0),(w1),  9, (r) + 1); \
    FULL2_ROUND(g0,h0,a0,b0,c0,d0,e0,f0, g1,h1,a1,b1,c1,d1,e1,f1, (w0),(w1), 10, (r) + 2); \
    FULL2_ROUND(f0,g0,h0,a0,b0,c0,d0,e0, f1,g1,h1,a1,b1,c1,d1,e1, (w0),(w1), 11, (r) + 3); \
    FULL2_ROUND(e0,f0,g0,h0,a0,b0,c0,d0, e1,f1,g1,h1,a1,b1,c1,d1, (w0),(w1), 12, (r) + 4); \
    FULL2_ROUND(d0,e0,f0,g0,h0,a0,b0,c0, d1,e1,f1,g1,h1,a1,b1,c1, (w0),(w1), 13, (r) + 5); \
    FULL2_ROUND(c0,d0,e0,f0,g0,h0,a0,b0, c1,d1,e1,f1,g1,h1,a1,b1, (w0),(w1), 14, (r) + 6); \
    FULL2_ROUND(b0,c0,d0,e0,f0,g0,h0,a0, b1,c1,d1,e1,f1,g1,h1,a1, (w0),(w1), 15, (r) + 7); \
} while (0)

void sha256d_compress_neon(uint32_t state[8], const uint32_t block[16])
{
    uint32x4_t w[16];
    for (unsigned i = 0; i < 16; ++i)
        w[i] = vdupq_n_u32(block[i]);

    uint32x4_t a = vdupq_n_u32(state[0]);
    uint32x4_t b = vdupq_n_u32(state[1]);
    uint32x4_t c = vdupq_n_u32(state[2]);
    uint32x4_t d = vdupq_n_u32(state[3]);
    uint32x4_t e = vdupq_n_u32(state[4]);
    uint32x4_t f = vdupq_n_u32(state[5]);
    uint32x4_t g = vdupq_n_u32(state[6]);
    uint32x4_t h = vdupq_n_u32(state[7]);

    ROUND1(a, b, c, d, e, f, g, h, vaddq_u32(w[0],  vdupq_n_u32(neon_k[0])));
    ROUND1(h, a, b, c, d, e, f, g, vaddq_u32(w[1],  vdupq_n_u32(neon_k[1])));
    ROUND1(g, h, a, b, c, d, e, f, vaddq_u32(w[2],  vdupq_n_u32(neon_k[2])));
    ROUND1(f, g, h, a, b, c, d, e, vaddq_u32(w[3],  vdupq_n_u32(neon_k[3])));
    ROUND1(e, f, g, h, a, b, c, d, vaddq_u32(w[4],  vdupq_n_u32(neon_k[4])));
    ROUND1(d, e, f, g, h, a, b, c, vaddq_u32(w[5],  vdupq_n_u32(neon_k[5])));
    ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(w[6],  vdupq_n_u32(neon_k[6])));
    ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(w[7],  vdupq_n_u32(neon_k[7])));

    ROUND1(a, b, c, d, e, f, g, h, vaddq_u32(w[8],  vdupq_n_u32(neon_k[8])));
    ROUND1(h, a, b, c, d, e, f, g, vaddq_u32(w[9],  vdupq_n_u32(neon_k[9])));
    ROUND1(g, h, a, b, c, d, e, f, vaddq_u32(w[10], vdupq_n_u32(neon_k[10])));
    ROUND1(f, g, h, a, b, c, d, e, vaddq_u32(w[11], vdupq_n_u32(neon_k[11])));
    ROUND1(e, f, g, h, a, b, c, d, vaddq_u32(w[12], vdupq_n_u32(neon_k[12])));
    ROUND1(d, e, f, g, h, a, b, c, vaddq_u32(w[13], vdupq_n_u32(neon_k[13])));
    ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(w[14], vdupq_n_u32(neon_k[14])));
    ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(w[15], vdupq_n_u32(neon_k[15])));

    for (unsigned r = 16; r < 64; r += 16) {
        FULL1_8_LO(w, r);
        FULL1_8_HI(w, r + 8);
    }

    state[0] += vgetq_lane_u32(a, 0);
    state[1] += vgetq_lane_u32(b, 0);
    state[2] += vgetq_lane_u32(c, 0);
    state[3] += vgetq_lane_u32(d, 0);
    state[4] += vgetq_lane_u32(e, 0);
    state[5] += vgetq_lane_u32(f, 0);
    state[6] += vgetq_lane_u32(g, 0);
    state[7] += vgetq_lane_u32(h, 0);
}

static inline int neon_meets_target(const uint8_t hash[32], const uint8_t target[32])
{
    for (unsigned i = 0; i < 32; ++i) {
        if (hash[31 - i] != target[i])
            return hash[31 - i] < target[i];
    }
    return 1;
}

/*
 * Cold path invoked only when at least one lane passes the round-60 top-word
 * check (bswap32(state[7]) <= target_top). Completes round 60's a-update and
 * rounds 61..63 in NEON, extracts the full digests, and checks meets_target in
 * ascending lane order (0..3).
 */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static int finish_and_check_lanes4(uint32x4_t a, uint32x4_t b, uint32x4_t c, uint32x4_t d,
                                   uint32x4_t e, uint32x4_t f, uint32x4_t g, uint32x4_t h,
                                   uint32x4_t t1_60, const uint32x4_t w_in[16],
                                   uint32_t nonce_base, uint32_t stride,
                                   const uint8_t target[32],
                                   uint32_t *hit_nonce, uint8_t hit_hash[32])
{
    uint32x4_t w[16];
    memcpy(w, w_in, sizeof(w));

    /* Finish round 60: tuple (e, f, g, h, a, b, c, d), h already updated to e61. */
    uint32x4_t maj60 = vbslq_u32(veorq_u32(e, f), g, e);
    d = vaddq_u32(t1_60, vaddq_u32(neon_sum0(e), maj60));

    /* Rounds 61..63. */
    FULL1_ROUND(d, e, f, g, h, a, b, c, w, 13, 61);
    FULL1_ROUND(c, d, e, f, g, h, a, b, w, 14, 62);
    FULL1_ROUND(b, c, d, e, f, g, h, a, w, 15, 63);

    uint32_t words[8][SHA256D_LANES];
    vst1q_u32(words[0], vaddq_u32(vdupq_n_u32(NEON_H0), a));
    vst1q_u32(words[1], vaddq_u32(vdupq_n_u32(NEON_H1), b));
    vst1q_u32(words[2], vaddq_u32(vdupq_n_u32(NEON_H2), c));
    vst1q_u32(words[3], vaddq_u32(vdupq_n_u32(NEON_H3), d));
    vst1q_u32(words[4], vaddq_u32(vdupq_n_u32(NEON_H4), e));
    vst1q_u32(words[5], vaddq_u32(vdupq_n_u32(NEON_H5), f));
    vst1q_u32(words[6], vaddq_u32(vdupq_n_u32(NEON_H6), g));
    vst1q_u32(words[7], vaddq_u32(vdupq_n_u32(NEON_H7), h));

    for (unsigned lane = 0; lane < SHA256D_LANES; ++lane) {
        uint8_t digest[32];
        for (unsigned i = 0; i < 8; ++i)
            sha256d_store_be(digest + 4 * i, words[i][lane]);
        if (neon_meets_target(digest, target)) {
            *hit_nonce = nonce_base + lane * stride;
            memcpy(hit_hash, digest, 32);
            return 1;
        }
    }
    return 0;
}

static inline int neon_eval8(const struct sha256d_midstate_ctx *ctx,
                             uint32x4_t v_nonce0, uint32x4_t v_nonce1,
                             uint32_t nonce_base, uint32_t stride,
                             uint32x4_t v_target_top, const uint8_t target[32],
                             uint32_t *hit_nonce, uint8_t hit_hash[32])
{
    uint32x4_t w0[16], w1[16];

    const uint32x4_t w3_0 = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(v_nonce0)));
    const uint32x4_t w3_1 = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(v_nonce1)));

    const uint32x4_t v_w16 = vdupq_n_u32(ctx->w16);
    const uint32x4_t v_w17 = vdupq_n_u32(ctx->w17);
    const uint32x4_t v_w18_base = vdupq_n_u32(ctx->w18_base);
    const uint32x4_t v_w19_base = vdupq_n_u32(ctx->w19_base);

    w0[0] = v_w16;
    w1[0] = v_w16;
    w0[1] = v_w17;
    w1[1] = v_w17;
    w0[2] = vaddq_u32(v_w18_base, neon_sigma0(w3_0));
    w1[2] = vaddq_u32(v_w18_base, neon_sigma0(w3_1));
    w0[3] = vaddq_u32(w3_0, v_w19_base);
    w1[3] = vaddq_u32(w3_1, v_w19_base);

    /* Pass 1 state entering round 4: tuple (e, f, g, h, a, b, c, d). */
    const uint32x4_t v_r3a = vdupq_n_u32(ctx->r3_a_base);
    const uint32x4_t v_r3e = vdupq_n_u32(ctx->r3_e_base);
    uint32x4_t e0 = vaddq_u32(v_r3a, w3_0), e1 = vaddq_u32(v_r3a, w3_1);
    uint32x4_t f0 = vdupq_n_u32(ctx->state3[0]), f1 = f0;
    uint32x4_t g0 = vdupq_n_u32(ctx->state3[1]), g1 = g0;
    uint32x4_t h0 = vdupq_n_u32(ctx->state3[2]), h1 = h0;
    uint32x4_t a0 = vaddq_u32(v_r3e, w3_0), a1 = vaddq_u32(v_r3e, w3_1);
    uint32x4_t b0 = vdupq_n_u32(ctx->state3[4]), b1 = b0;
    uint32x4_t c0 = vdupq_n_u32(ctx->state3[5]), c1 = c0;
    uint32x4_t d0 = vdupq_n_u32(ctx->state3[6]), d1 = d0;

    /* Pass 1 rounds 4..15: constant padding words folded into round constants. */
    {
        uint32x4_t kc;
        kc = vdupq_n_u32(neon_k[4] + UINT32_C(0x80000000));
        ROUND2(e0,f0,g0,h0,a0,b0,c0,d0, kc, e1,f1,g1,h1,a1,b1,c1,d1, kc);
        kc = vdupq_n_u32(neon_k[5]);
        ROUND2(d0,e0,f0,g0,h0,a0,b0,c0, kc, d1,e1,f1,g1,h1,a1,b1,c1, kc);
        kc = vdupq_n_u32(neon_k[6]);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, kc, c1,d1,e1,f1,g1,h1,a1,b1, kc);
        kc = vdupq_n_u32(neon_k[7]);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, kc, b1,c1,d1,e1,f1,g1,h1,a1, kc);

        kc = vdupq_n_u32(neon_k[8]);
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, kc, a1,b1,c1,d1,e1,f1,g1,h1, kc);
        kc = vdupq_n_u32(neon_k[9]);
        ROUND2(h0,a0,b0,c0,d0,e0,f0,g0, kc, h1,a1,b1,c1,d1,e1,f1,g1, kc);
        kc = vdupq_n_u32(neon_k[10]);
        ROUND2(g0,h0,a0,b0,c0,d0,e0,f0, kc, g1,h1,a1,b1,c1,d1,e1,f1, kc);
        kc = vdupq_n_u32(neon_k[11]);
        ROUND2(f0,g0,h0,a0,b0,c0,d0,e0, kc, f1,g1,h1,a1,b1,c1,d1,e1, kc);
        kc = vdupq_n_u32(neon_k[12]);
        ROUND2(e0,f0,g0,h0,a0,b0,c0,d0, kc, e1,f1,g1,h1,a1,b1,c1,d1, kc);
        kc = vdupq_n_u32(neon_k[13]);
        ROUND2(d0,e0,f0,g0,h0,a0,b0,c0, kc, d1,e1,f1,g1,h1,a1,b1,c1, kc);
        kc = vdupq_n_u32(neon_k[14]);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, kc, c1,d1,e1,f1,g1,h1,a1,b1, kc);
        kc = vdupq_n_u32(neon_k[15] + 640);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, kc, b1,c1,d1,e1,f1,g1,h1,a1, kc);

        /* Rounds 16..19: W[16..17] precomputed, W[18..19] ready in w[2..3]. */
        kc = vdupq_n_u32(ctx->w16_k16);
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, kc, a1,b1,c1,d1,e1,f1,g1,h1, kc);
        kc = vdupq_n_u32(ctx->w17_k17);
        ROUND2(h0,a0,b0,c0,d0,e0,f0,g0, kc, h1,a1,b1,c1,d1,e1,f1,g1, kc);
        kc = vdupq_n_u32(neon_k[18]);
        ROUND2(g0,h0,a0,b0,c0,d0,e0,f0, vaddq_u32(w0[2], kc),
               g1,h1,a1,b1,c1,d1,e1,f1, vaddq_u32(w1[2], kc));
        kc = vdupq_n_u32(neon_k[19]);
        ROUND2(f0,g0,h0,a0,b0,c0,d0,e0, vaddq_u32(w0[3], kc),
               f1,g1,h1,a1,b1,c1,d1,e1, vaddq_u32(w1[3], kc));
    }

    /* Pass 1 rounds 20..32: sparse message schedule (W[5..14] == 0). */
    {
        uint32x4_t kc, c_pad;

        c_pad = vdupq_n_u32(UINT32_C(0x80000000));
        w0[4] = vaddq_u32(c_pad, neon_sigma1(w0[2]));
        w1[4] = vaddq_u32(c_pad, neon_sigma1(w1[2]));
        kc = vdupq_n_u32(neon_k[20]);
        ROUND2(e0,f0,g0,h0,a0,b0,c0,d0, vaddq_u32(w0[4], kc),
               e1,f1,g1,h1,a1,b1,c1,d1, vaddq_u32(w1[4], kc));

        w0[5] = neon_sigma1(w0[3]);
        w1[5] = neon_sigma1(w1[3]);
        kc = vdupq_n_u32(neon_k[21]);
        ROUND2(d0,e0,f0,g0,h0,a0,b0,c0, vaddq_u32(w0[5], kc),
               d1,e1,f1,g1,h1,a1,b1,c1, vaddq_u32(w1[5], kc));

        c_pad = vdupq_n_u32(640);
        w0[6] = vaddq_u32(c_pad, neon_sigma1(w0[4]));
        w1[6] = vaddq_u32(c_pad, neon_sigma1(w1[4]));
        kc = vdupq_n_u32(neon_k[22]);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, vaddq_u32(w0[6], kc),
               c1,d1,e1,f1,g1,h1,a1,b1, vaddq_u32(w1[6], kc));

        w0[7] = vaddq_u32(v_w16, neon_sigma1(w0[5]));
        w1[7] = vaddq_u32(v_w16, neon_sigma1(w1[5]));
        kc = vdupq_n_u32(neon_k[23]);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, vaddq_u32(w0[7], kc),
               b1,c1,d1,e1,f1,g1,h1,a1, vaddq_u32(w1[7], kc));

        w0[8] = vaddq_u32(v_w17, neon_sigma1(w0[6]));
        w1[8] = vaddq_u32(v_w17, neon_sigma1(w1[6]));
        kc = vdupq_n_u32(neon_k[24]);
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, vaddq_u32(w0[8], kc),
               a1,b1,c1,d1,e1,f1,g1,h1, vaddq_u32(w1[8], kc));

        w0[9] = vaddq_u32(w0[2], neon_sigma1(w0[7]));
        w1[9] = vaddq_u32(w1[2], neon_sigma1(w1[7]));
        kc = vdupq_n_u32(neon_k[25]);
        ROUND2(h0,a0,b0,c0,d0,e0,f0,g0, vaddq_u32(w0[9], kc),
               h1,a1,b1,c1,d1,e1,f1,g1, vaddq_u32(w1[9], kc));

        w0[10] = vaddq_u32(w0[3], neon_sigma1(w0[8]));
        w1[10] = vaddq_u32(w1[3], neon_sigma1(w1[8]));
        kc = vdupq_n_u32(neon_k[26]);
        ROUND2(g0,h0,a0,b0,c0,d0,e0,f0, vaddq_u32(w0[10], kc),
               g1,h1,a1,b1,c1,d1,e1,f1, vaddq_u32(w1[10], kc));

        w0[11] = vaddq_u32(w0[4], neon_sigma1(w0[9]));
        w1[11] = vaddq_u32(w1[4], neon_sigma1(w1[9]));
        kc = vdupq_n_u32(neon_k[27]);
        ROUND2(f0,g0,h0,a0,b0,c0,d0,e0, vaddq_u32(w0[11], kc),
               f1,g1,h1,a1,b1,c1,d1,e1, vaddq_u32(w1[11], kc));

        w0[12] = vaddq_u32(w0[5], neon_sigma1(w0[10]));
        w1[12] = vaddq_u32(w1[5], neon_sigma1(w1[10]));
        kc = vdupq_n_u32(neon_k[28]);
        ROUND2(e0,f0,g0,h0,a0,b0,c0,d0, vaddq_u32(w0[12], kc),
               e1,f1,g1,h1,a1,b1,c1,d1, vaddq_u32(w1[12], kc));

        w0[13] = vaddq_u32(w0[6], neon_sigma1(w0[11]));
        w1[13] = vaddq_u32(w1[6], neon_sigma1(w1[11]));
        kc = vdupq_n_u32(neon_k[29]);
        ROUND2(d0,e0,f0,g0,h0,a0,b0,c0, vaddq_u32(w0[13], kc),
               d1,e1,f1,g1,h1,a1,b1,c1, vaddq_u32(w1[13], kc));

        c_pad = vdupq_n_u32(NEON_SIGMA0_640);
        w0[14] = vaddq_u32(vaddq_u32(c_pad, w0[7]), neon_sigma1(w0[12]));
        w1[14] = vaddq_u32(vaddq_u32(c_pad, w1[7]), neon_sigma1(w1[12]));
        kc = vdupq_n_u32(neon_k[30]);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, vaddq_u32(w0[14], kc),
               c1,d1,e1,f1,g1,h1,a1,b1, vaddq_u32(w1[14], kc));

        c_pad = vdupq_n_u32(ctx->w31_base);
        w0[15] = vaddq_u32(vaddq_u32(c_pad, w0[8]), neon_sigma1(w0[13]));
        w1[15] = vaddq_u32(vaddq_u32(c_pad, w1[8]), neon_sigma1(w1[13]));
        kc = vdupq_n_u32(neon_k[31]);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, vaddq_u32(w0[15], kc),
               b1,c1,d1,e1,f1,g1,h1,a1, vaddq_u32(w1[15], kc));

        c_pad = vdupq_n_u32(ctx->w32_base);
        w0[0] = vaddq_u32(vaddq_u32(c_pad, w0[9]), neon_sigma1(w0[14]));
        w1[0] = vaddq_u32(vaddq_u32(c_pad, w1[9]), neon_sigma1(w1[14]));
        kc = vdupq_n_u32(neon_k[32]);
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, vaddq_u32(w0[0], kc),
               a1,b1,c1,d1,e1,f1,g1,h1, vaddq_u32(w1[0], kc));
    }

    /* Pass 1 rounds 33..63: full message schedule. */
    FULL2_ROUND(h0,a0,b0,c0,d0,e0,f0,g0, h1,a1,b1,c1,d1,e1,f1,g1, w0, w1, 1, 33);
    FULL2_ROUND(g0,h0,a0,b0,c0,d0,e0,f0, g1,h1,a1,b1,c1,d1,e1,f1, w0, w1, 2, 34);
    FULL2_ROUND(f0,g0,h0,a0,b0,c0,d0,e0, f1,g1,h1,a1,b1,c1,d1,e1, w0, w1, 3, 35);
    FULL2_ROUND(e0,f0,g0,h0,a0,b0,c0,d0, e1,f1,g1,h1,a1,b1,c1,d1, w0, w1, 4, 36);
    FULL2_ROUND(d0,e0,f0,g0,h0,a0,b0,c0, d1,e1,f1,g1,h1,a1,b1,c1, w0, w1, 5, 37);
    FULL2_ROUND(c0,d0,e0,f0,g0,h0,a0,b0, c1,d1,e1,f1,g1,h1,a1,b1, w0, w1, 6, 38);
    FULL2_ROUND(b0,c0,d0,e0,f0,g0,h0,a0, b1,c1,d1,e1,f1,g1,h1,a1, w0, w1, 7, 39);

    FULL2_8_HI(w0, w1, 40);
    FULL2_8_LO(w0, w1, 48);
    FULL2_8_HI(w0, w1, 56);

    /* Feed Pass 1 digests directly into Pass 2 message words W[0..7]. */
    {
        uint32x4_t m;
        m = vdupq_n_u32(ctx->midstate[0]); w0[0] = vaddq_u32(m, a0); w1[0] = vaddq_u32(m, a1);
        m = vdupq_n_u32(ctx->midstate[1]); w0[1] = vaddq_u32(m, b0); w1[1] = vaddq_u32(m, b1);
        m = vdupq_n_u32(ctx->midstate[2]); w0[2] = vaddq_u32(m, c0); w1[2] = vaddq_u32(m, c1);
        m = vdupq_n_u32(ctx->midstate[3]); w0[3] = vaddq_u32(m, d0); w1[3] = vaddq_u32(m, d1);
        m = vdupq_n_u32(ctx->midstate[4]); w0[4] = vaddq_u32(m, e0); w1[4] = vaddq_u32(m, e1);
        m = vdupq_n_u32(ctx->midstate[5]); w0[5] = vaddq_u32(m, f0); w1[5] = vaddq_u32(m, f1);
        m = vdupq_n_u32(ctx->midstate[6]); w0[6] = vaddq_u32(m, g0); w1[6] = vaddq_u32(m, g1);
        m = vdupq_n_u32(ctx->midstate[7]); w0[7] = vaddq_u32(m, h0); w1[7] = vaddq_u32(m, h1);
    }

    /* Pass 2 round 0 precomputed; enter round 1 with tuple (h, a, b, c, d, e, f, g). */
    {
        uint32x4_t r0a = vdupq_n_u32(NEON_PASS2_R0_A_BASE);
        uint32x4_t r0e = vdupq_n_u32(NEON_PASS2_R0_E_BASE);
        h0 = vaddq_u32(r0a, w0[0]); h1 = vaddq_u32(r0a, w1[0]);
        a0 = vdupq_n_u32(NEON_H0);  a1 = a0;
        b0 = vdupq_n_u32(NEON_H1);  b1 = b0;
        c0 = vdupq_n_u32(NEON_H2);  c1 = c0;
        d0 = vaddq_u32(r0e, w0[0]); d1 = vaddq_u32(r0e, w1[0]);
        e0 = vdupq_n_u32(NEON_H4);  e1 = e0;
        f0 = vdupq_n_u32(NEON_H5);  f1 = f0;
        g0 = vdupq_n_u32(NEON_H6);  g1 = g0;
    }

    /* Pass 2 rounds 1..15 (W[8] = 0x80000000, W[9..14] = 0, W[15] = 256). */
    {
        uint32x4_t kc;
        kc = vdupq_n_u32(neon_k[1]);
        ROUND2(h0,a0,b0,c0,d0,e0,f0,g0, vaddq_u32(w0[1], kc),
               h1,a1,b1,c1,d1,e1,f1,g1, vaddq_u32(w1[1], kc));
        kc = vdupq_n_u32(neon_k[2]);
        ROUND2(g0,h0,a0,b0,c0,d0,e0,f0, vaddq_u32(w0[2], kc),
               g1,h1,a1,b1,c1,d1,e1,f1, vaddq_u32(w1[2], kc));
        kc = vdupq_n_u32(neon_k[3]);
        ROUND2(f0,g0,h0,a0,b0,c0,d0,e0, vaddq_u32(w0[3], kc),
               f1,g1,h1,a1,b1,c1,d1,e1, vaddq_u32(w1[3], kc));
        kc = vdupq_n_u32(neon_k[4]);
        ROUND2(e0,f0,g0,h0,a0,b0,c0,d0, vaddq_u32(w0[4], kc),
               e1,f1,g1,h1,a1,b1,c1,d1, vaddq_u32(w1[4], kc));
        kc = vdupq_n_u32(neon_k[5]);
        ROUND2(d0,e0,f0,g0,h0,a0,b0,c0, vaddq_u32(w0[5], kc),
               d1,e1,f1,g1,h1,a1,b1,c1, vaddq_u32(w1[5], kc));
        kc = vdupq_n_u32(neon_k[6]);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, vaddq_u32(w0[6], kc),
               c1,d1,e1,f1,g1,h1,a1,b1, vaddq_u32(w1[6], kc));
        kc = vdupq_n_u32(neon_k[7]);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, vaddq_u32(w0[7], kc),
               b1,c1,d1,e1,f1,g1,h1,a1, vaddq_u32(w1[7], kc));

        kc = vdupq_n_u32(neon_k[8] + UINT32_C(0x80000000));
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, kc, a1,b1,c1,d1,e1,f1,g1,h1, kc);
        kc = vdupq_n_u32(neon_k[9]);
        ROUND2(h0,a0,b0,c0,d0,e0,f0,g0, kc, h1,a1,b1,c1,d1,e1,f1,g1, kc);
        kc = vdupq_n_u32(neon_k[10]);
        ROUND2(g0,h0,a0,b0,c0,d0,e0,f0, kc, g1,h1,a1,b1,c1,d1,e1,f1, kc);
        kc = vdupq_n_u32(neon_k[11]);
        ROUND2(f0,g0,h0,a0,b0,c0,d0,e0, kc, f1,g1,h1,a1,b1,c1,d1,e1, kc);
        kc = vdupq_n_u32(neon_k[12]);
        ROUND2(e0,f0,g0,h0,a0,b0,c0,d0, kc, e1,f1,g1,h1,a1,b1,c1,d1, kc);
        kc = vdupq_n_u32(neon_k[13]);
        ROUND2(d0,e0,f0,g0,h0,a0,b0,c0, kc, d1,e1,f1,g1,h1,a1,b1,c1, kc);
        kc = vdupq_n_u32(neon_k[14]);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, kc, c1,d1,e1,f1,g1,h1,a1,b1, kc);
        kc = vdupq_n_u32(neon_k[15] + 256);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, kc, b1,c1,d1,e1,f1,g1,h1,a1, kc);
    }

    /* Pass 2 rounds 16..31: sparse message schedule. */
    {
        uint32x4_t kc, c_pad;

        w0[0] = vaddq_u32(w0[0], neon_sigma0(w0[1]));
        w1[0] = vaddq_u32(w1[0], neon_sigma0(w1[1]));
        kc = vdupq_n_u32(neon_k[16]);
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, vaddq_u32(w0[0], kc),
               a1,b1,c1,d1,e1,f1,g1,h1, vaddq_u32(w1[0], kc));

        c_pad = vdupq_n_u32(NEON_SIGMA1_256);
        w0[1] = vaddq_u32(vaddq_u32(w0[1], c_pad), neon_sigma0(w0[2]));
        w1[1] = vaddq_u32(vaddq_u32(w1[1], c_pad), neon_sigma0(w1[2]));
        kc = vdupq_n_u32(neon_k[17]);
        ROUND2(h0,a0,b0,c0,d0,e0,f0,g0, vaddq_u32(w0[1], kc),
               h1,a1,b1,c1,d1,e1,f1,g1, vaddq_u32(w1[1], kc));

        w0[2] = vaddq_u32(vaddq_u32(w0[2], neon_sigma0(w0[3])), neon_sigma1(w0[0]));
        w1[2] = vaddq_u32(vaddq_u32(w1[2], neon_sigma0(w1[3])), neon_sigma1(w1[0]));
        kc = vdupq_n_u32(neon_k[18]);
        ROUND2(g0,h0,a0,b0,c0,d0,e0,f0, vaddq_u32(w0[2], kc),
               g1,h1,a1,b1,c1,d1,e1,f1, vaddq_u32(w1[2], kc));

        w0[3] = vaddq_u32(vaddq_u32(w0[3], neon_sigma0(w0[4])), neon_sigma1(w0[1]));
        w1[3] = vaddq_u32(vaddq_u32(w1[3], neon_sigma0(w1[4])), neon_sigma1(w1[1]));
        kc = vdupq_n_u32(neon_k[19]);
        ROUND2(f0,g0,h0,a0,b0,c0,d0,e0, vaddq_u32(w0[3], kc),
               f1,g1,h1,a1,b1,c1,d1,e1, vaddq_u32(w1[3], kc));

        w0[4] = vaddq_u32(vaddq_u32(w0[4], neon_sigma0(w0[5])), neon_sigma1(w0[2]));
        w1[4] = vaddq_u32(vaddq_u32(w1[4], neon_sigma0(w1[5])), neon_sigma1(w1[2]));
        kc = vdupq_n_u32(neon_k[20]);
        ROUND2(e0,f0,g0,h0,a0,b0,c0,d0, vaddq_u32(w0[4], kc),
               e1,f1,g1,h1,a1,b1,c1,d1, vaddq_u32(w1[4], kc));

        w0[5] = vaddq_u32(vaddq_u32(w0[5], neon_sigma0(w0[6])), neon_sigma1(w0[3]));
        w1[5] = vaddq_u32(vaddq_u32(w1[5], neon_sigma0(w1[6])), neon_sigma1(w1[3]));
        kc = vdupq_n_u32(neon_k[21]);
        ROUND2(d0,e0,f0,g0,h0,a0,b0,c0, vaddq_u32(w0[5], kc),
               d1,e1,f1,g1,h1,a1,b1,c1, vaddq_u32(w1[5], kc));

        c_pad = vdupq_n_u32(256);
        w0[6] = vaddq_u32(vaddq_u32(w0[6], neon_sigma0(w0[7])), vaddq_u32(c_pad, neon_sigma1(w0[4])));
        w1[6] = vaddq_u32(vaddq_u32(w1[6], neon_sigma0(w1[7])), vaddq_u32(c_pad, neon_sigma1(w1[4])));
        kc = vdupq_n_u32(neon_k[22]);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, vaddq_u32(w0[6], kc),
               c1,d1,e1,f1,g1,h1,a1,b1, vaddq_u32(w1[6], kc));

        c_pad = vdupq_n_u32(NEON_SIGMA0_0x80000000);
        w0[7] = vaddq_u32(vaddq_u32(w0[7], c_pad), vaddq_u32(w0[0], neon_sigma1(w0[5])));
        w1[7] = vaddq_u32(vaddq_u32(w1[7], c_pad), vaddq_u32(w1[0], neon_sigma1(w1[5])));
        kc = vdupq_n_u32(neon_k[23]);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, vaddq_u32(w0[7], kc),
               b1,c1,d1,e1,f1,g1,h1,a1, vaddq_u32(w1[7], kc));

        c_pad = vdupq_n_u32(UINT32_C(0x80000000));
        w0[8] = vaddq_u32(vaddq_u32(c_pad, w0[1]), neon_sigma1(w0[6]));
        w1[8] = vaddq_u32(vaddq_u32(c_pad, w1[1]), neon_sigma1(w1[6]));
        kc = vdupq_n_u32(neon_k[24]);
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, vaddq_u32(w0[8], kc),
               a1,b1,c1,d1,e1,f1,g1,h1, vaddq_u32(w1[8], kc));

        w0[9] = vaddq_u32(w0[2], neon_sigma1(w0[7]));
        w1[9] = vaddq_u32(w1[2], neon_sigma1(w1[7]));
        kc = vdupq_n_u32(neon_k[25]);
        ROUND2(h0,a0,b0,c0,d0,e0,f0,g0, vaddq_u32(w0[9], kc),
               h1,a1,b1,c1,d1,e1,f1,g1, vaddq_u32(w1[9], kc));

        w0[10] = vaddq_u32(w0[3], neon_sigma1(w0[8]));
        w1[10] = vaddq_u32(w1[3], neon_sigma1(w1[8]));
        kc = vdupq_n_u32(neon_k[26]);
        ROUND2(g0,h0,a0,b0,c0,d0,e0,f0, vaddq_u32(w0[10], kc),
               g1,h1,a1,b1,c1,d1,e1,f1, vaddq_u32(w1[10], kc));

        w0[11] = vaddq_u32(w0[4], neon_sigma1(w0[9]));
        w1[11] = vaddq_u32(w1[4], neon_sigma1(w1[9]));
        kc = vdupq_n_u32(neon_k[27]);
        ROUND2(f0,g0,h0,a0,b0,c0,d0,e0, vaddq_u32(w0[11], kc),
               f1,g1,h1,a1,b1,c1,d1,e1, vaddq_u32(w1[11], kc));

        w0[12] = vaddq_u32(w0[5], neon_sigma1(w0[10]));
        w1[12] = vaddq_u32(w1[5], neon_sigma1(w1[10]));
        kc = vdupq_n_u32(neon_k[28]);
        ROUND2(e0,f0,g0,h0,a0,b0,c0,d0, vaddq_u32(w0[12], kc),
               e1,f1,g1,h1,a1,b1,c1,d1, vaddq_u32(w1[12], kc));

        w0[13] = vaddq_u32(w0[6], neon_sigma1(w0[11]));
        w1[13] = vaddq_u32(w1[6], neon_sigma1(w1[11]));
        kc = vdupq_n_u32(neon_k[29]);
        ROUND2(d0,e0,f0,g0,h0,a0,b0,c0, vaddq_u32(w0[13], kc),
               d1,e1,f1,g1,h1,a1,b1,c1, vaddq_u32(w1[13], kc));

        c_pad = vdupq_n_u32(NEON_SIGMA0_256);
        w0[14] = vaddq_u32(vaddq_u32(c_pad, w0[7]), neon_sigma1(w0[12]));
        w1[14] = vaddq_u32(vaddq_u32(c_pad, w1[7]), neon_sigma1(w1[12]));
        kc = vdupq_n_u32(neon_k[30]);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, vaddq_u32(w0[14], kc),
               c1,d1,e1,f1,g1,h1,a1,b1, vaddq_u32(w1[14], kc));

        c_pad = vdupq_n_u32(256);
        w0[15] = vaddq_u32(vaddq_u32(c_pad, neon_sigma0(w0[0])), vaddq_u32(w0[8], neon_sigma1(w0[13])));
        w1[15] = vaddq_u32(vaddq_u32(c_pad, neon_sigma0(w1[0])), vaddq_u32(w1[8], neon_sigma1(w1[13])));
        kc = vdupq_n_u32(neon_k[31]);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, vaddq_u32(w0[15], kc),
               b1,c1,d1,e1,f1,g1,h1,a1, vaddq_u32(w1[15], kc));
    }

    /* Pass 2 rounds 32..59. */
    FULL2_8_LO(w0, w1, 32);
    FULL2_8_HI(w0, w1, 40);
    FULL2_8_LO(w0, w1, 48);

    FULL2_ROUND(a0,b0,c0,d0,e0,f0,g0,h0, a1,b1,c1,d1,e1,f1,g1,h1, w0, w1,  8, 56);
    FULL2_ROUND(h0,a0,b0,c0,d0,e0,f0,g0, h1,a1,b1,c1,d1,e1,f1,g1, w0, w1,  9, 57);
    FULL2_ROUND(g0,h0,a0,b0,c0,d0,e0,f0, g1,h1,a1,b1,c1,d1,e1,f1, w0, w1, 10, 58);
    FULL2_ROUND(f0,g0,h0,a0,b0,c0,d0,e0, f1,g1,h1,a1,b1,c1,d1,e1, w0, w1, 11, 59);

    /*
     * Round 60 partial update: tuple (e, f, g, h, a, b, c, d).
     * h becomes e61 = final h_64, which determines state[7] = H7 + h.
     */
    {
        uint32x4_t k60 = vdupq_n_u32(neon_k[60]);
        W_STEP1(w0, 12);
        W_STEP1(w1, 12);
        uint32x4_t t1_60_0 = vaddq_u32(
            vaddq_u32(vaddq_u32(d0, vaddq_u32(w0[12], k60)), vbslq_u32(a0, b0, c0)),
            neon_sum1(a0));
        uint32x4_t t1_60_1 = vaddq_u32(
            vaddq_u32(vaddq_u32(d1, vaddq_u32(w1[12], k60)), vbslq_u32(a1, b1, c1)),
            neon_sum1(a1));
        h0 = vaddq_u32(h0, t1_60_0);
        h1 = vaddq_u32(h1, t1_60_1);

        uint32x4_t v_h7 = vdupq_n_u32(NEON_H7);
        uint32x4_t top0 = vreinterpretq_u32_u8(
            vrev32q_u8(vreinterpretq_u8_u32(vaddq_u32(v_h7, h0))));
        uint32x4_t top1 = vreinterpretq_u32_u8(
            vrev32q_u8(vreinterpretq_u8_u32(vaddq_u32(v_h7, h1))));
        uint32x4_t cand0 = vcleq_u32(top0, v_target_top);
        uint32x4_t cand1 = vcleq_u32(top1, v_target_top);

        if (__builtin_expect(vmaxvq_u32(vorrq_u32(cand0, cand1)) != 0, 0)) {
            if (vmaxvq_u32(cand0) != 0 &&
                finish_and_check_lanes4(a0, b0, c0, d0, e0, f0, g0, h0,
                                        t1_60_0, w0, nonce_base, stride,
                                        target, hit_nonce, hit_hash))
                return 1;
            if (vmaxvq_u32(cand1) != 0 &&
                finish_and_check_lanes4(a1, b1, c1, d1, e1, f1, g1, h1,
                                        t1_60_1, w1, nonce_base + 4 * stride, stride,
                                        target, hit_nonce, hit_hash))
                return 1;
        }
    }
    return 0;
}

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static int neon_eval4(const struct sha256d_midstate_ctx *ctx,
                             uint32x4_t v_nonce, uint32_t nonce_base,
                             uint32_t stride, uint32x4_t v_target_top,
                             const uint8_t target[32],
                             uint32_t *hit_nonce, uint8_t hit_hash[32])
{
    uint32x4_t w[16];
    const uint32x4_t w3 = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(v_nonce)));

    w[0] = vdupq_n_u32(ctx->w16);
    w[1] = vdupq_n_u32(ctx->w17);
    w[2] = vaddq_u32(vdupq_n_u32(ctx->w18_base), neon_sigma0(w3));
    w[3] = vaddq_u32(w3, vdupq_n_u32(ctx->w19_base));

    /* Pass 1 state entering round 4: tuple (e, f, g, h, a, b, c, d). */
    uint32x4_t e = vaddq_u32(vdupq_n_u32(ctx->r3_a_base), w3);
    uint32x4_t f = vdupq_n_u32(ctx->state3[0]);
    uint32x4_t g = vdupq_n_u32(ctx->state3[1]);
    uint32x4_t h = vdupq_n_u32(ctx->state3[2]);
    uint32x4_t a = vaddq_u32(vdupq_n_u32(ctx->r3_e_base), w3);
    uint32x4_t b = vdupq_n_u32(ctx->state3[4]);
    uint32x4_t c = vdupq_n_u32(ctx->state3[5]);
    uint32x4_t d = vdupq_n_u32(ctx->state3[6]);

    ROUND1(e, f, g, h, a, b, c, d, vdupq_n_u32(neon_k[4] + UINT32_C(0x80000000)));
    ROUND1(d, e, f, g, h, a, b, c, vdupq_n_u32(neon_k[5]));
    ROUND1(c, d, e, f, g, h, a, b, vdupq_n_u32(neon_k[6]));
    ROUND1(b, c, d, e, f, g, h, a, vdupq_n_u32(neon_k[7]));

    ROUND1(a, b, c, d, e, f, g, h, vdupq_n_u32(neon_k[8]));
    ROUND1(h, a, b, c, d, e, f, g, vdupq_n_u32(neon_k[9]));
    ROUND1(g, h, a, b, c, d, e, f, vdupq_n_u32(neon_k[10]));
    ROUND1(f, g, h, a, b, c, d, e, vdupq_n_u32(neon_k[11]));
    ROUND1(e, f, g, h, a, b, c, d, vdupq_n_u32(neon_k[12]));
    ROUND1(d, e, f, g, h, a, b, c, vdupq_n_u32(neon_k[13]));
    ROUND1(c, d, e, f, g, h, a, b, vdupq_n_u32(neon_k[14]));
    ROUND1(b, c, d, e, f, g, h, a, vdupq_n_u32(neon_k[15] + 640));

    ROUND1(a, b, c, d, e, f, g, h, vdupq_n_u32(ctx->w16_k16));
    ROUND1(h, a, b, c, d, e, f, g, vdupq_n_u32(ctx->w17_k17));
    ROUND1(g, h, a, b, c, d, e, f, vaddq_u32(w[2], vdupq_n_u32(neon_k[18])));
    ROUND1(f, g, h, a, b, c, d, e, vaddq_u32(w[3], vdupq_n_u32(neon_k[19])));

    /* Sparse Pass 1 rounds 20..32. */
    w[4] = vaddq_u32(vdupq_n_u32(UINT32_C(0x80000000)), neon_sigma1(w[2]));
    ROUND1(e, f, g, h, a, b, c, d, vaddq_u32(w[4], vdupq_n_u32(neon_k[20])));
    w[5] = neon_sigma1(w[3]);
    ROUND1(d, e, f, g, h, a, b, c, vaddq_u32(w[5], vdupq_n_u32(neon_k[21])));
    w[6] = vaddq_u32(vdupq_n_u32(640), neon_sigma1(w[4]));
    ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(w[6], vdupq_n_u32(neon_k[22])));
    w[7] = vaddq_u32(w[0], neon_sigma1(w[5]));
    ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(w[7], vdupq_n_u32(neon_k[23])));

    w[8] = vaddq_u32(w[1], neon_sigma1(w[6]));
    ROUND1(a, b, c, d, e, f, g, h, vaddq_u32(w[8], vdupq_n_u32(neon_k[24])));
    w[9] = vaddq_u32(w[2], neon_sigma1(w[7]));
    ROUND1(h, a, b, c, d, e, f, g, vaddq_u32(w[9], vdupq_n_u32(neon_k[25])));
    w[10] = vaddq_u32(w[3], neon_sigma1(w[8]));
    ROUND1(g, h, a, b, c, d, e, f, vaddq_u32(w[10], vdupq_n_u32(neon_k[26])));
    w[11] = vaddq_u32(w[4], neon_sigma1(w[9]));
    ROUND1(f, g, h, a, b, c, d, e, vaddq_u32(w[11], vdupq_n_u32(neon_k[27])));
    w[12] = vaddq_u32(w[5], neon_sigma1(w[10]));
    ROUND1(e, f, g, h, a, b, c, d, vaddq_u32(w[12], vdupq_n_u32(neon_k[28])));
    w[13] = vaddq_u32(w[6], neon_sigma1(w[11]));
    ROUND1(d, e, f, g, h, a, b, c, vaddq_u32(w[13], vdupq_n_u32(neon_k[29])));
    w[14] = vaddq_u32(vaddq_u32(vdupq_n_u32(NEON_SIGMA0_640), w[7]), neon_sigma1(w[12]));
    ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(w[14], vdupq_n_u32(neon_k[30])));
    w[15] = vaddq_u32(vaddq_u32(vdupq_n_u32(ctx->w31_base), w[8]), neon_sigma1(w[13]));
    ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(w[15], vdupq_n_u32(neon_k[31])));

    w[0] = vaddq_u32(vaddq_u32(vdupq_n_u32(ctx->w32_base), w[9]), neon_sigma1(w[14]));
    ROUND1(a, b, c, d, e, f, g, h, vaddq_u32(w[0], vdupq_n_u32(neon_k[32])));

    FULL1_ROUND(h, a, b, c, d, e, f, g, w, 1, 33);
    FULL1_ROUND(g, h, a, b, c, d, e, f, w, 2, 34);
    FULL1_ROUND(f, g, h, a, b, c, d, e, w, 3, 35);
    FULL1_ROUND(e, f, g, h, a, b, c, d, w, 4, 36);
    FULL1_ROUND(d, e, f, g, h, a, b, c, w, 5, 37);
    FULL1_ROUND(c, d, e, f, g, h, a, b, w, 6, 38);
    FULL1_ROUND(b, c, d, e, f, g, h, a, w, 7, 39);

    FULL1_8_HI(w, 40);
    FULL1_8_LO(w, 48);
    FULL1_8_HI(w, 56);

    /* Pass 1 digest -> Pass 2 W[0..7]. */
    w[0] = vaddq_u32(vdupq_n_u32(ctx->midstate[0]), a);
    w[1] = vaddq_u32(vdupq_n_u32(ctx->midstate[1]), b);
    w[2] = vaddq_u32(vdupq_n_u32(ctx->midstate[2]), c);
    w[3] = vaddq_u32(vdupq_n_u32(ctx->midstate[3]), d);
    w[4] = vaddq_u32(vdupq_n_u32(ctx->midstate[4]), e);
    w[5] = vaddq_u32(vdupq_n_u32(ctx->midstate[5]), f);
    w[6] = vaddq_u32(vdupq_n_u32(ctx->midstate[6]), g);
    w[7] = vaddq_u32(vdupq_n_u32(ctx->midstate[7]), h);

    /* Pass 2 round 0 precomputed; enter round 1 with tuple (h, a, b, c, d, e, f, g). */
    h = vaddq_u32(vdupq_n_u32(NEON_PASS2_R0_A_BASE), w[0]);
    a = vdupq_n_u32(NEON_H0);
    b = vdupq_n_u32(NEON_H1);
    c = vdupq_n_u32(NEON_H2);
    d = vaddq_u32(vdupq_n_u32(NEON_PASS2_R0_E_BASE), w[0]);
    e = vdupq_n_u32(NEON_H4);
    f = vdupq_n_u32(NEON_H5);
    g = vdupq_n_u32(NEON_H6);

    ROUND1(h, a, b, c, d, e, f, g, vaddq_u32(w[1], vdupq_n_u32(neon_k[1])));
    ROUND1(g, h, a, b, c, d, e, f, vaddq_u32(w[2], vdupq_n_u32(neon_k[2])));
    ROUND1(f, g, h, a, b, c, d, e, vaddq_u32(w[3], vdupq_n_u32(neon_k[3])));
    ROUND1(e, f, g, h, a, b, c, d, vaddq_u32(w[4], vdupq_n_u32(neon_k[4])));
    ROUND1(d, e, f, g, h, a, b, c, vaddq_u32(w[5], vdupq_n_u32(neon_k[5])));
    ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(w[6], vdupq_n_u32(neon_k[6])));
    ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(w[7], vdupq_n_u32(neon_k[7])));

    ROUND1(a, b, c, d, e, f, g, h, vdupq_n_u32(neon_k[8] + UINT32_C(0x80000000)));
    ROUND1(h, a, b, c, d, e, f, g, vdupq_n_u32(neon_k[9]));
    ROUND1(g, h, a, b, c, d, e, f, vdupq_n_u32(neon_k[10]));
    ROUND1(f, g, h, a, b, c, d, e, vdupq_n_u32(neon_k[11]));
    ROUND1(e, f, g, h, a, b, c, d, vdupq_n_u32(neon_k[12]));
    ROUND1(d, e, f, g, h, a, b, c, vdupq_n_u32(neon_k[13]));
    ROUND1(c, d, e, f, g, h, a, b, vdupq_n_u32(neon_k[14]));
    ROUND1(b, c, d, e, f, g, h, a, vdupq_n_u32(neon_k[15] + 256));

    /* Sparse Pass 2 rounds 16..31. */
    w[0] = vaddq_u32(w[0], neon_sigma0(w[1]));
    ROUND1(a, b, c, d, e, f, g, h, vaddq_u32(w[0], vdupq_n_u32(neon_k[16])));
    w[1] = vaddq_u32(vaddq_u32(w[1], vdupq_n_u32(NEON_SIGMA1_256)), neon_sigma0(w[2]));
    ROUND1(h, a, b, c, d, e, f, g, vaddq_u32(w[1], vdupq_n_u32(neon_k[17])));
    w[2] = vaddq_u32(vaddq_u32(w[2], neon_sigma0(w[3])), neon_sigma1(w[0]));
    ROUND1(g, h, a, b, c, d, e, f, vaddq_u32(w[2], vdupq_n_u32(neon_k[18])));
    w[3] = vaddq_u32(vaddq_u32(w[3], neon_sigma0(w[4])), neon_sigma1(w[1]));
    ROUND1(f, g, h, a, b, c, d, e, vaddq_u32(w[3], vdupq_n_u32(neon_k[19])));
    w[4] = vaddq_u32(vaddq_u32(w[4], neon_sigma0(w[5])), neon_sigma1(w[2]));
    ROUND1(e, f, g, h, a, b, c, d, vaddq_u32(w[4], vdupq_n_u32(neon_k[20])));
    w[5] = vaddq_u32(vaddq_u32(w[5], neon_sigma0(w[6])), neon_sigma1(w[3]));
    ROUND1(d, e, f, g, h, a, b, c, vaddq_u32(w[5], vdupq_n_u32(neon_k[21])));
    w[6] = vaddq_u32(vaddq_u32(w[6], neon_sigma0(w[7])), vaddq_u32(vdupq_n_u32(256), neon_sigma1(w[4])));
    ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(w[6], vdupq_n_u32(neon_k[22])));
    w[7] = vaddq_u32(vaddq_u32(w[7], vdupq_n_u32(NEON_SIGMA0_0x80000000)), vaddq_u32(w[0], neon_sigma1(w[5])));
    ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(w[7], vdupq_n_u32(neon_k[23])));

    w[8] = vaddq_u32(vaddq_u32(vdupq_n_u32(UINT32_C(0x80000000)), w[1]), neon_sigma1(w[6]));
    ROUND1(a, b, c, d, e, f, g, h, vaddq_u32(w[8], vdupq_n_u32(neon_k[24])));
    w[9] = vaddq_u32(w[2], neon_sigma1(w[7]));
    ROUND1(h, a, b, c, d, e, f, g, vaddq_u32(w[9], vdupq_n_u32(neon_k[25])));
    w[10] = vaddq_u32(w[3], neon_sigma1(w[8]));
    ROUND1(g, h, a, b, c, d, e, f, vaddq_u32(w[10], vdupq_n_u32(neon_k[26])));
    w[11] = vaddq_u32(w[4], neon_sigma1(w[9]));
    ROUND1(f, g, h, a, b, c, d, e, vaddq_u32(w[11], vdupq_n_u32(neon_k[27])));
    w[12] = vaddq_u32(w[5], neon_sigma1(w[10]));
    ROUND1(e, f, g, h, a, b, c, d, vaddq_u32(w[12], vdupq_n_u32(neon_k[28])));
    w[13] = vaddq_u32(w[6], neon_sigma1(w[11]));
    ROUND1(d, e, f, g, h, a, b, c, vaddq_u32(w[13], vdupq_n_u32(neon_k[29])));
    w[14] = vaddq_u32(vaddq_u32(vdupq_n_u32(NEON_SIGMA0_256), w[7]), neon_sigma1(w[12]));
    ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(w[14], vdupq_n_u32(neon_k[30])));
    w[15] = vaddq_u32(vaddq_u32(vdupq_n_u32(256), neon_sigma0(w[0])), vaddq_u32(w[8], neon_sigma1(w[13])));
    ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(w[15], vdupq_n_u32(neon_k[31])));

    FULL1_8_LO(w, 32);
    FULL1_8_HI(w, 40);
    FULL1_8_LO(w, 48);

    FULL1_ROUND(a, b, c, d, e, f, g, h, w,  8, 56);
    FULL1_ROUND(h, a, b, c, d, e, f, g, w,  9, 57);
    FULL1_ROUND(g, h, a, b, c, d, e, f, w, 10, 58);
    FULL1_ROUND(f, g, h, a, b, c, d, e, w, 11, 59);

    /* Round 60 partial update & early target-top check. */
    W_STEP1(w, 12);
    uint32x4_t t1_60 = vaddq_u32(
        vaddq_u32(vaddq_u32(d, vaddq_u32(w[12], vdupq_n_u32(neon_k[60]))),
                  vbslq_u32(a, b, c)),
        neon_sum1(a));
    h = vaddq_u32(h, t1_60);

    uint32x4_t top = vreinterpretq_u32_u8(
        vrev32q_u8(vreinterpretq_u8_u32(vaddq_u32(vdupq_n_u32(NEON_H7), h))));
    uint32x4_t cand = vcleq_u32(top, v_target_top);
    if (__builtin_expect(vmaxvq_u32(cand) != 0, 0)) {
        return finish_and_check_lanes4(a, b, c, d, e, f, g, h,
                                       t1_60, w, nonce_base, stride,
                                       target, hit_nonce, hit_hash);
    }
    return 0;
}

uint64_t sha256d_scan_neon(const struct sha256d_midstate_ctx *ctx,
                           uint32_t nonce, uint32_t count, uint32_t stride,
                           const uint8_t target[32],
                           const atomic_bool *stop_flag,
                           int *hit, uint32_t *hit_nonce, uint8_t hit_hash[32])
{
    uint64_t done = 0;
    const uint32x4_t v_target_top = vdupq_n_u32(sha256d_load_be(target));
    const uint32_t init0[4] = {
        nonce,
        nonce + stride,
        nonce + 2 * stride,
        nonce + 3 * stride,
    };
    const uint32_t init1[4] = {
        nonce + 4 * stride,
        nonce + 5 * stride,
        nonce + 6 * stride,
        nonce + 7 * stride,
    };
    uint32x4_t v_nonce0 = vld1q_u32(init0);
    uint32x4_t v_nonce1 = vld1q_u32(init1);
    const uint32x4_t v_step8 = vdupq_n_u32(8 * stride);
    const uint32_t step8 = 8 * stride;

    *hit = 0;

    while (count - done >= SHA256D_NEON_WIDE_LANES &&
           !atomic_load_explicit(stop_flag, memory_order_relaxed)) {
        done += SHA256D_NEON_WIDE_LANES;
        if (neon_eval8(ctx, v_nonce0, v_nonce1, nonce, stride,
                       v_target_top, target, hit_nonce, hit_hash)) {
            *hit = 1;
            return done;
        }
        nonce += step8;
        v_nonce0 = vaddq_u32(v_nonce0, v_step8);
        v_nonce1 = vaddq_u32(v_nonce1, v_step8);
    }

    if (count - done >= SHA256D_LANES &&
        !atomic_load_explicit(stop_flag, memory_order_relaxed)) {
        done += SHA256D_LANES;
        if (neon_eval4(ctx, v_nonce0, nonce, stride,
                       v_target_top, target, hit_nonce, hit_hash)) {
            *hit = 1;
            return done;
        }
    }

    return done;
}
