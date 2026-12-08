#include "sha256d_internal.h"

#include <arm_neon.h>
#include <string.h>

/*
 * Optimized ARMv8 NEON SHA-256d for Raspberry Pi 4 (BCM2711 / Cortex-A72).
 *
 * Processes 8 nonces per iteration (2x4-lane interleaved) to hide the 18-cycle
 * round latency on Cortex-A72 and saturate both ASIMD pipelines, with a 4-lane
 * fallback for 4..7 leftover nonces. Exploits first-block midstate reuse,
 * precomputed Pass 1 rounds 0..3 and round 4..6 constants, deferred sparse
 * message schedules for fixed padding words in both passes, precomputed Pass 2
 * round 0 and rounds 1..3 constants, partial Pass 2 rounds 57..60, and round-60
 * early target-top rejection.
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

#define K4(v) { (v), (v), (v), (v) }

static const uint32x4_t neon_vk[64] = {
    K4(0x428a2f98), K4(0x71374491), K4(0xb5c0fbcf), K4(0xe9b5dba5),
    K4(0x3956c25b), K4(0x59f111f1), K4(0x923f82a4), K4(0xab1c5ed5),
    K4(0xd807aa98), K4(0x12835b01), K4(0x243185be), K4(0x550c7dc3),
    K4(0x72be5d74), K4(0x80deb1fe), K4(0x9bdc06a7), K4(0xc19bf174),
    K4(0xe49b69c1), K4(0xefbe4786), K4(0x0fc19dc6), K4(0x240ca1cc),
    K4(0x2de92c6f), K4(0x4a7484aa), K4(0x5cb0a9dc), K4(0x76f988da),
    K4(0x983e5152), K4(0xa831c66d), K4(0xb00327c8), K4(0xbf597fc7),
    K4(0xc6e00bf3), K4(0xd5a79147), K4(0x06ca6351), K4(0x14292967),
    K4(0x27b70a85), K4(0x2e1b2138), K4(0x4d2c6dfc), K4(0x53380d13),
    K4(0x650a7354), K4(0x766a0abb), K4(0x81c2c92e), K4(0x92722c85),
    K4(0xa2bfe8a1), K4(0xa81a664b), K4(0xc24b8b70), K4(0xc76c51a3),
    K4(0xd192e819), K4(0xd6990624), K4(0xf40e3585), K4(0x106aa070),
    K4(0x19a4c116), K4(0x1e376c08), K4(0x2748774c), K4(0x34b0bcb5),
    K4(0x391c0cb3), K4(0x4ed8aa4a), K4(0x5b9cca4f), K4(0x682e6ff3),
    K4(0x748f82ee), K4(0x78a5636f), K4(0x84c87814), K4(0x8cc70208),
    K4(0x90befffa), K4(0xa4506ceb), K4(0xbef9a3f7), K4(0xc67178f2),
};

#undef K4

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

/*
 * On Cortex-A72, ASIMD SRI executes at half throughput (2 cycles vs 1 cycle for
 * SHL/USHR). Using SHL+USHR+EOR for Sum0/Sum1 cuts shift cycles by 33% on the
 * critical path while keeping Sigma0/Sigma1 on SRI so the unrolled 8-way kernel
 * fits inside the 48 KiB L1 instruction cache.
 */
static inline uint32x4_t neon_sum0(uint32x4_t x)
{
    uint32x4_t a = veorq_u32(vshrq_n_u32(x, 2), vshrq_n_u32(x, 13));
    uint32x4_t b = veorq_u32(vshlq_n_u32(x, 30), vshlq_n_u32(x, 19));
    uint32x4_t c = veorq_u32(vshrq_n_u32(x, 22), vshlq_n_u32(x, 10));
    return veorq_u32(veorq_u32(a, b), c);
}

static inline uint32x4_t neon_sum1(uint32x4_t x)
{
    uint32x4_t a = veorq_u32(vshrq_n_u32(x, 6), vshrq_n_u32(x, 11));
    uint32x4_t b = veorq_u32(vshlq_n_u32(x, 26), vshlq_n_u32(x, 21));
    uint32x4_t c = veorq_u32(vshrq_n_u32(x, 25), vshlq_n_u32(x, 7));
    return veorq_u32(veorq_u32(a, b), c);
}

static inline uint32x4_t neon_w_next(uint32x4_t w0, uint32x4_t w1,
                                     uint32x4_t w9, uint32x4_t w14)
{
    return vaddq_u32(vaddq_u32(w0, neon_sigma0(w1)),
                     vaddq_u32(w9, neon_sigma1(w14)));
}

/*
 * Single 4-lane SHA-256 round. Updates (d, h) in place to become next (e, a).
 * Majority uses BSL(b ^ c, a, b) so (b ^ c) is ready before a arrives, and t1
 * is re-associated so (h + wk + ch) overlaps with sum1(e).
 */
#define ROUND1(a, b, c, d, e, f, g, h, wk) do { \
    uint32x4_t _ch = vbslq_u32((e), (f), (g)); \
    uint32x4_t _t1 = vaddq_u32(vaddq_u32((h), (wk)), _ch); \
    _t1 = vaddq_u32(_t1, neon_sum1(e)); \
    uint32x4_t _maj = vbslq_u32(veorq_u32((b), (c)), (a), (b)); \
    (d) = vaddq_u32((d), _t1); \
    (h) = vaddq_u32(_t1, vaddq_u32(neon_sum0(a), _maj)); \
} while (0)

/* 4-lane round when (h + wk) is already folded into hwk. */
#define ROUND1_HK(a, b, c, d, e, f, g, h, hwk) do { \
    uint32x4_t _ch = vbslq_u32((e), (f), (g)); \
    uint32x4_t _t1 = vaddq_u32(vaddq_u32((hwk), _ch), neon_sum1(e)); \
    uint32x4_t _maj = vbslq_u32(veorq_u32((b), (c)), (a), (b)); \
    (d) = vaddq_u32((d), _t1); \
    (h) = vaddq_u32(_t1, vaddq_u32(neon_sum0(a), _maj)); \
} while (0)

/* 4-lane round when (h + wk) and (b ^ c) are both precomputed. */
#define ROUND1_HK_BC(a, b, d, e, f, g, h, hwk, bc_xor) do { \
    uint32x4_t _ch = vbslq_u32((e), (f), (g)); \
    uint32x4_t _t1 = vaddq_u32(vaddq_u32((hwk), _ch), neon_sum1(e)); \
    uint32x4_t _maj = vbslq_u32((bc_xor), (a), (b)); \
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
    uint32x4_t _mj0 = vbslq_u32(veorq_u32((b0), (c0)), (a0), (b0)); \
    uint32x4_t _mj1 = vbslq_u32(veorq_u32((b1), (c1)), (a1), (b1)); \
    (d0) = vaddq_u32((d0), _t10); \
    (d1) = vaddq_u32((d1), _t11); \
    uint32x4_t _s00 = neon_sum0(a0); \
    uint32x4_t _s01 = neon_sum0(a1); \
    (h0) = vaddq_u32(_t10, vaddq_u32(_s00, _mj0)); \
    (h1) = vaddq_u32(_t11, vaddq_u32(_s01, _mj1)); \
} while (0)

/* 8-lane round when (h + wk) is already folded into hwk0/hwk1. */
#define ROUND2_HK(a0,b0,c0,d0,e0,f0,g0,h0, hwk0, a1,b1,c1,d1,e1,f1,g1,h1, hwk1) do { \
    uint32x4_t _ch0 = vbslq_u32((e0), (f0), (g0)); \
    uint32x4_t _ch1 = vbslq_u32((e1), (f1), (g1)); \
    uint32x4_t _t10 = vaddq_u32((hwk0), _ch0); \
    uint32x4_t _t11 = vaddq_u32((hwk1), _ch1); \
    uint32x4_t _s10 = neon_sum1(e0); \
    uint32x4_t _s11 = neon_sum1(e1); \
    _t10 = vaddq_u32(_t10, _s10); \
    _t11 = vaddq_u32(_t11, _s11); \
    uint32x4_t _mj0 = vbslq_u32(veorq_u32((b0), (c0)), (a0), (b0)); \
    uint32x4_t _mj1 = vbslq_u32(veorq_u32((b1), (c1)), (a1), (b1)); \
    (d0) = vaddq_u32((d0), _t10); \
    (d1) = vaddq_u32((d1), _t11); \
    uint32x4_t _s00 = neon_sum0(a0); \
    uint32x4_t _s01 = neon_sum0(a1); \
    (h0) = vaddq_u32(_t10, vaddq_u32(_s00, _mj0)); \
    (h1) = vaddq_u32(_t11, vaddq_u32(_s01, _mj1)); \
} while (0)

/* 8-lane round when (h + wk) and (b ^ c) are both precomputed. */
#define ROUND2_HK_BC(a0,b0,d0,e0,f0,g0,h0, hwk0, a1,b1,d1,e1,f1,g1,h1, hwk1, bc_xor) do { \
    uint32x4_t _ch0 = vbslq_u32((e0), (f0), (g0)); \
    uint32x4_t _ch1 = vbslq_u32((e1), (f1), (g1)); \
    uint32x4_t _t10 = vaddq_u32((hwk0), _ch0); \
    uint32x4_t _t11 = vaddq_u32((hwk1), _ch1); \
    uint32x4_t _s10 = neon_sum1(e0); \
    uint32x4_t _s11 = neon_sum1(e1); \
    _t10 = vaddq_u32(_t10, _s10); \
    _t11 = vaddq_u32(_t11, _s11); \
    uint32x4_t _mj0 = vbslq_u32((bc_xor), (a0), (b0)); \
    uint32x4_t _mj1 = vbslq_u32((bc_xor), (a1), (b1)); \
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

/*
 * Partial Pass 2 rounds 57..60: computes only the E/T1 chain needed for the
 * round-60 top-word check, storing T1 into the dead h slot for cold recovery.
 */
#define PARTIAL1_ROUND(d, e, f, g, h, w, s, k_val) do { \
    W_STEP1((w), (s)); \
    uint32x4_t _ch = vbslq_u32((e), (f), (g)); \
    uint32x4_t _t1 = vaddq_u32(vaddq_u32((h), vaddq_u32((w)[(s)], vdupq_n_u32((k_val)))), _ch); \
    _t1 = vaddq_u32(_t1, neon_sum1(e)); \
    (d) = vaddq_u32((d), _t1); \
    (h) = _t1; \
} while (0)

#define PARTIAL2_ROUND(d0,e0,f0,g0,h0, d1,e1,f1,g1,h1, w0, w1, s, k_val) do { \
    uint32x4_t _k = vdupq_n_u32((k_val)); \
    W_STEP1((w0), (s)); \
    W_STEP1((w1), (s)); \
    uint32x4_t _ch0 = vbslq_u32((e0), (f0), (g0)); \
    uint32x4_t _ch1 = vbslq_u32((e1), (f1), (g1)); \
    uint32x4_t _t10 = vaddq_u32(vaddq_u32((h0), vaddq_u32((w0)[(s)], _k)), _ch0); \
    uint32x4_t _t11 = vaddq_u32(vaddq_u32((h1), vaddq_u32((w1)[(s)], _k)), _ch1); \
    uint32x4_t _s10 = neon_sum1(e0); \
    uint32x4_t _s11 = neon_sum1(e1); \
    _t10 = vaddq_u32(_t10, _s10); \
    _t11 = vaddq_u32(_t11, _s11); \
    (d0) = vaddq_u32((d0), _t10); \
    (d1) = vaddq_u32((d1), _t11); \
    (h0) = _t10; \
    (h1) = _t11; \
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
 * check (bswap32(state[7]) <= target_top). Reconstructs A57..A61 from saved
 * T1 values, completes rounds 61..63 in NEON, extracts the full digests, and
 * checks meets_target in ascending lane order (0..3). Returns non-zero if
 * on_hit requests an early stop.
 */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static int finish_and_check_lanes4(uint32x4_t a, uint32x4_t b, uint32x4_t c, uint32x4_t d,
                                   uint32x4_t e, uint32x4_t f, uint32x4_t g, uint32x4_t h,
                                   const uint32x4_t w_in[16],
                                   uint32_t nonce_base, uint32_t stride,
                                   const uint8_t target[32],
                                   sha256d_hit_cb on_hit, void *hit_user)
{
    uint32x4_t w[16];
    memcpy(w, w_in, sizeof(w));

    /*
     * Inputs: a=E60, b=E59, c=E58, d=T1_60+H7, e=T1_59, f=T1_58, g=T1_57, h=E61+H7.
     * Recover A57..C57 using E_{r+1} = D_r + T1_r, then compute A58..A61.
     */
    const uint32x4_t v_h7 = vdupq_n_u32(SHA256D_H7);
    uint32x4_t a57 = vsubq_u32(h, d);
    uint32x4_t b57 = vsubq_u32(a, e);
    uint32x4_t c57 = vsubq_u32(b, f);
    h = vsubq_u32(h, v_h7);
    d = vsubq_u32(d, v_h7);

    uint32x4_t a58 = vaddq_u32(g, vaddq_u32(neon_sum0(a57),
                                            vbslq_u32(veorq_u32(b57, c57), a57, b57)));
    uint32x4_t a59 = vaddq_u32(f, vaddq_u32(neon_sum0(a58),
                                            vbslq_u32(veorq_u32(a57, b57), a58, a57)));
    uint32x4_t a60 = vaddq_u32(e, vaddq_u32(neon_sum0(a59),
                                            vbslq_u32(veorq_u32(a58, a57), a59, a58)));
    uint32x4_t a61 = vaddq_u32(d, vaddq_u32(neon_sum0(a60),
                                            vbslq_u32(veorq_u32(a59, a58), a60, a59)));

    /* State entering round 61: tuple (d, e, f, g, h, a, b, c) = (A61..H61). */
    d = a61;
    e = a60;
    f = a59;
    g = a58;

    /* Rounds 61..63. */
    FULL1_ROUND(d, e, f, g, h, a, b, c, w, 13, 61);
    FULL1_ROUND(c, d, e, f, g, h, a, b, w, 14, 62);
    FULL1_ROUND(b, c, d, e, f, g, h, a, w, 15, 63);

    uint32_t words[8][SHA256D_LANES];
    vst1q_u32(words[0], vaddq_u32(vdupq_n_u32(SHA256D_H0), a));
    vst1q_u32(words[1], vaddq_u32(vdupq_n_u32(SHA256D_H1), b));
    vst1q_u32(words[2], vaddq_u32(vdupq_n_u32(SHA256D_H2), c));
    vst1q_u32(words[3], vaddq_u32(vdupq_n_u32(SHA256D_H3), d));
    vst1q_u32(words[4], vaddq_u32(vdupq_n_u32(SHA256D_H4), e));
    vst1q_u32(words[5], vaddq_u32(vdupq_n_u32(SHA256D_H5), f));
    vst1q_u32(words[6], vaddq_u32(vdupq_n_u32(SHA256D_H6), g));
    vst1q_u32(words[7], vaddq_u32(v_h7, h));

    for (unsigned lane = 0; lane < SHA256D_LANES; ++lane) {
        uint8_t digest[32];
        for (unsigned i = 0; i < 8; ++i)
            sha256d_store_be(digest + 4 * i, words[i][lane]);
        if (neon_meets_target(digest, target)) {
            if (on_hit(hit_user, nonce_base + lane * stride, digest))
                return 1;
        }
    }
    return 0;
}

static inline int neon_eval8(const struct sha256d_midstate_ctx *ctx,
                             uint32x4_t v_nonce0, uint32x4_t v_nonce1,
                             uint32_t nonce_base, uint32_t stride,
                             uint32x4_t v_target_top, const uint8_t target[32],
                             sha256d_hit_cb on_hit, void *hit_user)
{
    uint32x4_t w0[16], w1[16];

    const uint32x4_t w3_0 = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(v_nonce0)));
    const uint32x4_t w3_1 = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(v_nonce1)));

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
    uint32x4_t d0 = vdupq_n_u32(0), d1 = d0;

    /* Pass 1 rounds 4..17: fixed padding and precomputed W[16..17] folded into constants. */
    {
        uint32x4_t kc;
        kc = vdupq_n_u32(ctx->r4_hk);
        ROUND2_HK_BC(e0,f0,h0,a0,b0,c0,d0, kc, e1,f1,h1,a1,b1,c1,d1, kc,
                     vdupq_n_u32(ctx->r4_bc_xor));
        kc = vdupq_n_u32(ctx->r5_hk);
        ROUND2_HK(d0,e0,f0,g0,h0,a0,b0,c0, kc, d1,e1,f1,g1,h1,a1,b1,c1, kc);
        kc = vdupq_n_u32(ctx->r6_hk);
        ROUND2_HK(c0,d0,e0,f0,g0,h0,a0,b0, kc, c1,d1,e1,f1,g1,h1,a1,b1, kc);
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

        kc = vdupq_n_u32(ctx->w16_k16);
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, kc, a1,b1,c1,d1,e1,f1,g1,h1, kc);
        kc = vdupq_n_u32(ctx->w17_k17);
        ROUND2(h0,a0,b0,c0,d0,e0,f0,g0, kc, h1,a1,b1,c1,d1,e1,f1,g1, kc);
    }

    /* Pass 1 rounds 18..33: deferred sparse message schedule (W[5..14] == 0). */
    {
        uint32x4_t kc, c_pad, t0, t1;

        t0 = neon_sigma0(w3_0);
        t1 = neon_sigma0(w3_1);
        c_pad = vdupq_n_u32(ctx->w18_base);
        w0[2] = vaddq_u32(c_pad, t0);
        w1[2] = vaddq_u32(c_pad, t1);
        kc = vdupq_n_u32(ctx->w18_k18);
        ROUND2(g0,h0,a0,b0,c0,d0,e0,f0, vaddq_u32(kc, t0),
               g1,h1,a1,b1,c1,d1,e1,f1, vaddq_u32(kc, t1));

        c_pad = vdupq_n_u32(ctx->w19_base);
        w0[3] = vaddq_u32(c_pad, w3_0);
        w1[3] = vaddq_u32(c_pad, w3_1);
        kc = vdupq_n_u32(ctx->w19_k19);
        ROUND2(f0,g0,h0,a0,b0,c0,d0,e0, vaddq_u32(kc, w3_0),
               f1,g1,h1,a1,b1,c1,d1,e1, vaddq_u32(kc, w3_1));

        t0 = neon_sigma1(w0[2]);
        t1 = neon_sigma1(w1[2]);
        c_pad = vdupq_n_u32(UINT32_C(0x80000000));
        w0[4] = vaddq_u32(c_pad, t0);
        w1[4] = vaddq_u32(c_pad, t1);
        kc = vdupq_n_u32(neon_k[20] + UINT32_C(0x80000000));
        ROUND2(e0,f0,g0,h0,a0,b0,c0,d0, vaddq_u32(kc, t0),
               e1,f1,g1,h1,a1,b1,c1,d1, vaddq_u32(kc, t1));

        w0[5] = neon_sigma1(w0[3]);
        w1[5] = neon_sigma1(w1[3]);
        kc = vdupq_n_u32(neon_k[21]);
        ROUND2(d0,e0,f0,g0,h0,a0,b0,c0, vaddq_u32(w0[5], kc),
               d1,e1,f1,g1,h1,a1,b1,c1, vaddq_u32(w1[5], kc));

        t0 = neon_sigma1(w0[4]);
        t1 = neon_sigma1(w1[4]);
        c_pad = vdupq_n_u32(640);
        w0[6] = vaddq_u32(c_pad, t0);
        w1[6] = vaddq_u32(c_pad, t1);
        kc = vdupq_n_u32(neon_k[22] + 640);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, vaddq_u32(kc, t0),
               c1,d1,e1,f1,g1,h1,a1,b1, vaddq_u32(kc, t1));

        t0 = neon_sigma1(w0[5]);
        t1 = neon_sigma1(w1[5]);
        c_pad = vdupq_n_u32(ctx->w16);
        w0[7] = vaddq_u32(c_pad, t0);
        w1[7] = vaddq_u32(c_pad, t1);
        kc = vdupq_n_u32(ctx->w16_k23);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, vaddq_u32(kc, t0),
               b1,c1,d1,e1,f1,g1,h1,a1, vaddq_u32(kc, t1));

        t0 = neon_sigma1(w0[6]);
        t1 = neon_sigma1(w1[6]);
        c_pad = vdupq_n_u32(ctx->w17);
        w0[8] = vaddq_u32(c_pad, t0);
        w1[8] = vaddq_u32(c_pad, t1);
        kc = vdupq_n_u32(ctx->w17_k24);
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, vaddq_u32(kc, t0),
               a1,b1,c1,d1,e1,f1,g1,h1, vaddq_u32(kc, t1));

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

        t0 = vaddq_u32(w0[7], neon_sigma1(w0[12]));
        t1 = vaddq_u32(w1[7], neon_sigma1(w1[12]));
        c_pad = vdupq_n_u32(SHA256D_SIGMA0_640);
        w0[14] = vaddq_u32(c_pad, t0);
        w1[14] = vaddq_u32(c_pad, t1);
        kc = vdupq_n_u32(neon_k[30] + SHA256D_SIGMA0_640);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, vaddq_u32(kc, t0),
               c1,d1,e1,f1,g1,h1,a1,b1, vaddq_u32(kc, t1));

        t0 = vaddq_u32(w0[8], neon_sigma1(w0[13]));
        t1 = vaddq_u32(w1[8], neon_sigma1(w1[13]));
        c_pad = vdupq_n_u32(ctx->w31_base);
        w0[15] = vaddq_u32(c_pad, t0);
        w1[15] = vaddq_u32(c_pad, t1);
        kc = vdupq_n_u32(ctx->w31_k31);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, vaddq_u32(kc, t0),
               b1,c1,d1,e1,f1,g1,h1,a1, vaddq_u32(kc, t1));

        t0 = vaddq_u32(w0[9], neon_sigma1(w0[14]));
        t1 = vaddq_u32(w1[9], neon_sigma1(w1[14]));
        c_pad = vdupq_n_u32(ctx->w32_base);
        w0[0] = vaddq_u32(c_pad, t0);
        w1[0] = vaddq_u32(c_pad, t1);
        kc = vdupq_n_u32(ctx->w32_k32);
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, vaddq_u32(kc, t0),
               a1,b1,c1,d1,e1,f1,g1,h1, vaddq_u32(kc, t1));

        c_pad = vdupq_n_u32(ctx->w17);
        w0[1] = neon_w_next(c_pad, w0[2], w0[10], w0[15]);
        w1[1] = neon_w_next(c_pad, w1[2], w1[10], w1[15]);
        kc = vdupq_n_u32(neon_k[33]);
        ROUND2(h0,a0,b0,c0,d0,e0,f0,g0, vaddq_u32(w0[1], kc),
               h1,a1,b1,c1,d1,e1,f1,g1, vaddq_u32(w1[1], kc));
    }

    /* Pass 1 rounds 34..63: full message schedule. */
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
        uint32x4_t r0a = vdupq_n_u32(SHA256D_PASS2_R0_A_BASE);
        uint32x4_t r0e = vdupq_n_u32(SHA256D_PASS2_R0_E_BASE);
        h0 = vaddq_u32(r0a, w0[0]); h1 = vaddq_u32(r0a, w1[0]);
        a0 = vdupq_n_u32(SHA256D_H0); a1 = a0;
        b0 = vdupq_n_u32(SHA256D_H1); b1 = b0;
        c0 = vdupq_n_u32(SHA256D_H2); c1 = c0;
        d0 = vaddq_u32(r0e, w0[0]); d1 = vaddq_u32(r0e, w1[0]);
        e0 = vdupq_n_u32(SHA256D_H4); e1 = e0;
        f0 = vdupq_n_u32(SHA256D_H5); f1 = f0;
        g0 = vdupq_n_u32(0);          g1 = g0;
    }

    /* Pass 2 rounds 1..15: H6+K1..H4+K3 and constant padding W[8..15] folded into K. */
    {
        uint32x4_t kc;
        kc = vdupq_n_u32(SHA256D_PASS2_R1_HK);
        ROUND2_HK_BC(h0,a0,c0,d0,e0,f0,g0, vaddq_u32(kc, w0[1]),
                     h1,a1,c1,d1,e1,f1,g1, vaddq_u32(kc, w1[1]),
                     vdupq_n_u32(SHA256D_PASS2_R1_BC_XOR));
        kc = vdupq_n_u32(SHA256D_PASS2_R2_HK);
        ROUND2_HK(g0,h0,a0,b0,c0,d0,e0,f0, vaddq_u32(kc, w0[2]),
                  g1,h1,a1,b1,c1,d1,e1,f1, vaddq_u32(kc, w1[2]));
        kc = vdupq_n_u32(SHA256D_PASS2_R3_HK);
        ROUND2_HK(f0,g0,h0,a0,b0,c0,d0,e0, vaddq_u32(kc, w0[3]),
                  f1,g1,h1,a1,b1,c1,d1,e1, vaddq_u32(kc, w1[3]));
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

        kc = vdupq_n_u32(SHA256D_PASS2_K8_W8);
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
        kc = vdupq_n_u32(SHA256D_PASS2_K15_W15);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, kc, b1,c1,d1,e1,f1,g1,h1,a1, kc);
    }

    /* Pass 2 rounds 16..31: sparse message schedule. */
    {
        uint32x4_t kc, c_pad, t0, t1;

        w0[0] = vaddq_u32(w0[0], neon_sigma0(w0[1]));
        w1[0] = vaddq_u32(w1[0], neon_sigma0(w1[1]));
        kc = vdupq_n_u32(neon_k[16]);
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, vaddq_u32(w0[0], kc),
               a1,b1,c1,d1,e1,f1,g1,h1, vaddq_u32(w1[0], kc));

        t0 = vaddq_u32(w0[1], neon_sigma0(w0[2]));
        t1 = vaddq_u32(w1[1], neon_sigma0(w1[2]));
        c_pad = vdupq_n_u32(SHA256D_SIGMA1_256);
        w0[1] = vaddq_u32(t0, c_pad);
        w1[1] = vaddq_u32(t1, c_pad);
        kc = vdupq_n_u32(neon_k[17] + SHA256D_SIGMA1_256);
        ROUND2(h0,a0,b0,c0,d0,e0,f0,g0, vaddq_u32(t0, kc),
               h1,a1,b1,c1,d1,e1,f1,g1, vaddq_u32(t1, kc));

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

        t0 = vaddq_u32(vaddq_u32(w0[6], neon_sigma0(w0[7])), neon_sigma1(w0[4]));
        t1 = vaddq_u32(vaddq_u32(w1[6], neon_sigma0(w1[7])), neon_sigma1(w1[4]));
        c_pad = vdupq_n_u32(256);
        w0[6] = vaddq_u32(t0, c_pad);
        w1[6] = vaddq_u32(t1, c_pad);
        kc = vdupq_n_u32(neon_k[22] + 256);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, vaddq_u32(t0, kc),
               c1,d1,e1,f1,g1,h1,a1,b1, vaddq_u32(t1, kc));

        t0 = vaddq_u32(vaddq_u32(w0[7], w0[0]), neon_sigma1(w0[5]));
        t1 = vaddq_u32(vaddq_u32(w1[7], w1[0]), neon_sigma1(w1[5]));
        c_pad = vdupq_n_u32(SHA256D_SIGMA0_0x80000000);
        w0[7] = vaddq_u32(t0, c_pad);
        w1[7] = vaddq_u32(t1, c_pad);
        kc = vdupq_n_u32(neon_k[23] + SHA256D_SIGMA0_0x80000000);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, vaddq_u32(t0, kc),
               b1,c1,d1,e1,f1,g1,h1,a1, vaddq_u32(t1, kc));

        t0 = vaddq_u32(w0[1], neon_sigma1(w0[6]));
        t1 = vaddq_u32(w1[1], neon_sigma1(w1[6]));
        c_pad = vdupq_n_u32(UINT32_C(0x80000000));
        w0[8] = vaddq_u32(t0, c_pad);
        w1[8] = vaddq_u32(t1, c_pad);
        kc = vdupq_n_u32(neon_k[24] + UINT32_C(0x80000000));
        ROUND2(a0,b0,c0,d0,e0,f0,g0,h0, vaddq_u32(t0, kc),
               a1,b1,c1,d1,e1,f1,g1,h1, vaddq_u32(t1, kc));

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

        t0 = vaddq_u32(w0[7], neon_sigma1(w0[12]));
        t1 = vaddq_u32(w1[7], neon_sigma1(w1[12]));
        c_pad = vdupq_n_u32(SHA256D_SIGMA0_256);
        w0[14] = vaddq_u32(t0, c_pad);
        w1[14] = vaddq_u32(t1, c_pad);
        kc = vdupq_n_u32(neon_k[30] + SHA256D_SIGMA0_256);
        ROUND2(c0,d0,e0,f0,g0,h0,a0,b0, vaddq_u32(t0, kc),
               c1,d1,e1,f1,g1,h1,a1,b1, vaddq_u32(t1, kc));

        t0 = vaddq_u32(neon_sigma0(w0[0]), vaddq_u32(w0[8], neon_sigma1(w0[13])));
        t1 = vaddq_u32(neon_sigma0(w1[0]), vaddq_u32(w1[8], neon_sigma1(w1[13])));
        c_pad = vdupq_n_u32(256);
        w0[15] = vaddq_u32(t0, c_pad);
        w1[15] = vaddq_u32(t1, c_pad);
        kc = vdupq_n_u32(neon_k[31] + 256);
        ROUND2(b0,c0,d0,e0,f0,g0,h0,a0, vaddq_u32(t0, kc),
               b1,c1,d1,e1,f1,g1,h1,a1, vaddq_u32(t1, kc));
    }

    /* Pass 2 rounds 32..56. */
    FULL2_8_LO(w0, w1, 32);
    FULL2_8_HI(w0, w1, 40);
    FULL2_8_LO(w0, w1, 48);
    FULL2_ROUND(a0,b0,c0,d0,e0,f0,g0,h0, a1,b1,c1,d1,e1,f1,g1,h1, w0, w1, 8, 56);

    /*
     * Pass 2 rounds 57..60 partial updates: skip Sum0/Maj/a-update on the hot
     * path. H7 is folded into K[60], so h0/h1 become state[7] directly.
     */
    PARTIAL2_ROUND(c0,d0,e0,f0,g0, c1,d1,e1,f1,g1, w0, w1,  9, neon_k[57]);
    PARTIAL2_ROUND(b0,c0,d0,e0,f0, b1,c1,d1,e1,f1, w0, w1, 10, neon_k[58]);
    PARTIAL2_ROUND(a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, w0, w1, 11, neon_k[59]);
    PARTIAL2_ROUND(h0,a0,b0,c0,d0, h1,a1,b1,c1,d1, w0, w1, 12, SHA256D_PASS2_K60_H7);

    {
        uint32x4_t top0 = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(h0)));
        uint32x4_t top1 = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(h1)));
        uint32x4_t cand0 = vcleq_u32(top0, v_target_top);
        uint32x4_t cand1 = vcleq_u32(top1, v_target_top);

        if (__builtin_expect(vmaxvq_u32(vorrq_u32(cand0, cand1)) != 0, 0)) {
            if (vmaxvq_u32(cand0) != 0) {
                uint32x4_t w_cold[16] = {
                    w0[0],  w0[1],  w0[2],  w0[3],  w0[4],  w0[5],  w0[6],  w0[7],
                    w0[8],  w0[9],  w0[10], w0[11], w0[12], w0[13], w0[14], w0[15],
                };
                if (finish_and_check_lanes4(a0, b0, c0, d0, e0, f0, g0, h0,
                                            w_cold, nonce_base, stride,
                                            target, on_hit, hit_user))
                    return 1;
            }
            if (vmaxvq_u32(cand1) != 0) {
                uint32x4_t w_cold[16] = {
                    w1[0],  w1[1],  w1[2],  w1[3],  w1[4],  w1[5],  w1[6],  w1[7],
                    w1[8],  w1[9],  w1[10], w1[11], w1[12], w1[13], w1[14], w1[15],
                };
                if (finish_and_check_lanes4(a1, b1, c1, d1, e1, f1, g1, h1,
                                            w_cold, nonce_base + 4 * stride, stride,
                                            target, on_hit, hit_user))
                    return 1;
            }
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
                      sha256d_hit_cb on_hit, void *hit_user)
{
    uint32x4_t w[16];
    const uint32x4_t w3 = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(v_nonce)));

    /* Pass 1 state entering round 4: tuple (e, f, g, h, a, b, c, d). */
    uint32x4_t e = vaddq_u32(vdupq_n_u32(ctx->r3_a_base), w3);
    uint32x4_t f = vdupq_n_u32(ctx->state3[0]);
    uint32x4_t g = vdupq_n_u32(ctx->state3[1]);
    uint32x4_t h = vdupq_n_u32(ctx->state3[2]);
    uint32x4_t a = vaddq_u32(vdupq_n_u32(ctx->r3_e_base), w3);
    uint32x4_t b = vdupq_n_u32(ctx->state3[4]);
    uint32x4_t c = vdupq_n_u32(ctx->state3[5]);
    uint32x4_t d = vdupq_n_u32(0);

    ROUND1_HK_BC(e, f, h, a, b, c, d, vdupq_n_u32(ctx->r4_hk), vdupq_n_u32(ctx->r4_bc_xor));
    ROUND1_HK(d, e, f, g, h, a, b, c, vdupq_n_u32(ctx->r5_hk));
    ROUND1_HK(c, d, e, f, g, h, a, b, vdupq_n_u32(ctx->r6_hk));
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

    /* Deferred sparse Pass 1 rounds 18..33. */
    {
        uint32x4_t t;
        t = neon_sigma0(w3);
        w[2] = vaddq_u32(vdupq_n_u32(ctx->w18_base), t);
        ROUND1(g, h, a, b, c, d, e, f, vaddq_u32(vdupq_n_u32(ctx->w18_k18), t));

        w[3] = vaddq_u32(vdupq_n_u32(ctx->w19_base), w3);
        ROUND1(f, g, h, a, b, c, d, e, vaddq_u32(vdupq_n_u32(ctx->w19_k19), w3));

        t = neon_sigma1(w[2]);
        w[4] = vaddq_u32(vdupq_n_u32(UINT32_C(0x80000000)), t);
        ROUND1(e, f, g, h, a, b, c, d, vaddq_u32(vdupq_n_u32(neon_k[20] + UINT32_C(0x80000000)), t));

        w[5] = neon_sigma1(w[3]);
        ROUND1(d, e, f, g, h, a, b, c, vaddq_u32(w[5], vdupq_n_u32(neon_k[21])));

        t = neon_sigma1(w[4]);
        w[6] = vaddq_u32(vdupq_n_u32(640), t);
        ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(vdupq_n_u32(neon_k[22] + 640), t));

        t = neon_sigma1(w[5]);
        w[7] = vaddq_u32(vdupq_n_u32(ctx->w16), t);
        ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(vdupq_n_u32(ctx->w16_k23), t));

        t = neon_sigma1(w[6]);
        w[8] = vaddq_u32(vdupq_n_u32(ctx->w17), t);
        ROUND1(a, b, c, d, e, f, g, h, vaddq_u32(vdupq_n_u32(ctx->w17_k24), t));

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

        t = vaddq_u32(w[7], neon_sigma1(w[12]));
        w[14] = vaddq_u32(vdupq_n_u32(SHA256D_SIGMA0_640), t);
        ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(vdupq_n_u32(neon_k[30] + SHA256D_SIGMA0_640), t));

        t = vaddq_u32(w[8], neon_sigma1(w[13]));
        w[15] = vaddq_u32(vdupq_n_u32(ctx->w31_base), t);
        ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(vdupq_n_u32(ctx->w31_k31), t));

        t = vaddq_u32(w[9], neon_sigma1(w[14]));
        w[0] = vaddq_u32(vdupq_n_u32(ctx->w32_base), t);
        ROUND1(a, b, c, d, e, f, g, h, vaddq_u32(vdupq_n_u32(ctx->w32_k32), t));

        w[1] = neon_w_next(vdupq_n_u32(ctx->w17), w[2], w[10], w[15]);
        ROUND1(h, a, b, c, d, e, f, g, vaddq_u32(w[1], vdupq_n_u32(neon_k[33])));
    }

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
    h = vaddq_u32(vdupq_n_u32(SHA256D_PASS2_R0_A_BASE), w[0]);
    a = vdupq_n_u32(SHA256D_H0);
    b = vdupq_n_u32(SHA256D_H1);
    c = vdupq_n_u32(SHA256D_H2);
    d = vaddq_u32(vdupq_n_u32(SHA256D_PASS2_R0_E_BASE), w[0]);
    e = vdupq_n_u32(SHA256D_H4);
    f = vdupq_n_u32(SHA256D_H5);
    g = vdupq_n_u32(0);

    ROUND1_HK_BC(h, a, c, d, e, f, g,
                 vaddq_u32(vdupq_n_u32(SHA256D_PASS2_R1_HK), w[1]),
                 vdupq_n_u32(SHA256D_PASS2_R1_BC_XOR));
    ROUND1_HK(g, h, a, b, c, d, e, f, vaddq_u32(vdupq_n_u32(SHA256D_PASS2_R2_HK), w[2]));
    ROUND1_HK(f, g, h, a, b, c, d, e, vaddq_u32(vdupq_n_u32(SHA256D_PASS2_R3_HK), w[3]));
    ROUND1(e, f, g, h, a, b, c, d, vaddq_u32(w[4], vdupq_n_u32(neon_k[4])));
    ROUND1(d, e, f, g, h, a, b, c, vaddq_u32(w[5], vdupq_n_u32(neon_k[5])));
    ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(w[6], vdupq_n_u32(neon_k[6])));
    ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(w[7], vdupq_n_u32(neon_k[7])));

    ROUND1(a, b, c, d, e, f, g, h, vdupq_n_u32(SHA256D_PASS2_K8_W8));
    ROUND1(h, a, b, c, d, e, f, g, vdupq_n_u32(neon_k[9]));
    ROUND1(g, h, a, b, c, d, e, f, vdupq_n_u32(neon_k[10]));
    ROUND1(f, g, h, a, b, c, d, e, vdupq_n_u32(neon_k[11]));
    ROUND1(e, f, g, h, a, b, c, d, vdupq_n_u32(neon_k[12]));
    ROUND1(d, e, f, g, h, a, b, c, vdupq_n_u32(neon_k[13]));
    ROUND1(c, d, e, f, g, h, a, b, vdupq_n_u32(neon_k[14]));
    ROUND1(b, c, d, e, f, g, h, a, vdupq_n_u32(SHA256D_PASS2_K15_W15));

    /* Sparse Pass 2 rounds 16..31. */
    {
        uint32x4_t t;
        w[0] = vaddq_u32(w[0], neon_sigma0(w[1]));
        ROUND1(a, b, c, d, e, f, g, h, vaddq_u32(w[0], vdupq_n_u32(neon_k[16])));

        t = vaddq_u32(w[1], neon_sigma0(w[2]));
        w[1] = vaddq_u32(t, vdupq_n_u32(SHA256D_SIGMA1_256));
        ROUND1(h, a, b, c, d, e, f, g, vaddq_u32(t, vdupq_n_u32(neon_k[17] + SHA256D_SIGMA1_256)));

        w[2] = vaddq_u32(vaddq_u32(w[2], neon_sigma0(w[3])), neon_sigma1(w[0]));
        ROUND1(g, h, a, b, c, d, e, f, vaddq_u32(w[2], vdupq_n_u32(neon_k[18])));
        w[3] = vaddq_u32(vaddq_u32(w[3], neon_sigma0(w[4])), neon_sigma1(w[1]));
        ROUND1(f, g, h, a, b, c, d, e, vaddq_u32(w[3], vdupq_n_u32(neon_k[19])));
        w[4] = vaddq_u32(vaddq_u32(w[4], neon_sigma0(w[5])), neon_sigma1(w[2]));
        ROUND1(e, f, g, h, a, b, c, d, vaddq_u32(w[4], vdupq_n_u32(neon_k[20])));
        w[5] = vaddq_u32(vaddq_u32(w[5], neon_sigma0(w[6])), neon_sigma1(w[3]));
        ROUND1(d, e, f, g, h, a, b, c, vaddq_u32(w[5], vdupq_n_u32(neon_k[21])));

        t = vaddq_u32(vaddq_u32(w[6], neon_sigma0(w[7])), neon_sigma1(w[4]));
        w[6] = vaddq_u32(t, vdupq_n_u32(256));
        ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(t, vdupq_n_u32(neon_k[22] + 256)));

        t = vaddq_u32(vaddq_u32(w[7], w[0]), neon_sigma1(w[5]));
        w[7] = vaddq_u32(t, vdupq_n_u32(SHA256D_SIGMA0_0x80000000));
        ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(t, vdupq_n_u32(neon_k[23] + SHA256D_SIGMA0_0x80000000)));

        t = vaddq_u32(w[1], neon_sigma1(w[6]));
        w[8] = vaddq_u32(t, vdupq_n_u32(UINT32_C(0x80000000)));
        ROUND1(a, b, c, d, e, f, g, h, vaddq_u32(t, vdupq_n_u32(neon_k[24] + UINT32_C(0x80000000))));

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

        t = vaddq_u32(w[7], neon_sigma1(w[12]));
        w[14] = vaddq_u32(t, vdupq_n_u32(SHA256D_SIGMA0_256));
        ROUND1(c, d, e, f, g, h, a, b, vaddq_u32(t, vdupq_n_u32(neon_k[30] + SHA256D_SIGMA0_256)));

        t = vaddq_u32(neon_sigma0(w[0]), vaddq_u32(w[8], neon_sigma1(w[13])));
        w[15] = vaddq_u32(t, vdupq_n_u32(256));
        ROUND1(b, c, d, e, f, g, h, a, vaddq_u32(t, vdupq_n_u32(neon_k[31] + 256)));
    }

    FULL1_8_LO(w, 32);
    FULL1_8_HI(w, 40);
    FULL1_8_LO(w, 48);
    FULL1_ROUND(a, b, c, d, e, f, g, h, w, 8, 56);

    /* Partial rounds 57..60 and early target-top check. */
    PARTIAL1_ROUND(c, d, e, f, g, w,  9, neon_k[57]);
    PARTIAL1_ROUND(b, c, d, e, f, w, 10, neon_k[58]);
    PARTIAL1_ROUND(a, b, c, d, e, w, 11, neon_k[59]);
    PARTIAL1_ROUND(h, a, b, c, d, w, 12, SHA256D_PASS2_K60_H7);

    uint32x4_t top = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(h)));
    uint32x4_t cand = vcleq_u32(top, v_target_top);
    if (__builtin_expect(vmaxvq_u32(cand) != 0, 0)) {
        uint32x4_t w_cold[16] = {
            w[0],  w[1],  w[2],  w[3],  w[4],  w[5],  w[6],  w[7],
            w[8],  w[9],  w[10], w[11], w[12], w[13], w[14], w[15],
        };
        return finish_and_check_lanes4(a, b, c, d, e, f, g, h,
                                       w_cold, nonce_base, stride,
                                       target, on_hit, hit_user);
    }
    return 0;
}

/*
 * 6-way dual-issue NEON + scalar hybrid for Cortex-A72 (Raspberry Pi 4).
 *
 * Interleaves one 4-lane NEON stream (24 vector registers, zero ASIMD register
 * spills) with two sequential scalar nonces (2 scalar rounds per NEON round:
 * Scalar #1 during NEON Pass 1, Scalar #2 during NEON Pass 2). The hot scan
 * loop lives in a leaf function (no function calls inside the loop) so all
 * caller-saved NEON and integer registers stay available and the loop fits
 * cleanly inside Cortex-A72's 48 KiB L1 instruction cache.
 */
static inline uint32_t scalar_sum0(uint32_t x)
{
    return sha256d_rotr(x, 2) ^ sha256d_rotr(x, 13) ^ sha256d_rotr(x, 22);
}

static inline uint32_t scalar_sum1(uint32_t x)
{
    return sha256d_rotr(x, 6) ^ sha256d_rotr(x, 11) ^ sha256d_rotr(x, 25);
}

static inline uint32_t scalar_w_next(uint32_t w0, uint32_t w1,
                                     uint32_t w9, uint32_t w14)
{
    return w0 + sha256d_sigma0(w1) + w9 + sha256d_sigma1(w14);
}

#define SW_STEP(w, s) \
    ((w)[(s)] = scalar_w_next((w)[(s)], (w)[((s) + 1) & 15], \
                              (w)[((s) + 9) & 15], (w)[((s) + 14) & 15]))

#define H6_V_SUM0 neon_sum0
#define H6_V_SUM1 neon_sum1

#define H6_V_RND(a, b, c, d, e, f, g, h, wk) do { \
    uint32x4_t _ch = vbslq_u32((e), (f), (g)); \
    uint32x4_t _t1 = vaddq_u32(vaddq_u32(vaddq_u32((h), (wk)), _ch), H6_V_SUM1(e)); \
    uint32x4_t _mj = vbslq_u32(veorq_u32((b), (c)), (a), (b)); \
    (d) = vaddq_u32((d), _t1); \
    (h) = vaddq_u32(_t1, vaddq_u32(H6_V_SUM0(a), _mj)); \
} while (0)

#define H6_V_RND_HK(a, b, c, d, e, f, g, h, hwk) do { \
    uint32x4_t _ch = vbslq_u32((e), (f), (g)); \
    uint32x4_t _t1 = vaddq_u32(vaddq_u32((hwk), _ch), H6_V_SUM1(e)); \
    uint32x4_t _mj = vbslq_u32(veorq_u32((b), (c)), (a), (b)); \
    (d) = vaddq_u32((d), _t1); \
    (h) = vaddq_u32(_t1, vaddq_u32(H6_V_SUM0(a), _mj)); \
} while (0)

#define H6_V_FULL(a, b, c, d, e, f, g, h, w, s, vk, r) do { \
    W_STEP1((w), (s)); \
    H6_V_RND(a, b, c, d, e, f, g, h, vaddq_u32((w)[(s)], (vk)[(r)])); \
} while (0)

#define H6_V_PART(d, e, f, g, h, w, s, kv) do { \
    W_STEP1((w), (s)); \
    uint32x4_t _ch = vbslq_u32((e), (f), (g)); \
    uint32x4_t _t1 = vaddq_u32(vaddq_u32(vaddq_u32((h), vaddq_u32((w)[(s)], (kv))), _ch), H6_V_SUM1(e)); \
    (d) = vaddq_u32((d), _t1); \
    (h) = _t1; \
} while (0)

#define H6_S_RND_BC(a, b, c, d, e, f, g, h, wk, bcx) do { \
    uint32_t _ch = (g) ^ ((e) & ((f) ^ (g))); \
    uint32_t _t1 = (h) + (wk) + _ch + scalar_sum1(e); \
    uint32_t _abx = (a) ^ (b); \
    uint32_t _maj = (b) ^ (_abx & (bcx)); \
    (bcx) = _abx; \
    (d) += _t1; \
    (h) = _t1 + scalar_sum0(a) + _maj; \
} while (0)

#define H6_S_RND_HK(a, b, c, d, e, f, g, h, hwk, bcx) do { \
    uint32_t _ch = (g) ^ ((e) & ((f) ^ (g))); \
    uint32_t _t1 = (hwk) + _ch + scalar_sum1(e); \
    uint32_t _abx = (a) ^ (b); \
    uint32_t _maj = (b) ^ (_abx & (bcx)); \
    (bcx) = _abx; \
    (d) += _t1; \
    (h) = _t1 + scalar_sum0(a) + _maj; \
} while (0)

#define H6_S_FULL(a, b, c, d, e, f, g, h, w, s, k, bcx) do { \
    SW_STEP((w), (s)); \
    H6_S_RND_BC(a, b, c, d, e, f, g, h, (w)[(s)] + (k), (bcx)); \
} while (0)

#define H6_S_PART(d, e, f, g, h, w, s, k) do { \
    SW_STEP((w), (s)); \
    uint32_t _t1 = (h) + ((w)[(s)] + (k)) + ((g) ^ ((e) & ((f) ^ (g)))) + scalar_sum1(e); \
    (d) += _t1; \
    (h) = _t1; \
} while (0)

/*
 * Cold full scalar evaluation used only when a lane passes the round-60
 * top-word check (probability ~2^-32). Keeps the 6-way hybrid scan loop
 * completely call-free.
 */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static int eval_and_check_scalar_full(const struct sha256d_midstate_ctx *ctx,
                                      uint32_t nonce, const uint8_t target[32],
                                      sha256d_hit_cb on_hit, void *hit_user)
{
    uint32_t w[64];
    uint32_t w3 = sha256d_swap_word(nonce);

    w[4] = UINT32_C(0x80000000);
    for (unsigned i = 5; i <= 14; ++i)
        w[i] = 0;
    w[15] = 640;
    w[16] = ctx->w16;
    w[17] = ctx->w17;
    w[18] = ctx->w18_base + sha256d_sigma0(w3);
    w[19] = ctx->w19_base + w3;
    for (unsigned i = 20; i < 64; ++i)
        w[i] = w[i - 16] + sha256d_sigma0(w[i - 15]) + w[i - 7] + sha256d_sigma1(w[i - 2]);

    uint32_t a = ctx->r3_a_base + w3;
    uint32_t b = ctx->state3[0];
    uint32_t c = ctx->state3[1];
    uint32_t d = ctx->state3[2];
    uint32_t e = ctx->r3_e_base + w3;
    uint32_t f = ctx->state3[4];
    uint32_t g = ctx->state3[5];
    uint32_t h = ctx->state3[6];

    for (unsigned i = 4; i < 64; ++i) {
        uint32_t ch = g ^ (e & (f ^ g));
        uint32_t t1 = h + scalar_sum1(e) + ch + neon_k[i] + w[i];
        uint32_t maj = (a & (b | c)) | (b & c);
        uint32_t t2 = scalar_sum0(a) + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    w[0] = ctx->midstate[0] + a;
    w[1] = ctx->midstate[1] + b;
    w[2] = ctx->midstate[2] + c;
    w[3] = ctx->midstate[3] + d;
    w[4] = ctx->midstate[4] + e;
    w[5] = ctx->midstate[5] + f;
    w[6] = ctx->midstate[6] + g;
    w[7] = ctx->midstate[7] + h;
    w[8] = UINT32_C(0x80000000);
    for (unsigned i = 9; i <= 14; ++i)
        w[i] = 0;
    w[15] = 256;
    for (unsigned i = 16; i < 64; ++i)
        w[i] = w[i - 16] + sha256d_sigma0(w[i - 15]) + w[i - 7] + sha256d_sigma1(w[i - 2]);

    a = SHA256D_H0;
    b = SHA256D_H1;
    c = SHA256D_H2;
    d = SHA256D_H3;
    e = SHA256D_H4;
    f = SHA256D_H5;
    g = SHA256D_H6;
    h = SHA256D_H7;

    for (unsigned i = 0; i < 64; ++i) {
        uint32_t ch = g ^ (e & (f ^ g));
        uint32_t t1 = h + scalar_sum1(e) + ch + neon_k[i] + w[i];
        uint32_t maj = (a & (b | c)) | (b & c);
        uint32_t t2 = scalar_sum0(a) + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    uint8_t digest[32];
    sha256d_store_be(digest + 0,  SHA256D_H0 + a);
    sha256d_store_be(digest + 4,  SHA256D_H1 + b);
    sha256d_store_be(digest + 8,  SHA256D_H2 + c);
    sha256d_store_be(digest + 12, SHA256D_H3 + d);
    sha256d_store_be(digest + 16, SHA256D_H4 + e);
    sha256d_store_be(digest + 20, SHA256D_H5 + f);
    sha256d_store_be(digest + 24, SHA256D_H6 + g);
    sha256d_store_be(digest + 28, SHA256D_H7 + h);

    if (neon_meets_target(digest, target))
        return on_hit(hit_user, nonce, digest);
    return 0;
}

/*
 * Pure leaf hot loop for the 6-way hybrid backend. Processes a chunk of up to
 * `groups` 6-nonce groups with zero function calls, zero atomics, and zero
 * memory writes inside the loop so every register stays available and the loop
 * fits strictly inside Cortex-A72's 48 KiB L1 instruction cache.
 *
 * Returns a non-zero candidate bitmask (bit 0: NEON lanes 0..3, bit 1: lane 4,
 * bit 2: lane 5) if any lane passes the round-60 top-word check, setting
 * *groups_done to the number of 6-nonce groups completed (including the
 * candidate group).
 */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static uint32_t h6_scan_chunk(const struct sha256d_midstate_ctx * __restrict ctx,
                              const uint32x4_t * __restrict vk,
                              const uint32_t * __restrict kp,
                              uint32_t n0, uint32_t stride, uint32_t groups,
                              uint32_t target_top, uint32_t *groups_done)
{
    __asm__("" : "+r"(vk), "+r"(kp));
    const uint32_t init[4] = {
        n0,
        n0 + stride,
        n0 + 2 * stride,
        n0 + 3 * stride,
    };
    uint32x4_t v_nonce = vld1q_u32(init);
    uint32_t nonce_s1 = n0 + 4 * stride;
    const uint32_t step6 = 6 * stride;
    const uint32x4_t v_step6 = vdupq_n_u32(step6);

    const uint32x4_t vr3a = vdupq_n_u32(ctx->r3_a_base);
    const uint32x4_t vr3e = vdupq_n_u32(ctx->r3_e_base);
    const uint32x4_t vs0 = vdupq_n_u32(ctx->state3[0]);
    const uint32x4_t vs1 = vdupq_n_u32(ctx->state3[1]);
    const uint32x4_t vs2 = vdupq_n_u32(ctx->state3[2]);
    const uint32x4_t vs4 = vdupq_n_u32(ctx->state3[4]);
    const uint32x4_t vs5 = vdupq_n_u32(ctx->state3[5]);
    const uint32x4_t vr4 = vdupq_n_u32(ctx->r4_hk);
    const uint32x4_t vr5 = vdupq_n_u32(ctx->r5_hk);
    const uint32x4_t vr6 = vdupq_n_u32(ctx->r6_hk);
    const uint32x4_t vw16 = vdupq_n_u32(ctx->w16);
    const uint32x4_t vw17 = vdupq_n_u32(ctx->w17);
    const uint32x4_t vw18b = vdupq_n_u32(ctx->w18_base);
    const uint32x4_t vw19b = vdupq_n_u32(ctx->w19_base);
    const uint32x4_t vw16k16 = vdupq_n_u32(ctx->w16_k16);
    const uint32x4_t vw17k17 = vdupq_n_u32(ctx->w17_k17);
    const uint32x4_t vw18k18 = vdupq_n_u32(ctx->w18_k18);
    const uint32x4_t vw19k19 = vdupq_n_u32(ctx->w19_k19);
    const uint32x4_t vw16k23 = vdupq_n_u32(ctx->w16_k23);
    const uint32x4_t vw17k24 = vdupq_n_u32(ctx->w17_k24);
    const uint32x4_t vw31b = vdupq_n_u32(ctx->w31_base);
    const uint32x4_t vw32b = vdupq_n_u32(ctx->w32_base);
    const uint32x4_t vw31k31 = vdupq_n_u32(ctx->w31_k31);
    const uint32x4_t vw32k32 = vdupq_n_u32(ctx->w32_k32);
    uint32x4_t vmid[8];
    for (unsigned j = 0; j < 8; ++j)
        vmid[j] = vdupq_n_u32(ctx->midstate[j]);

    const uint32x4_t v_h0 = vdupq_n_u32(SHA256D_H0);
    const uint32x4_t v_h1 = vdupq_n_u32(SHA256D_H1);
    const uint32x4_t v_h2 = vdupq_n_u32(SHA256D_H2);
    const uint32x4_t v_h4 = vdupq_n_u32(SHA256D_H4);
    const uint32x4_t v_h5 = vdupq_n_u32(SHA256D_H5);
    const uint32x4_t v_0 = vdupq_n_u32(0);
    const uint32x4_t v_80 = vdupq_n_u32(UINT32_C(0x80000000));
    const uint32x4_t v_640 = vdupq_n_u32(640);
    const uint32x4_t v_256 = vdupq_n_u32(256);
    const uint32x4_t v_s0_640 = vdupq_n_u32(SHA256D_SIGMA0_640);
    const uint32x4_t v_s0_80 = vdupq_n_u32(SHA256D_SIGMA0_0x80000000);
    const uint32x4_t v_s0_256 = vdupq_n_u32(SHA256D_SIGMA0_256);
    const uint32x4_t v_s1_256 = vdupq_n_u32(SHA256D_SIGMA1_256);
    const uint32x4_t v_p1_k15 = vdupq_n_u32(neon_k[15] + 640);
    const uint32x4_t v_p1_k20 = vdupq_n_u32(neon_k[20] + UINT32_C(0x80000000));
    const uint32x4_t v_p1_k22 = vdupq_n_u32(neon_k[22] + 640);
    const uint32x4_t v_p1_k30 = vdupq_n_u32(neon_k[30] + SHA256D_SIGMA0_640);
    const uint32x4_t v_p2_r0a = vdupq_n_u32(SHA256D_PASS2_R0_A_BASE);
    const uint32x4_t v_p2_r0e = vdupq_n_u32(SHA256D_PASS2_R0_E_BASE);
    const uint32x4_t v_p2_r1 = vdupq_n_u32(SHA256D_PASS2_R1_HK);
    const uint32x4_t v_p2_r2 = vdupq_n_u32(SHA256D_PASS2_R2_HK);
    const uint32x4_t v_p2_r3 = vdupq_n_u32(SHA256D_PASS2_R3_HK);
    const uint32x4_t v_p2_k8 = vdupq_n_u32(SHA256D_PASS2_K8_W8);
    const uint32x4_t v_p2_k15 = vdupq_n_u32(SHA256D_PASS2_K15_W15);
    const uint32x4_t v_p2_k17 = vdupq_n_u32(neon_k[17] + SHA256D_SIGMA1_256);
    const uint32x4_t v_p2_k22 = vdupq_n_u32(neon_k[22] + 256);
    const uint32x4_t v_p2_k23 = vdupq_n_u32(neon_k[23] + SHA256D_SIGMA0_0x80000000);
    const uint32x4_t v_p2_k24 = vdupq_n_u32(neon_k[24] + UINT32_C(0x80000000));
    const uint32x4_t v_p2_k30 = vdupq_n_u32(neon_k[30] + SHA256D_SIGMA0_256);
    const uint32x4_t v_p2_k31 = vdupq_n_u32(neon_k[31] + 256);
    const uint32x4_t v_p2_k60 = vdupq_n_u32(SHA256D_PASS2_K60_H7);

    for (uint32_t g_idx = 0; g_idx < groups; ++g_idx) {
        uint32x4_t w[16], vt;
        uint32_t ws[16], stmp;

        /* ===== Half 1: NEON Pass 1 (lanes 0..3) + Scalar #1 (lane 4) ===== */
        uint32x4_t w3 = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(v_nonce)));
        v_nonce = vaddq_u32(v_nonce, v_step6);
        uint32x4_t e = vaddq_u32(vr3a, w3), f = vs0, g = vs1, h = vs2;
        uint32x4_t a = vaddq_u32(vr3e, w3), b = vs4, c = vs5, d = v_0;

        uint32_t w3s = sha256d_swap_word(nonce_s1);
        uint32_t es = ctx->r3_a_base + w3s, fs = ctx->state3[0], gs = ctx->state3[1], hs = ctx->state3[2];
        uint32_t as = ctx->r3_e_base + w3s, bs = ctx->state3[4], cs = ctx->state3[5], ds = 0;
        uint32_t bcx = fs ^ gs;

        /* NEON Pass 1 rounds 4..17 + Scalar #1 Pass 1 rounds 4..31 */
        H6_V_RND_HK(e,f,g,h,a,b,c,d, vr4);        H6_S_RND_HK(es,fs,gs,hs,as,bs,cs,ds, ctx->r4_hk, bcx);       H6_S_RND_HK(ds,es,fs,gs,hs,as,bs,cs, ctx->r5_hk, bcx);
        H6_V_RND_HK(d,e,f,g,h,a,b,c, vr5);        H6_S_RND_HK(cs,ds,es,fs,gs,hs,as,bs, ctx->r6_hk, bcx);       H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, kp[7], bcx);
        H6_V_RND_HK(c,d,e,f,g,h,a,b, vr6);        H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, kp[8], bcx);            H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, kp[9], bcx);
        H6_V_RND(b,c,d,e,f,g,h,a, vk[7]);         H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, kp[10], bcx);           H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, kp[11], bcx);
        H6_V_RND(a,b,c,d,e,f,g,h, vk[8]);         H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, kp[12], bcx);           H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, kp[13], bcx);
        H6_V_RND(h,a,b,c,d,e,f,g, vk[9]);         H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, kp[14], bcx);           H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, kp[15] + 640, bcx);
        H6_V_RND(g,h,a,b,c,d,e,f, vk[10]);        H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, ctx->w16_k16, bcx);     H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, ctx->w17_k17, bcx);
        H6_V_RND(f,g,h,a,b,c,d,e, vk[11]);        stmp = sha256d_sigma0(w3s); ws[2] = ctx->w18_base + stmp; H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, ctx->w18_k18 + stmp, bcx); ws[3] = ctx->w19_base + w3s; H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, ctx->w19_k19 + w3s, bcx);
        H6_V_RND(e,f,g,h,a,b,c,d, vk[12]);        stmp = sha256d_sigma1(ws[2]); ws[4] = UINT32_C(0x80000000) + stmp; H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, (kp[20] + UINT32_C(0x80000000)) + stmp, bcx); ws[5] = sha256d_sigma1(ws[3]); H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, ws[5] + kp[21], bcx);
        H6_V_RND(d,e,f,g,h,a,b,c, vk[13]);        stmp = sha256d_sigma1(ws[4]); ws[6] = 640 + stmp; H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, (kp[22] + 640) + stmp, bcx); stmp = sha256d_sigma1(ws[5]); ws[7] = ctx->w16 + stmp; H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, ctx->w16_k23 + stmp, bcx);
        H6_V_RND(c,d,e,f,g,h,a,b, vk[14]);        stmp = sha256d_sigma1(ws[6]); ws[8] = ctx->w17 + stmp; H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, ctx->w17_k24 + stmp, bcx); ws[9] = ws[2] + sha256d_sigma1(ws[7]); H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, ws[9] + kp[25], bcx);
        H6_V_RND(b,c,d,e,f,g,h,a, v_p1_k15);      ws[10] = ws[3] + sha256d_sigma1(ws[8]); H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, ws[10] + kp[26], bcx); ws[11] = ws[4] + sha256d_sigma1(ws[9]); H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, ws[11] + kp[27], bcx);
        H6_V_RND(a,b,c,d,e,f,g,h, vw16k16);       ws[12] = ws[5] + sha256d_sigma1(ws[10]); H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, ws[12] + kp[28], bcx); ws[13] = ws[6] + sha256d_sigma1(ws[11]); H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, ws[13] + kp[29], bcx);
        H6_V_RND(h,a,b,c,d,e,f,g, vw17k17);       stmp = ws[7] + sha256d_sigma1(ws[12]); ws[14] = SHA256D_SIGMA0_640 + stmp; H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, (kp[30] + SHA256D_SIGMA0_640) + stmp, bcx); stmp = ws[8] + sha256d_sigma1(ws[13]); ws[15] = ctx->w31_base + stmp; H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, ctx->w31_k31 + stmp, bcx);

        /* NEON Pass 1 rounds 18..33 + Scalar #1 Pass 1 rounds 32..63 */
        ws[0] = ctx->w16;
        ws[1] = ctx->w17;
        vt = neon_sigma0(w3); w[2] = vaddq_u32(vw18b, vt); H6_V_RND(g,h,a,b,c,d,e,f, vaddq_u32(vw18k18, vt)); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 0, kp[32], bcx); H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 1, kp[33], bcx);
        w[3] = vaddq_u32(vw19b, w3); H6_V_RND(f,g,h,a,b,c,d,e, vaddq_u32(vw19k19, w3)); H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 2, kp[34], bcx); H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 3, kp[35], bcx);
        vt = neon_sigma1(w[2]); w[4] = vaddq_u32(v_80, vt); H6_V_RND(e,f,g,h,a,b,c,d, vaddq_u32(v_p1_k20, vt)); H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 4, kp[36], bcx); H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 5, kp[37], bcx);
        w[5] = neon_sigma1(w[3]); H6_V_RND(d,e,f,g,h,a,b,c, vaddq_u32(w[5], vk[21])); H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 6, kp[38], bcx); H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 7, kp[39], bcx);
        vt = neon_sigma1(w[4]); w[6] = vaddq_u32(v_640, vt); H6_V_RND(c,d,e,f,g,h,a,b, vaddq_u32(v_p1_k22, vt)); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 8, kp[40], bcx); H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 9, kp[41], bcx);
        vt = neon_sigma1(w[5]); w[7] = vaddq_u32(vw16, vt); H6_V_RND(b,c,d,e,f,g,h,a, vaddq_u32(vw16k23, vt)); H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 10, kp[42], bcx); H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 11, kp[43], bcx);
        vt = neon_sigma1(w[6]); w[8] = vaddq_u32(vw17, vt); H6_V_RND(a,b,c,d,e,f,g,h, vaddq_u32(vw17k24, vt)); H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 12, kp[44], bcx); H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 13, kp[45], bcx);
        w[9] = vaddq_u32(w[2], neon_sigma1(w[7])); H6_V_RND(h,a,b,c,d,e,f,g, vaddq_u32(w[9], vk[25])); H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 14, kp[46], bcx); H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 15, kp[47], bcx);
        w[10] = vaddq_u32(w[3], neon_sigma1(w[8])); H6_V_RND(g,h,a,b,c,d,e,f, vaddq_u32(w[10], vk[26])); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 0, kp[48], bcx); H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 1, kp[49], bcx);
        w[11] = vaddq_u32(w[4], neon_sigma1(w[9])); H6_V_RND(f,g,h,a,b,c,d,e, vaddq_u32(w[11], vk[27])); H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 2, kp[50], bcx); H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 3, kp[51], bcx);
        w[12] = vaddq_u32(w[5], neon_sigma1(w[10])); H6_V_RND(e,f,g,h,a,b,c,d, vaddq_u32(w[12], vk[28])); H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 4, kp[52], bcx); H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 5, kp[53], bcx);
        w[13] = vaddq_u32(w[6], neon_sigma1(w[11])); H6_V_RND(d,e,f,g,h,a,b,c, vaddq_u32(w[13], vk[29])); H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 6, kp[54], bcx); H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 7, kp[55], bcx);
        vt = vaddq_u32(w[7], neon_sigma1(w[12])); w[14] = vaddq_u32(v_s0_640, vt); H6_V_RND(c,d,e,f,g,h,a,b, vaddq_u32(v_p1_k30, vt)); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 8, kp[56], bcx); H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 9, kp[57], bcx);
        vt = vaddq_u32(w[8], neon_sigma1(w[13])); w[15] = vaddq_u32(vw31b, vt); H6_V_RND(b,c,d,e,f,g,h,a, vaddq_u32(vw31k31, vt)); H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 10, kp[58], bcx); H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 11, kp[59], bcx);
        vt = vaddq_u32(w[9], neon_sigma1(w[14])); w[0] = vaddq_u32(vw32b, vt); H6_V_RND(a,b,c,d,e,f,g,h, vaddq_u32(vw32k32, vt)); H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 12, kp[60], bcx); H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 13, kp[61], bcx);
        w[1] = neon_w_next(vw17, w[2], w[10], w[15]); H6_V_RND(h,a,b,c,d,e,f,g, vaddq_u32(w[1], vk[33])); H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 14, kp[62], bcx); H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 15, kp[63], bcx);

        /* Scalar #1 Pass 1 digest -> Pass 2 state */
        ws[0] = ctx->midstate[0] + as; ws[1] = ctx->midstate[1] + bs;
        ws[2] = ctx->midstate[2] + cs; ws[3] = ctx->midstate[3] + ds;
        ws[4] = ctx->midstate[4] + es; ws[5] = ctx->midstate[5] + fs;
        ws[6] = ctx->midstate[6] + gs; ws[7] = ctx->midstate[7] + hs;
        hs = SHA256D_PASS2_R0_A_BASE + ws[0];
        as = SHA256D_H0; bs = SHA256D_H1; cs = SHA256D_H2;
        ds = SHA256D_PASS2_R0_E_BASE + ws[0];
        es = SHA256D_H4; fs = SHA256D_H5; gs = 0;
        bcx = SHA256D_H0 ^ SHA256D_H1;

        /* NEON Pass 1 rounds 34..63 + Scalar #1 Pass 2 rounds 1..60 */
        H6_V_FULL(g,h,a,b,c,d,e,f, w, 2, vk, 34);  H6_S_RND_HK(hs,as,bs,cs,ds,es,fs,gs, SHA256D_PASS2_R1_HK + ws[1], bcx); H6_S_RND_HK(gs,hs,as,bs,cs,ds,es,fs, SHA256D_PASS2_R2_HK + ws[2], bcx);
        H6_V_FULL(f,g,h,a,b,c,d,e, w, 3, vk, 35);  H6_S_RND_HK(fs,gs,hs,as,bs,cs,ds,es, SHA256D_PASS2_R3_HK + ws[3], bcx); H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, ws[4] + kp[4], bcx);
        H6_V_FULL(e,f,g,h,a,b,c,d, w, 4, vk, 36);  H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, ws[5] + kp[5], bcx);               H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, ws[6] + kp[6], bcx);
        H6_V_FULL(d,e,f,g,h,a,b,c, w, 5, vk, 37);  H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, ws[7] + kp[7], bcx);               H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, SHA256D_PASS2_K8_W8, bcx);
        H6_V_FULL(c,d,e,f,g,h,a,b, w, 6, vk, 38);  H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, kp[9], bcx);                       H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, kp[10], bcx);
        H6_V_FULL(b,c,d,e,f,g,h,a, w, 7, vk, 39);  H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, kp[11], bcx);                      H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, kp[12], bcx);
        H6_V_FULL(a,b,c,d,e,f,g,h, w, 8, vk, 40);  H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, kp[13], bcx);                      H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, kp[14], bcx);
        H6_V_FULL(h,a,b,c,d,e,f,g, w, 9, vk, 41);  H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, SHA256D_PASS2_K15_W15, bcx);       ws[0] += sha256d_sigma0(ws[1]); H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, ws[0] + kp[16], bcx);
        H6_V_FULL(g,h,a,b,c,d,e,f, w, 10, vk, 42); stmp = ws[1] + sha256d_sigma0(ws[2]); ws[1] = stmp + SHA256D_SIGMA1_256; H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, stmp + (kp[17] + SHA256D_SIGMA1_256), bcx); ws[2] += sha256d_sigma0(ws[3]) + sha256d_sigma1(ws[0]); H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, ws[2] + kp[18], bcx);
        H6_V_FULL(f,g,h,a,b,c,d,e, w, 11, vk, 43); ws[3] += sha256d_sigma0(ws[4]) + sha256d_sigma1(ws[1]); H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, ws[3] + kp[19], bcx); ws[4] += sha256d_sigma0(ws[5]) + sha256d_sigma1(ws[2]); H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, ws[4] + kp[20], bcx);
        H6_V_FULL(e,f,g,h,a,b,c,d, w, 12, vk, 44); ws[5] += sha256d_sigma0(ws[6]) + sha256d_sigma1(ws[3]); H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, ws[5] + kp[21], bcx); stmp = ws[6] + sha256d_sigma0(ws[7]) + sha256d_sigma1(ws[4]); ws[6] = stmp + 256; H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, stmp + (kp[22] + 256), bcx);
        H6_V_FULL(d,e,f,g,h,a,b,c, w, 13, vk, 45); stmp = ws[7] + ws[0] + sha256d_sigma1(ws[5]); ws[7] = stmp + SHA256D_SIGMA0_0x80000000; H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, stmp + (kp[23] + SHA256D_SIGMA0_0x80000000), bcx); stmp = ws[1] + sha256d_sigma1(ws[6]); ws[8] = stmp + UINT32_C(0x80000000); H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, stmp + (kp[24] + UINT32_C(0x80000000)), bcx);
        H6_V_FULL(c,d,e,f,g,h,a,b, w, 14, vk, 46); ws[9] = ws[2] + sha256d_sigma1(ws[7]); H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, ws[9] + kp[25], bcx); ws[10] = ws[3] + sha256d_sigma1(ws[8]); H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, ws[10] + kp[26], bcx);
        H6_V_FULL(b,c,d,e,f,g,h,a, w, 15, vk, 47); ws[11] = ws[4] + sha256d_sigma1(ws[9]); H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, ws[11] + kp[27], bcx); ws[12] = ws[5] + sha256d_sigma1(ws[10]); H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, ws[12] + kp[28], bcx);
        H6_V_FULL(a,b,c,d,e,f,g,h, w, 0, vk, 48);  ws[13] = ws[6] + sha256d_sigma1(ws[11]); H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, ws[13] + kp[29], bcx); stmp = ws[7] + sha256d_sigma1(ws[12]); ws[14] = stmp + SHA256D_SIGMA0_256; H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, stmp + (kp[30] + SHA256D_SIGMA0_256), bcx);
        H6_V_FULL(h,a,b,c,d,e,f,g, w, 1, vk, 49);  stmp = sha256d_sigma0(ws[0]) + ws[8] + sha256d_sigma1(ws[13]); ws[15] = stmp + 256; H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, stmp + (kp[31] + 256), bcx); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 0, kp[32], bcx);
        H6_V_FULL(g,h,a,b,c,d,e,f, w, 2, vk, 50);  H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 1, kp[33], bcx);  H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 2, kp[34], bcx);
        H6_V_FULL(f,g,h,a,b,c,d,e, w, 3, vk, 51);  H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 3, kp[35], bcx);  H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 4, kp[36], bcx);
        H6_V_FULL(e,f,g,h,a,b,c,d, w, 4, vk, 52);  H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 5, kp[37], bcx);  H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 6, kp[38], bcx);
        H6_V_FULL(d,e,f,g,h,a,b,c, w, 5, vk, 53);  H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 7, kp[39], bcx);  H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 8, kp[40], bcx);
        H6_V_FULL(c,d,e,f,g,h,a,b, w, 6, vk, 54);  H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 9, kp[41], bcx);  H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 10, kp[42], bcx);
        H6_V_FULL(b,c,d,e,f,g,h,a, w, 7, vk, 55);  H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 11, kp[43], bcx); H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 12, kp[44], bcx);
        H6_V_FULL(a,b,c,d,e,f,g,h, w, 8, vk, 56);  H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 13, kp[45], bcx); H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 14, kp[46], bcx);
        H6_V_FULL(h,a,b,c,d,e,f,g, w, 9, vk, 57);  H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 15, kp[47], bcx); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 0, kp[48], bcx);
        H6_V_FULL(g,h,a,b,c,d,e,f, w, 10, vk, 58); H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 1, kp[49], bcx);  H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 2, kp[50], bcx);
        H6_V_FULL(f,g,h,a,b,c,d,e, w, 11, vk, 59); H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 3, kp[51], bcx);  H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 4, kp[52], bcx);
        H6_V_FULL(e,f,g,h,a,b,c,d, w, 12, vk, 60); H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 5, kp[53], bcx);  H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 6, kp[54], bcx);
        H6_V_FULL(d,e,f,g,h,a,b,c, w, 13, vk, 61); H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 7, kp[55], bcx);  H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 8, kp[56], bcx);
        H6_V_FULL(c,d,e,f,g,h,a,b, w, 14, vk, 62); H6_S_PART(cs,ds,es,fs,gs, ws, 9, kp[57]);                H6_S_PART(bs,cs,ds,es,fs, ws, 10, kp[58]);
        H6_V_FULL(b,c,d,e,f,g,h,a, w, 15, vk, 63); H6_S_PART(as,bs,cs,ds,es, ws, 11, kp[59]);               H6_S_PART(hs,as,bs,cs,ds, ws, 12, SHA256D_PASS2_K60_H7);

        if (SHA256D_UNLIKELY(sha256d_swap_word(hs) <= target_top)) {
            *groups_done = g_idx + 1;
            return 7U;
        }

        /* ===== Half 2: NEON Pass 2 (lanes 0..3) + Scalar #2 (lane 5) ===== */
        w[0] = vaddq_u32(vmid[0], a); w[1] = vaddq_u32(vmid[1], b);
        w[2] = vaddq_u32(vmid[2], c); w[3] = vaddq_u32(vmid[3], d);
        w[4] = vaddq_u32(vmid[4], e); w[5] = vaddq_u32(vmid[5], f);
        w[6] = vaddq_u32(vmid[6], g); w[7] = vaddq_u32(vmid[7], h);
        h = vaddq_u32(v_p2_r0a, w[0]); a = v_h0; b = v_h1; c = v_h2;
        d = vaddq_u32(v_p2_r0e, w[0]); e = v_h4; f = v_h5; g = v_0;

        w3s = sha256d_swap_word(nonce_s1 + stride);
        nonce_s1 += step6;
        es = ctx->r3_a_base + w3s; fs = ctx->state3[0]; gs = ctx->state3[1]; hs = ctx->state3[2];
        as = ctx->r3_e_base + w3s; bs = ctx->state3[4]; cs = ctx->state3[5]; ds = 0;
        bcx = fs ^ gs;

        /* NEON Pass 2 rounds 1..15 + Scalar #2 Pass 1 rounds 4..33 */
        H6_V_RND_HK(h,a,b,c,d,e,f,g, vaddq_u32(v_p2_r1, w[1])); H6_S_RND_HK(es,fs,gs,hs,as,bs,cs,ds, ctx->r4_hk, bcx);       H6_S_RND_HK(ds,es,fs,gs,hs,as,bs,cs, ctx->r5_hk, bcx);
        H6_V_RND_HK(g,h,a,b,c,d,e,f, vaddq_u32(v_p2_r2, w[2])); H6_S_RND_HK(cs,ds,es,fs,gs,hs,as,bs, ctx->r6_hk, bcx);       H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, kp[7], bcx);
        H6_V_RND_HK(f,g,h,a,b,c,d,e, vaddq_u32(v_p2_r3, w[3])); H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, kp[8], bcx);            H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, kp[9], bcx);
        H6_V_RND(e,f,g,h,a,b,c,d, vaddq_u32(w[4], vk[4]));      H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, kp[10], bcx);           H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, kp[11], bcx);
        H6_V_RND(d,e,f,g,h,a,b,c, vaddq_u32(w[5], vk[5]));      H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, kp[12], bcx);           H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, kp[13], bcx);
        H6_V_RND(c,d,e,f,g,h,a,b, vaddq_u32(w[6], vk[6]));      H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, kp[14], bcx);           H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, kp[15] + 640, bcx);
        H6_V_RND(b,c,d,e,f,g,h,a, vaddq_u32(w[7], vk[7]));      H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, ctx->w16_k16, bcx);     H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, ctx->w17_k17, bcx);
        H6_V_RND(a,b,c,d,e,f,g,h, v_p2_k8);                     stmp = sha256d_sigma0(w3s); ws[2] = ctx->w18_base + stmp; H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, ctx->w18_k18 + stmp, bcx); ws[3] = ctx->w19_base + w3s; H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, ctx->w19_k19 + w3s, bcx);
        H6_V_RND(h,a,b,c,d,e,f,g, vk[9]);                       stmp = sha256d_sigma1(ws[2]); ws[4] = UINT32_C(0x80000000) + stmp; H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, (kp[20] + UINT32_C(0x80000000)) + stmp, bcx); ws[5] = sha256d_sigma1(ws[3]); H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, ws[5] + kp[21], bcx);
        H6_V_RND(g,h,a,b,c,d,e,f, vk[10]);                      stmp = sha256d_sigma1(ws[4]); ws[6] = 640 + stmp; H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, (kp[22] + 640) + stmp, bcx); stmp = sha256d_sigma1(ws[5]); ws[7] = ctx->w16 + stmp; H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, ctx->w16_k23 + stmp, bcx);
        H6_V_RND(f,g,h,a,b,c,d,e, vk[11]);                      stmp = sha256d_sigma1(ws[6]); ws[8] = ctx->w17 + stmp; H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, ctx->w17_k24 + stmp, bcx); ws[9] = ws[2] + sha256d_sigma1(ws[7]); H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, ws[9] + kp[25], bcx);
        H6_V_RND(e,f,g,h,a,b,c,d, vk[12]);                      ws[10] = ws[3] + sha256d_sigma1(ws[8]); H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, ws[10] + kp[26], bcx); ws[11] = ws[4] + sha256d_sigma1(ws[9]); H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, ws[11] + kp[27], bcx);
        H6_V_RND(d,e,f,g,h,a,b,c, vk[13]);                      ws[12] = ws[5] + sha256d_sigma1(ws[10]); H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, ws[12] + kp[28], bcx); ws[13] = ws[6] + sha256d_sigma1(ws[11]); H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, ws[13] + kp[29], bcx);
        H6_V_RND(c,d,e,f,g,h,a,b, vk[14]);                      stmp = ws[7] + sha256d_sigma1(ws[12]); ws[14] = SHA256D_SIGMA0_640 + stmp; H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, (kp[30] + SHA256D_SIGMA0_640) + stmp, bcx); stmp = ws[8] + sha256d_sigma1(ws[13]); ws[15] = ctx->w31_base + stmp; H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, ctx->w31_k31 + stmp, bcx);
        H6_V_RND(b,c,d,e,f,g,h,a, v_p2_k15);                    stmp = ws[9] + sha256d_sigma1(ws[14]); ws[0] = ctx->w32_base + stmp; H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, ctx->w32_k32 + stmp, bcx); ws[1] = ctx->w17 + sha256d_sigma0(ws[2]) + ws[10] + sha256d_sigma1(ws[15]); H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, ws[1] + kp[33], bcx);

        /* NEON Pass 2 rounds 16..31 + Scalar #2 Pass 1 rounds 34..63 */
        w[0] = vaddq_u32(w[0], neon_sigma0(w[1])); H6_V_RND(a,b,c,d,e,f,g,h, vaddq_u32(w[0], vk[16])); H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 2, kp[34], bcx); H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 3, kp[35], bcx);
        vt = vaddq_u32(w[1], neon_sigma0(w[2])); w[1] = vaddq_u32(vt, v_s1_256); H6_V_RND(h,a,b,c,d,e,f,g, vaddq_u32(vt, v_p2_k17)); H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 4, kp[36], bcx); H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 5, kp[37], bcx);
        w[2] = vaddq_u32(vaddq_u32(w[2], neon_sigma0(w[3])), neon_sigma1(w[0])); H6_V_RND(g,h,a,b,c,d,e,f, vaddq_u32(w[2], vk[18])); H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 6, kp[38], bcx); H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 7, kp[39], bcx);
        w[3] = vaddq_u32(vaddq_u32(w[3], neon_sigma0(w[4])), neon_sigma1(w[1])); H6_V_RND(f,g,h,a,b,c,d,e, vaddq_u32(w[3], vk[19])); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 8, kp[40], bcx); H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 9, kp[41], bcx);
        w[4] = vaddq_u32(vaddq_u32(w[4], neon_sigma0(w[5])), neon_sigma1(w[2])); H6_V_RND(e,f,g,h,a,b,c,d, vaddq_u32(w[4], vk[20])); H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 10, kp[42], bcx); H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 11, kp[43], bcx);
        w[5] = vaddq_u32(vaddq_u32(w[5], neon_sigma0(w[6])), neon_sigma1(w[3])); H6_V_RND(d,e,f,g,h,a,b,c, vaddq_u32(w[5], vk[21])); H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 12, kp[44], bcx); H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 13, kp[45], bcx);
        vt = vaddq_u32(vaddq_u32(w[6], neon_sigma0(w[7])), neon_sigma1(w[4])); w[6] = vaddq_u32(vt, v_256); H6_V_RND(c,d,e,f,g,h,a,b, vaddq_u32(vt, v_p2_k22)); H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 14, kp[46], bcx); H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 15, kp[47], bcx);
        vt = vaddq_u32(vaddq_u32(w[7], w[0]), neon_sigma1(w[5])); w[7] = vaddq_u32(vt, v_s0_80); H6_V_RND(b,c,d,e,f,g,h,a, vaddq_u32(vt, v_p2_k23)); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 0, kp[48], bcx); H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 1, kp[49], bcx);
        vt = vaddq_u32(w[1], neon_sigma1(w[6])); w[8] = vaddq_u32(vt, v_80); H6_V_RND(a,b,c,d,e,f,g,h, vaddq_u32(vt, v_p2_k24)); H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 2, kp[50], bcx); H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 3, kp[51], bcx);
        w[9] = vaddq_u32(w[2], neon_sigma1(w[7])); H6_V_RND(h,a,b,c,d,e,f,g, vaddq_u32(w[9], vk[25])); H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 4, kp[52], bcx); H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 5, kp[53], bcx);
        w[10] = vaddq_u32(w[3], neon_sigma1(w[8])); H6_V_RND(g,h,a,b,c,d,e,f, vaddq_u32(w[10], vk[26])); H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 6, kp[54], bcx); H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 7, kp[55], bcx);
        w[11] = vaddq_u32(w[4], neon_sigma1(w[9])); H6_V_RND(f,g,h,a,b,c,d,e, vaddq_u32(w[11], vk[27])); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 8, kp[56], bcx); H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 9, kp[57], bcx);
        w[12] = vaddq_u32(w[5], neon_sigma1(w[10])); H6_V_RND(e,f,g,h,a,b,c,d, vaddq_u32(w[12], vk[28])); H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 10, kp[58], bcx); H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 11, kp[59], bcx);
        w[13] = vaddq_u32(w[6], neon_sigma1(w[11])); H6_V_RND(d,e,f,g,h,a,b,c, vaddq_u32(w[13], vk[29])); H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 12, kp[60], bcx); H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 13, kp[61], bcx);
        vt = vaddq_u32(w[7], neon_sigma1(w[12])); w[14] = vaddq_u32(vt, v_s0_256); H6_V_RND(c,d,e,f,g,h,a,b, vaddq_u32(vt, v_p2_k30)); H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 14, kp[62], bcx); H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 15, kp[63], bcx);
        vt = vaddq_u32(neon_sigma0(w[0]), vaddq_u32(w[8], neon_sigma1(w[13]))); w[15] = vaddq_u32(vt, v_256); H6_V_RND(b,c,d,e,f,g,h,a, vaddq_u32(vt, v_p2_k31));

        /* Scalar #2 Pass 1 digest -> Pass 2 state */
        ws[0] = ctx->midstate[0] + as; ws[1] = ctx->midstate[1] + bs;
        ws[2] = ctx->midstate[2] + cs; ws[3] = ctx->midstate[3] + ds;
        ws[4] = ctx->midstate[4] + es; ws[5] = ctx->midstate[5] + fs;
        ws[6] = ctx->midstate[6] + gs; ws[7] = ctx->midstate[7] + hs;
        hs = SHA256D_PASS2_R0_A_BASE + ws[0];
        as = SHA256D_H0; bs = SHA256D_H1; cs = SHA256D_H2;
        ds = SHA256D_PASS2_R0_E_BASE + ws[0];
        es = SHA256D_H4; fs = SHA256D_H5; gs = 0;
        bcx = SHA256D_H0 ^ SHA256D_H1;

        /* NEON Pass 2 rounds 32..60 + Scalar #2 Pass 2 rounds 1..60 */
        H6_V_FULL(a,b,c,d,e,f,g,h, w, 0, vk, 32);  H6_S_RND_HK(hs,as,bs,cs,ds,es,fs,gs, SHA256D_PASS2_R1_HK + ws[1], bcx); H6_S_RND_HK(gs,hs,as,bs,cs,ds,es,fs, SHA256D_PASS2_R2_HK + ws[2], bcx);
        H6_V_FULL(h,a,b,c,d,e,f,g, w, 1, vk, 33);  H6_S_RND_HK(fs,gs,hs,as,bs,cs,ds,es, SHA256D_PASS2_R3_HK + ws[3], bcx); H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, ws[4] + kp[4], bcx);
        H6_V_FULL(g,h,a,b,c,d,e,f, w, 2, vk, 34);  H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, ws[5] + kp[5], bcx);               H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, ws[6] + kp[6], bcx);
        H6_V_FULL(f,g,h,a,b,c,d,e, w, 3, vk, 35);  H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, ws[7] + kp[7], bcx);               H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, SHA256D_PASS2_K8_W8, bcx);
        H6_V_FULL(e,f,g,h,a,b,c,d, w, 4, vk, 36);  H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, kp[9], bcx);                       H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, kp[10], bcx);
        H6_V_FULL(d,e,f,g,h,a,b,c, w, 5, vk, 37);  H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, kp[11], bcx);                      H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, kp[12], bcx);
        H6_V_FULL(c,d,e,f,g,h,a,b, w, 6, vk, 38);  H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, kp[13], bcx);                      H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, kp[14], bcx);
        H6_V_FULL(b,c,d,e,f,g,h,a, w, 7, vk, 39);  H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, SHA256D_PASS2_K15_W15, bcx);       ws[0] += sha256d_sigma0(ws[1]); H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, ws[0] + kp[16], bcx);
        H6_V_FULL(a,b,c,d,e,f,g,h, w, 8, vk, 40);  stmp = ws[1] + sha256d_sigma0(ws[2]); ws[1] = stmp + SHA256D_SIGMA1_256; H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, stmp + (kp[17] + SHA256D_SIGMA1_256), bcx); ws[2] += sha256d_sigma0(ws[3]) + sha256d_sigma1(ws[0]); H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, ws[2] + kp[18], bcx);
        H6_V_FULL(h,a,b,c,d,e,f,g, w, 9, vk, 41);  ws[3] += sha256d_sigma0(ws[4]) + sha256d_sigma1(ws[1]); H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, ws[3] + kp[19], bcx); ws[4] += sha256d_sigma0(ws[5]) + sha256d_sigma1(ws[2]); H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, ws[4] + kp[20], bcx);
        H6_V_FULL(g,h,a,b,c,d,e,f, w, 10, vk, 42); ws[5] += sha256d_sigma0(ws[6]) + sha256d_sigma1(ws[3]); H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, ws[5] + kp[21], bcx); stmp = ws[6] + sha256d_sigma0(ws[7]) + sha256d_sigma1(ws[4]); ws[6] = stmp + 256; H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, stmp + (kp[22] + 256), bcx);
        H6_V_FULL(f,g,h,a,b,c,d,e, w, 11, vk, 43); stmp = ws[7] + ws[0] + sha256d_sigma1(ws[5]); ws[7] = stmp + SHA256D_SIGMA0_0x80000000; H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, stmp + (kp[23] + SHA256D_SIGMA0_0x80000000), bcx); stmp = ws[1] + sha256d_sigma1(ws[6]); ws[8] = stmp + UINT32_C(0x80000000); H6_S_RND_BC(as,bs,cs,ds,es,fs,gs,hs, stmp + (kp[24] + UINT32_C(0x80000000)), bcx);
        H6_V_FULL(e,f,g,h,a,b,c,d, w, 12, vk, 44); ws[9] = ws[2] + sha256d_sigma1(ws[7]); H6_S_RND_BC(hs,as,bs,cs,ds,es,fs,gs, ws[9] + kp[25], bcx); ws[10] = ws[3] + sha256d_sigma1(ws[8]); H6_S_RND_BC(gs,hs,as,bs,cs,ds,es,fs, ws[10] + kp[26], bcx);
        H6_V_FULL(d,e,f,g,h,a,b,c, w, 13, vk, 45); ws[11] = ws[4] + sha256d_sigma1(ws[9]); H6_S_RND_BC(fs,gs,hs,as,bs,cs,ds,es, ws[11] + kp[27], bcx); ws[12] = ws[5] + sha256d_sigma1(ws[10]); H6_S_RND_BC(es,fs,gs,hs,as,bs,cs,ds, ws[12] + kp[28], bcx);
        H6_V_FULL(c,d,e,f,g,h,a,b, w, 14, vk, 46); ws[13] = ws[6] + sha256d_sigma1(ws[11]); H6_S_RND_BC(ds,es,fs,gs,hs,as,bs,cs, ws[13] + kp[29], bcx); stmp = ws[7] + sha256d_sigma1(ws[12]); ws[14] = stmp + SHA256D_SIGMA0_256; H6_S_RND_BC(cs,ds,es,fs,gs,hs,as,bs, stmp + (kp[30] + SHA256D_SIGMA0_256), bcx);
        H6_V_FULL(b,c,d,e,f,g,h,a, w, 15, vk, 47); stmp = sha256d_sigma0(ws[0]) + ws[8] + sha256d_sigma1(ws[13]); ws[15] = stmp + 256; H6_S_RND_BC(bs,cs,ds,es,fs,gs,hs,as, stmp + (kp[31] + 256), bcx); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 0, kp[32], bcx);
        H6_V_FULL(a,b,c,d,e,f,g,h, w, 0, vk, 48);  H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 1, kp[33], bcx);  H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 2, kp[34], bcx);
        H6_V_FULL(h,a,b,c,d,e,f,g, w, 1, vk, 49);  H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 3, kp[35], bcx);  H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 4, kp[36], bcx);
        H6_V_FULL(g,h,a,b,c,d,e,f, w, 2, vk, 50);  H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 5, kp[37], bcx);  H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 6, kp[38], bcx);
        H6_V_FULL(f,g,h,a,b,c,d,e, w, 3, vk, 51);  H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 7, kp[39], bcx);  H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 8, kp[40], bcx);
        H6_V_FULL(e,f,g,h,a,b,c,d, w, 4, vk, 52);  H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 9, kp[41], bcx);  H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 10, kp[42], bcx);
        H6_V_FULL(d,e,f,g,h,a,b,c, w, 5, vk, 53);  H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 11, kp[43], bcx); H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 12, kp[44], bcx);
        H6_V_FULL(c,d,e,f,g,h,a,b, w, 6, vk, 54);  H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 13, kp[45], bcx); H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 14, kp[46], bcx);
        H6_V_FULL(b,c,d,e,f,g,h,a, w, 7, vk, 55);  H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 15, kp[47], bcx); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 0, kp[48], bcx);
        H6_V_FULL(a,b,c,d,e,f,g,h, w, 8, vk, 56);  H6_S_FULL(hs,as,bs,cs,ds,es,fs,gs, ws, 1, kp[49], bcx);  H6_S_FULL(gs,hs,as,bs,cs,ds,es,fs, ws, 2, kp[50], bcx);
        H6_V_PART(c,d,e,f,g, w, 9, vk[57]);        H6_S_FULL(fs,gs,hs,as,bs,cs,ds,es, ws, 3, kp[51], bcx);  H6_S_FULL(es,fs,gs,hs,as,bs,cs,ds, ws, 4, kp[52], bcx); H6_S_FULL(ds,es,fs,gs,hs,as,bs,cs, ws, 5, kp[53], bcx);
        H6_V_PART(b,c,d,e,f, w, 10, vk[58]);       H6_S_FULL(cs,ds,es,fs,gs,hs,as,bs, ws, 6, kp[54], bcx);  H6_S_FULL(bs,cs,ds,es,fs,gs,hs,as, ws, 7, kp[55], bcx); H6_S_FULL(as,bs,cs,ds,es,fs,gs,hs, ws, 8, kp[56], bcx);
        H6_V_PART(a,b,c,d,e, w, 11, vk[59]);       H6_S_PART(cs,ds,es,fs,gs, ws, 9, kp[57]);                H6_S_PART(bs,cs,ds,es,fs, ws, 10, kp[58]);
        H6_V_PART(h,a,b,c,d, w, 12, v_p2_k60);     H6_S_PART(as,bs,cs,ds,es, ws, 11, kp[59]);               H6_S_PART(hs,as,bs,cs,ds, ws, 12, SHA256D_PASS2_K60_H7);

        uint32x4_t top_v = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(h)));
        if (SHA256D_UNLIKELY(vminvq_u32(top_v) <= target_top ||
                             sha256d_swap_word(hs) <= target_top)) {
            *groups_done = g_idx + 1;
            return 5U;
        }
    }

    *groups_done = groups;
    return 0U;
}

uint64_t sha256d_scan_neon(const struct sha256d_midstate_ctx *ctx,
                           uint32_t nonce, uint32_t count, uint32_t stride,
                           const uint8_t target[32],
                           const atomic_bool *stop_flag,
                           const volatile int *abort_flag,
                           sha256d_hit_cb on_hit, void *hit_user,
                           int *stopped_on_hit)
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

    *stopped_on_hit = 0;

    while (count - done >= SHA256D_NEON_WIDE_LANES &&
           !sha256d_should_stop(stop_flag, abort_flag)) {
        done += SHA256D_NEON_WIDE_LANES;
        if (neon_eval8(ctx, v_nonce0, v_nonce1, nonce, stride,
                       v_target_top, target, on_hit, hit_user)) {
            *stopped_on_hit = 1;
            return done;
        }
        nonce += step8;
        v_nonce0 = vaddq_u32(v_nonce0, v_step8);
        v_nonce1 = vaddq_u32(v_nonce1, v_step8);
    }

    if (count - done >= SHA256D_LANES &&
        !sha256d_should_stop(stop_flag, abort_flag)) {
        done += SHA256D_LANES;
        if (neon_eval4(ctx, v_nonce0, nonce, stride,
                       v_target_top, target, on_hit, hit_user)) {
            *stopped_on_hit = 1;
            return done;
        }
    }

    return done;
}

uint64_t sha256d_scan_neon_hybrid(const struct sha256d_midstate_ctx *ctx,
                                  uint32_t nonce, uint32_t count, uint32_t stride,
                                  const uint8_t target[32],
                                  const atomic_bool *stop_flag,
                                  const volatile int *abort_flag,
                                  sha256d_hit_cb on_hit, void *hit_user,
                                  int *stopped_on_hit)
{
    /* Poll stop/abort every 1024 groups (6144 nonces, ~2.9 ms on Pi 4). */
    enum { H6_CHUNK_GROUPS = 1024 };
    const uint32_t target_top = sha256d_load_be(target);
    const uint32x4_t v_target_top = vdupq_n_u32(target_top);
    uint64_t done = 0;

    *stopped_on_hit = 0;

    while (count - done >= SHA256D_NEON_HYBRID_LANES &&
           !sha256d_should_stop(stop_flag, abort_flag)) {
        uint32_t rem_groups = (uint32_t)((count - done) / SHA256D_NEON_HYBRID_LANES);
        uint32_t chunk_groups = rem_groups > H6_CHUNK_GROUPS ? H6_CHUNK_GROUPS : rem_groups;
        uint32_t groups_done = 0;

        uint32_t cand_mask = h6_scan_chunk(ctx, neon_vk, neon_k, nonce, stride,
                                           chunk_groups, target_top, &groups_done);

        uint64_t scanned = (uint64_t)groups_done * SHA256D_NEON_HYBRID_LANES;
        done += scanned;
        uint32_t next_nonce = nonce + (uint32_t)scanned * stride;

        if (cand_mask != 0) {
            uint32_t cand_base = next_nonce - SHA256D_NEON_HYBRID_LANES * stride;
            if (cand_mask & 1U) {
                for (unsigned lane = 0; lane < SHA256D_LANES; ++lane) {
                    if (eval_and_check_scalar_full(ctx, cand_base + lane * stride,
                                                   target, on_hit, hit_user)) {
                        *stopped_on_hit = 1;
                        return done;
                    }
                }
            }
            if ((cand_mask & 2U) &&
                eval_and_check_scalar_full(ctx, cand_base + 4 * stride,
                                           target, on_hit, hit_user)) {
                *stopped_on_hit = 1;
                return done;
            }
            if ((cand_mask & 4U) &&
                eval_and_check_scalar_full(ctx, cand_base + 5 * stride,
                                           target, on_hit, hit_user)) {
                *stopped_on_hit = 1;
                return done;
            }
        }

        nonce = next_nonce;
    }

    if (count - done >= SHA256D_LANES &&
        !sha256d_should_stop(stop_flag, abort_flag)) {
        const uint32_t init[4] = {
            nonce,
            nonce + stride,
            nonce + 2 * stride,
            nonce + 3 * stride,
        };
        uint32x4_t v_nonce = vld1q_u32(init);
        done += SHA256D_LANES;
        if (neon_eval4(ctx, v_nonce, nonce, stride,
                       v_target_top, target, on_hit, hit_user)) {
            *stopped_on_hit = 1;
            return done;
        }
    }

    return done;
}
