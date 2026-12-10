#include "sha256d_internal.h"

#include <arm_neon.h>
#include <stddef.h>
#include <string.h>

/*
 * ARMv8 NEON and NEON+scalar SHA-256d backends for Raspberry Pi 4 (Cortex-A72).
 *
 * Hot nonce-scanning loops live in sha256d_aarch64.S:
 *   - sha256d_n4_chunk_aarch64  : 4-way zero-spill software-pipelined NEON
 *   - sha256d_h13_chunk_aarch64 : 13-way (8 NEON + 5 scalar, 6.5 lanes/pass)
 *                                 dual-issue hybrid sized to fit in 48 KiB L1i
 *
 * Candidate nonces that pass the round-60 top-word filter (probability ~2^-32)
 * are verified in strict ascending nonce order on the cold scalar path.
 */

_Static_assert(offsetof(struct sha256d_midstate_ctx, midstate) == 0, "midstate offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, state3) == 32, "state3 offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, r3_a_base) == 64, "r3_a_base offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, r3_e_base) == 68, "r3_e_base offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, r4_hk) == 72, "r4_hk offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, r5_hk) == 76, "r5_hk offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, r6_hk) == 80, "r6_hk offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, r4_bc_xor) == 84, "r4_bc_xor offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w16) == 96, "w16 offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w17) == 100, "w17 offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w18_base) == 104, "w18_base offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w19_base) == 108, "w19_base offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w16_k16) == 112, "w16_k16 offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w17_k17) == 116, "w17_k17 offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w18_k18) == 120, "w18_k18 offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w19_k19) == 124, "w19_k19 offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w16_k23) == 128, "w16_k23 offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w17_k24) == 132, "w17_k24 offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w31_base) == 136, "w31_base offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w32_base) == 140, "w32_base offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w31_k31) == 144, "w31_k31 offset");
_Static_assert(offsetof(struct sha256d_midstate_ctx, w32_k32) == 148, "w32_k32 offset");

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

#define ROUND1(a, b, c, d, e, f, g, h, wk) do { \
    uint32x4_t _ch = vbslq_u32((e), (f), (g)); \
    uint32x4_t _t1 = vaddq_u32(vaddq_u32((h), (wk)), _ch); \
    _t1 = vaddq_u32(_t1, neon_sum1(e)); \
    uint32x4_t _maj = vbslq_u32(veorq_u32((b), (c)), (a), (b)); \
    (d) = vaddq_u32((d), _t1); \
    (h) = vaddq_u32(_t1, vaddq_u32(neon_sum0(a), _maj)); \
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

static inline uint32_t scalar_sum0(uint32_t x)
{
    return sha256d_rotr(x, 2) ^ sha256d_rotr(x, 13) ^ sha256d_rotr(x, 22);
}

static inline uint32_t scalar_sum1(uint32_t x)
{
    return sha256d_rotr(x, 6) ^ sha256d_rotr(x, 11) ^ sha256d_rotr(x, 25);
}

static inline int neon_meets_target(const uint8_t hash[32], const uint8_t target[32])
{
    for (unsigned i = 0; i < 32; ++i) {
        if (hash[31 - i] != target[i])
            return hash[31 - i] < target[i];
    }
    return 1;
}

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

uint64_t sha256d_scan_neon(const struct sha256d_midstate_ctx *ctx,
                           uint32_t nonce, uint32_t count, uint32_t stride,
                           const uint8_t target[32],
                           const atomic_bool *stop_flag,
                           const volatile int *abort_flag,
                           sha256d_hit_cb on_hit, void *hit_user,
                           int *stopped_on_hit)
{
    /* Poll stop/abort every 1024 groups (4096 nonces, ~2.2 ms on Pi 4). */
    enum { N4_CHUNK_GROUPS = 1024 };
    const uint32_t target_top = sha256d_load_be(target);
    uint64_t done = 0;

    *stopped_on_hit = 0;

    while (count - done >= SHA256D_LANES &&
           !sha256d_should_stop(stop_flag, abort_flag)) {
        uint32_t rem_groups = (uint32_t)((count - done) / SHA256D_LANES);
        uint32_t chunk_groups = rem_groups > N4_CHUNK_GROUPS ? N4_CHUNK_GROUPS : rem_groups;
        uint32_t groups_done = 0;

        uint32_t cand = sha256d_n4_chunk_aarch64(ctx, nonce, stride, chunk_groups,
                                                 target_top, &groups_done);

        uint64_t scanned = (uint64_t)groups_done * SHA256D_LANES;
        done += scanned;
        uint32_t next_nonce = nonce + (uint32_t)scanned * stride;

        if (SHA256D_UNLIKELY(cand != 0)) {
            uint32_t cand_base = next_nonce - SHA256D_LANES * stride;
            for (unsigned lane = 0; lane < SHA256D_LANES; ++lane) {
                if (eval_and_check_scalar_full(ctx, cand_base + lane * stride,
                                               target, on_hit, hit_user)) {
                    *stopped_on_hit = 1;
                    return done;
                }
            }
        }

        nonce = next_nonce;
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
    /* Poll stop/abort every 512 groups (6656 nonces, ~2.9 ms on Pi 4). */
    enum { H13_CHUNK_GROUPS = 512 };
    const uint32_t target_top = sha256d_load_be(target);
    uint64_t done = 0;

    *stopped_on_hit = 0;

    while (count - done >= SHA256D_NEON_HYBRID_LANES &&
           !sha256d_should_stop(stop_flag, abort_flag)) {
        uint32_t rem_groups = (uint32_t)((count - done) / SHA256D_NEON_HYBRID_LANES);
        uint32_t chunk_groups = rem_groups > H13_CHUNK_GROUPS ? H13_CHUNK_GROUPS : rem_groups;
        uint32_t groups_done = 0;

        uint32_t cand = sha256d_h13_chunk_aarch64(ctx, nonce, stride, chunk_groups,
                                                  target_top, &groups_done);

        uint64_t scanned = (uint64_t)groups_done * SHA256D_NEON_HYBRID_LANES;
        done += scanned;
        uint32_t next_nonce = nonce + (uint32_t)scanned * stride;

        if (SHA256D_UNLIKELY(cand != 0)) {
            uint32_t last_k = ((groups_done - 1U) % SHA256D_NEON_HYBRID_BATCH_GROUPS) + 1U;
            uint32_t cand_count = last_k * SHA256D_NEON_HYBRID_LANES;
            uint32_t cand_base = next_nonce - cand_count * stride;
            for (uint32_t idx = 0; idx < cand_count; ++idx) {
                if (eval_and_check_scalar_full(ctx, cand_base + idx * stride,
                                               target, on_hit, hit_user)) {
                    *stopped_on_hit = 1;
                    return done;
                }
            }
        }

        nonce = next_nonce;
    }

    if (count - done >= SHA256D_LANES &&
        !sha256d_should_stop(stop_flag, abort_flag)) {
        int sub_stopped = 0;
        done += sha256d_scan_neon(ctx, nonce, (uint32_t)(count - done), stride,
                                  target, stop_flag, abort_flag, on_hit, hit_user,
                                  &sub_stopped);
        if (sub_stopped) {
            *stopped_on_hit = 1;
            return done;
        }
    }

    return done;
}
