#include "sha256d_internal.h"

#include <arm_neon.h>

/* Each lane holds the same word position in a different message. */
#define ROR(x, n) vsriq_n_u32(vshlq_n_u32((x), 32 - (n)), (x), (n))

static void compress_lanes(uint32x4_t state[8], uint32x4_t w[16])
{
    uint32x4_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32x4_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (unsigned i = 0; i < 64; ++i) {
        unsigned slot = i & 15;
        if (i >= 16) {
            uint32x4_t x = w[(i - 15) & 15], y = w[(i - 2) & 15];
            uint32x4_t s0 = veorq_u32(veorq_u32(ROR(x, 7), ROR(x, 18)), vshrq_n_u32(x, 3));
            uint32x4_t s1 = veorq_u32(veorq_u32(ROR(y, 17), ROR(y, 19)), vshrq_n_u32(y, 10));
            w[slot] = vaddq_u32(vaddq_u32(w[slot], s0), vaddq_u32(w[(i - 7) & 15], s1));
        }
        uint32x4_t sum1 = veorq_u32(veorq_u32(ROR(e, 6), ROR(e, 11)), ROR(e, 25));
        uint32x4_t choose = vbslq_u32(e, f, g);
        uint32x4_t t1 = vaddq_u32(vaddq_u32(h, sum1), choose);
        t1 = vaddq_u32(t1, vaddq_u32(vdupq_n_u32(sha256d_round_constants[i]), w[slot]));
        uint32x4_t sum0 = veorq_u32(veorq_u32(ROR(a, 2), ROR(a, 13)), ROR(a, 22));
        uint32x4_t majority = vorrq_u32(vandq_u32(a, b), vandq_u32(vorrq_u32(a, b), c));
        h = g;
        g = f;
        f = e;
        e = vaddq_u32(d, t1);
        d = c;
        c = b;
        b = a;
        a = vaddq_u32(t1, vaddq_u32(sum0, majority));
    }

    state[0] = vaddq_u32(state[0], a);
    state[1] = vaddq_u32(state[1], b);
    state[2] = vaddq_u32(state[2], c);
    state[3] = vaddq_u32(state[3], d);
    state[4] = vaddq_u32(state[4], e);
    state[5] = vaddq_u32(state[5], f);
    state[6] = vaddq_u32(state[6], g);
    state[7] = vaddq_u32(state[7], h);
}

void sha256d_compress_neon(uint32_t state[8], const uint32_t block[16])
{
    uint32x4_t lanes[8], w[16];
    for (unsigned i = 0; i < 8; ++i)
        lanes[i] = vdupq_n_u32(state[i]);
    for (unsigned i = 0; i < 16; ++i)
        w[i] = vdupq_n_u32(block[i]);
    compress_lanes(lanes, w);
    for (unsigned i = 0; i < 8; ++i)
        state[i] = vgetq_lane_u32(lanes[i], 0);
}

static void compress_lanes_midstate(const struct sha256d_midstate_ctx *ctx,
                                    uint32x4_t w3, uint32x4_t state[8])
{
    uint32x4_t w[16];
    uint32x4_t s0_w3 = veorq_u32(veorq_u32(ROR(w3, 7), ROR(w3, 18)), vshrq_n_u32(w3, 3));

    /* Slots 0..3 hold W[16..19]; slots 4..15 hold W[4..15]. */
    w[0] = vdupq_n_u32(ctx->w16);
    w[1] = vdupq_n_u32(ctx->w17);
    w[2] = vaddq_u32(vdupq_n_u32(ctx->w18_base), s0_w3);
    w[3] = vaddq_u32(w3, vdupq_n_u32(ctx->w19_base));
    w[4] = vdupq_n_u32(UINT32_C(0x80000000));
    for (unsigned i = 5; i < 15; ++i)
        w[i] = vdupq_n_u32(0);
    w[15] = vdupq_n_u32(640);

    uint32x4_t a = vaddq_u32(vdupq_n_u32(ctx->r3_a_base), w3);
    uint32x4_t b = vdupq_n_u32(ctx->state3[0]);
    uint32x4_t c = vdupq_n_u32(ctx->state3[1]);
    uint32x4_t d = vdupq_n_u32(ctx->state3[2]);
    uint32x4_t e = vaddq_u32(vdupq_n_u32(ctx->r3_e_base), w3);
    uint32x4_t f = vdupq_n_u32(ctx->state3[4]);
    uint32x4_t g = vdupq_n_u32(ctx->state3[5]);
    uint32x4_t h = vdupq_n_u32(ctx->state3[6]);

    for (unsigned i = 4; i < 64; ++i) {
        unsigned slot = i & 15;
        if (i >= 20) {
            uint32x4_t x = w[(i - 15) & 15], y = w[(i - 2) & 15];
            uint32x4_t s0 = veorq_u32(veorq_u32(ROR(x, 7), ROR(x, 18)), vshrq_n_u32(x, 3));
            uint32x4_t s1 = veorq_u32(veorq_u32(ROR(y, 17), ROR(y, 19)), vshrq_n_u32(y, 10));
            w[slot] = vaddq_u32(vaddq_u32(w[slot], s0), vaddq_u32(w[(i - 7) & 15], s1));
        }
        uint32x4_t sum1 = veorq_u32(veorq_u32(ROR(e, 6), ROR(e, 11)), ROR(e, 25));
        uint32x4_t choose = vbslq_u32(e, f, g);
        uint32x4_t t1 = vaddq_u32(vaddq_u32(h, sum1), choose);
        t1 = vaddq_u32(t1, vaddq_u32(vdupq_n_u32(sha256d_round_constants[i]), w[slot]));
        uint32x4_t sum0 = veorq_u32(veorq_u32(ROR(a, 2), ROR(a, 13)), ROR(a, 22));
        uint32x4_t majority = vorrq_u32(vandq_u32(a, b), vandq_u32(vorrq_u32(a, b), c));
        h = g;
        g = f;
        f = e;
        e = vaddq_u32(d, t1);
        d = c;
        c = b;
        b = a;
        a = vaddq_u32(t1, vaddq_u32(sum0, majority));
    }

    state[0] = vaddq_u32(vdupq_n_u32(ctx->midstate[0]), a);
    state[1] = vaddq_u32(vdupq_n_u32(ctx->midstate[1]), b);
    state[2] = vaddq_u32(vdupq_n_u32(ctx->midstate[2]), c);
    state[3] = vaddq_u32(vdupq_n_u32(ctx->midstate[3]), d);
    state[4] = vaddq_u32(vdupq_n_u32(ctx->midstate[4]), e);
    state[5] = vaddq_u32(vdupq_n_u32(ctx->midstate[5]), f);
    state[6] = vaddq_u32(vdupq_n_u32(ctx->midstate[6]), g);
    state[7] = vaddq_u32(vdupq_n_u32(ctx->midstate[7]), h);
}

void sha256d_nonces_neon(const struct sha256d_midstate_ctx *ctx,
                         uint32_t nonce, uint32_t stride, uint8_t hashes[SHA256D_LANES][32])
{
    const uint32_t nonces[SHA256D_LANES] = {
        nonce, nonce + stride, nonce + 2 * stride, nonce + 3 * stride,
    };
    uint32x4_t state[8], w[16];
    uint32x4_t w3 = vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u32(vld1q_u32(nonces))));
    compress_lanes_midstate(ctx, w3, state);

    for (unsigned i = 0; i < 8; ++i) {
        w[i] = state[i];
        state[i] = vdupq_n_u32(sha256d_initial_state[i]);
    }
    w[8] = vdupq_n_u32(UINT32_C(0x80000000));
    for (unsigned i = 9; i < 15; ++i)
        w[i] = vdupq_n_u32(0);
    w[15] = vdupq_n_u32(256);
    compress_lanes(state, w);

    for (unsigned i = 0; i < 8; ++i) {
        uint32_t words[SHA256D_LANES];
        vst1q_u32(words, state[i]);
        for (unsigned lane = 0; lane < SHA256D_LANES; ++lane)
            sha256d_store_be(hashes[lane] + 4 * i, words[lane]);
    }
}
