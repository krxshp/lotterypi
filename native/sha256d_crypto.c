#include "sha256d_internal.h"

#include <arm_neon.h>

static inline void rounds(uint32x4_t *abcd, uint32x4_t *efgh, uint32x4_t w,
                          unsigned offset)
{
    uint32x4_t saved_abcd = *abcd;
    uint32x4_t wk = vaddq_u32(w, vld1q_u32(sha256d_round_constants + offset));
    *abcd = vsha256hq_u32(saved_abcd, *efgh, wk);
    *efgh = vsha256h2q_u32(*efgh, saved_abcd, wk);
}

static inline uint32x4_t schedule(uint32x4_t w0, uint32x4_t w1,
                                  uint32x4_t w2, uint32x4_t w3)
{
    return vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3);
}

void sha256d_compress_crypto(uint32_t state[8], const uint32_t block[16])
{
    const uint32x4_t initial_abcd = vld1q_u32(state);
    const uint32x4_t initial_efgh = vld1q_u32(state + 4);
    uint32x4_t abcd = initial_abcd, efgh = initial_efgh;
    uint32x4_t w0 = vld1q_u32(block), w1 = vld1q_u32(block + 4);
    uint32x4_t w2 = vld1q_u32(block + 8), w3 = vld1q_u32(block + 12);

    for (unsigned i = 0; i < 48; i += 16) {
        rounds(&abcd, &efgh, w0, i);
        w0 = schedule(w0, w1, w2, w3);
        rounds(&abcd, &efgh, w1, i + 4);
        w1 = schedule(w1, w2, w3, w0);
        rounds(&abcd, &efgh, w2, i + 8);
        w2 = schedule(w2, w3, w0, w1);
        rounds(&abcd, &efgh, w3, i + 12);
        w3 = schedule(w3, w0, w1, w2);
    }
    rounds(&abcd, &efgh, w0, 48);
    rounds(&abcd, &efgh, w1, 52);
    rounds(&abcd, &efgh, w2, 56);
    rounds(&abcd, &efgh, w3, 60);
    vst1q_u32(state, vaddq_u32(abcd, initial_abcd));
    vst1q_u32(state + 4, vaddq_u32(efgh, initial_efgh));
}

void sha256d_compress_midstate_crypto(const struct sha256d_midstate_ctx *ctx,
                                      uint32_t w3_word, uint32_t out[8])
{
    const uint32x4_t initial_abcd = vld1q_u32(ctx->midstate);
    const uint32x4_t initial_efgh = vld1q_u32(ctx->midstate + 4);
    const uint32_t abcd4[4] = {
        ctx->r3_a_base + w3_word, ctx->state3[0], ctx->state3[1], ctx->state3[2],
    };
    const uint32_t efgh4[4] = {
        ctx->r3_e_base + w3_word, ctx->state3[4], ctx->state3[5], ctx->state3[6],
    };
    const uint32_t w16_19[4] = {
        ctx->w16,
        ctx->w17,
        ctx->w18_base + sha256d_sigma0(w3_word),
        w3_word + ctx->w19_base,
    };
    static const uint32_t pad_w1[4] = { UINT32_C(0x80000000), 0, 0, 0 };
    static const uint32_t pad_w3[4] = { 0, 0, 0, 640 };

    uint32x4_t abcd = vld1q_u32(abcd4);
    uint32x4_t efgh = vld1q_u32(efgh4);
    uint32x4_t w0 = vld1q_u32(w16_19);
    uint32x4_t w1 = vld1q_u32(pad_w1);
    uint32x4_t w2 = vdupq_n_u32(0);
    uint32x4_t w3 = vld1q_u32(pad_w3);

    rounds(&abcd, &efgh, w1, 4);
    w1 = schedule(w1, w2, w3, w0);
    rounds(&abcd, &efgh, w2, 8);
    w2 = schedule(w2, w3, w0, w1);
    rounds(&abcd, &efgh, w3, 12);
    w3 = schedule(w3, w0, w1, w2);

    for (unsigned i = 16; i < 48; i += 16) {
        rounds(&abcd, &efgh, w0, i);
        w0 = schedule(w0, w1, w2, w3);
        rounds(&abcd, &efgh, w1, i + 4);
        w1 = schedule(w1, w2, w3, w0);
        rounds(&abcd, &efgh, w2, i + 8);
        w2 = schedule(w2, w3, w0, w1);
        rounds(&abcd, &efgh, w3, i + 12);
        w3 = schedule(w3, w0, w1, w2);
    }
    rounds(&abcd, &efgh, w0, 48);
    rounds(&abcd, &efgh, w1, 52);
    rounds(&abcd, &efgh, w2, 56);
    rounds(&abcd, &efgh, w3, 60);
    vst1q_u32(out, vaddq_u32(abcd, initial_abcd));
    vst1q_u32(out + 4, vaddq_u32(efgh, initial_efgh));
}
