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

static inline void rounds2(uint32x4_t *abcd_a, uint32x4_t *efgh_a, uint32x4_t w_a,
                           uint32x4_t *abcd_b, uint32x4_t *efgh_b, uint32x4_t w_b,
                           unsigned offset)
{
    uint32x4_t k = vld1q_u32(sha256d_round_constants + offset);
    uint32x4_t saved_a = *abcd_a;
    uint32x4_t saved_b = *abcd_b;
    uint32x4_t wk_a = vaddq_u32(w_a, k);
    uint32x4_t wk_b = vaddq_u32(w_b, k);
    *abcd_a = vsha256hq_u32(saved_a, *efgh_a, wk_a);
    *abcd_b = vsha256hq_u32(saved_b, *efgh_b, wk_b);
    *efgh_a = vsha256h2q_u32(*efgh_a, saved_a, wk_a);
    *efgh_b = vsha256h2q_u32(*efgh_b, saved_b, wk_b);
}

static inline void schedule2(uint32x4_t *w0_a, uint32x4_t w1_a,
                             uint32x4_t w2_a, uint32x4_t w3_a,
                             uint32x4_t *w0_b, uint32x4_t w1_b,
                             uint32x4_t w2_b, uint32x4_t w3_b)
{
    uint32x4_t su0_a = vsha256su0q_u32(*w0_a, w1_a);
    uint32x4_t su0_b = vsha256su0q_u32(*w0_b, w1_b);
    *w0_a = vsha256su1q_u32(su0_a, w2_a, w3_a);
    *w0_b = vsha256su1q_u32(su0_b, w2_b, w3_b);
}

static inline void store_digest_be(uint8_t out[32], uint32x4_t abcd, uint32x4_t efgh)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    vst1q_u8(out, vrev32q_u8(vreinterpretq_u8_u32(abcd)));
    vst1q_u8(out + 16, vrev32q_u8(vreinterpretq_u8_u32(efgh)));
#else
    uint32_t words[8];
    vst1q_u32(words, abcd);
    vst1q_u32(words + 4, efgh);
    for (unsigned i = 0; i < 8; ++i)
        sha256d_store_be(out + 4 * i, words[i]);
#endif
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

unsigned sha256d_nonces2_crypto(const struct sha256d_midstate_ctx *ctx,
                                uint32_t nonce, uint32_t stride,
                                uint32_t target_top, uint8_t hashes[2][32])
{
    const uint32_t w3_a_word = sha256d_swap_word(nonce);
    const uint32_t w3_b_word = sha256d_swap_word(nonce + stride);
    const uint32x4_t initial_abcd = vld1q_u32(ctx->midstate);
    const uint32x4_t initial_efgh = vld1q_u32(ctx->midstate + 4);

    const uint32_t abcd4_a[4] = {
        ctx->r3_a_base + w3_a_word, ctx->state3[0], ctx->state3[1], ctx->state3[2],
    };
    const uint32_t efgh4_a[4] = {
        ctx->r3_e_base + w3_a_word, ctx->state3[4], ctx->state3[5], ctx->state3[6],
    };
    const uint32_t w16_19_a[4] = {
        ctx->w16,
        ctx->w17,
        ctx->w18_base + sha256d_sigma0(w3_a_word),
        w3_a_word + ctx->w19_base,
    };

    const uint32_t abcd4_b[4] = {
        ctx->r3_a_base + w3_b_word, ctx->state3[0], ctx->state3[1], ctx->state3[2],
    };
    const uint32_t efgh4_b[4] = {
        ctx->r3_e_base + w3_b_word, ctx->state3[4], ctx->state3[5], ctx->state3[6],
    };
    const uint32_t w16_19_b[4] = {
        ctx->w16,
        ctx->w17,
        ctx->w18_base + sha256d_sigma0(w3_b_word),
        w3_b_word + ctx->w19_base,
    };

    static const uint32_t pad1_w1[4] = { UINT32_C(0x80000000), 0, 0, 0 };
    static const uint32_t pad1_w3[4] = { 0, 0, 0, 640 };
    static const uint32_t pad2_w2[4] = { UINT32_C(0x80000000), 0, 0, 0 };
    static const uint32_t pad2_w3[4] = { 0, 0, 0, 256 };

    uint32x4_t abcd_a = vld1q_u32(abcd4_a);
    uint32x4_t efgh_a = vld1q_u32(efgh4_a);
    uint32x4_t abcd_b = vld1q_u32(abcd4_b);
    uint32x4_t efgh_b = vld1q_u32(efgh4_b);

    uint32x4_t w0_a = vld1q_u32(w16_19_a);
    uint32x4_t w0_b = vld1q_u32(w16_19_b);
    uint32x4_t w1_a = vld1q_u32(pad1_w1);
    uint32x4_t w1_b = w1_a;
    uint32x4_t w2_a = vdupq_n_u32(0);
    uint32x4_t w2_b = w2_a;
    uint32x4_t w3_a = vld1q_u32(pad1_w3);
    uint32x4_t w3_b = w3_a;

    /* First SHA-256 from midstate (rounds 4..63), interleaved across two nonces. */
    rounds2(&abcd_a, &efgh_a, w1_a, &abcd_b, &efgh_b, w1_b, 4);
    schedule2(&w1_a, w2_a, w3_a, w0_a, &w1_b, w2_b, w3_b, w0_b);
    rounds2(&abcd_a, &efgh_a, w2_a, &abcd_b, &efgh_b, w2_b, 8);
    schedule2(&w2_a, w3_a, w0_a, w1_a, &w2_b, w3_b, w0_b, w1_b);
    rounds2(&abcd_a, &efgh_a, w3_a, &abcd_b, &efgh_b, w3_b, 12);
    schedule2(&w3_a, w0_a, w1_a, w2_a, &w3_b, w0_b, w1_b, w2_b);

    for (unsigned i = 16; i < 48; i += 16) {
        rounds2(&abcd_a, &efgh_a, w0_a, &abcd_b, &efgh_b, w0_b, i);
        schedule2(&w0_a, w1_a, w2_a, w3_a, &w0_b, w1_b, w2_b, w3_b);
        rounds2(&abcd_a, &efgh_a, w1_a, &abcd_b, &efgh_b, w1_b, i + 4);
        schedule2(&w1_a, w2_a, w3_a, w0_a, &w1_b, w2_b, w3_b, w0_b);
        rounds2(&abcd_a, &efgh_a, w2_a, &abcd_b, &efgh_b, w2_b, i + 8);
        schedule2(&w2_a, w3_a, w0_a, w1_a, &w2_b, w3_b, w0_b, w1_b);
        rounds2(&abcd_a, &efgh_a, w3_a, &abcd_b, &efgh_b, w3_b, i + 12);
        schedule2(&w3_a, w0_a, w1_a, w2_a, &w3_b, w0_b, w1_b, w2_b);
    }
    rounds2(&abcd_a, &efgh_a, w0_a, &abcd_b, &efgh_b, w0_b, 48);
    rounds2(&abcd_a, &efgh_a, w1_a, &abcd_b, &efgh_b, w1_b, 52);
    rounds2(&abcd_a, &efgh_a, w2_a, &abcd_b, &efgh_b, w2_b, 56);
    rounds2(&abcd_a, &efgh_a, w3_a, &abcd_b, &efgh_b, w3_b, 60);

    /* Feed first digests directly into the second SHA-256 pass. */
    w0_a = vaddq_u32(abcd_a, initial_abcd);
    w1_a = vaddq_u32(efgh_a, initial_efgh);
    w0_b = vaddq_u32(abcd_b, initial_abcd);
    w1_b = vaddq_u32(efgh_b, initial_efgh);
    w2_a = vld1q_u32(pad2_w2);
    w2_b = w2_a;
    w3_a = vld1q_u32(pad2_w3);
    w3_b = w3_a;

    const uint32x4_t init2_abcd = vld1q_u32(sha256d_initial_state);
    const uint32x4_t init2_efgh = vld1q_u32(sha256d_initial_state + 4);
    abcd_a = init2_abcd;
    efgh_a = init2_efgh;
    abcd_b = init2_abcd;
    efgh_b = init2_efgh;

    for (unsigned i = 0; i < 48; i += 16) {
        rounds2(&abcd_a, &efgh_a, w0_a, &abcd_b, &efgh_b, w0_b, i);
        schedule2(&w0_a, w1_a, w2_a, w3_a, &w0_b, w1_b, w2_b, w3_b);
        rounds2(&abcd_a, &efgh_a, w1_a, &abcd_b, &efgh_b, w1_b, i + 4);
        schedule2(&w1_a, w2_a, w3_a, w0_a, &w1_b, w2_b, w3_b, w0_b);
        rounds2(&abcd_a, &efgh_a, w2_a, &abcd_b, &efgh_b, w2_b, i + 8);
        schedule2(&w2_a, w3_a, w0_a, w1_a, &w2_b, w3_b, w0_b, w1_b);
        rounds2(&abcd_a, &efgh_a, w3_a, &abcd_b, &efgh_b, w3_b, i + 12);
        schedule2(&w3_a, w0_a, w1_a, w2_a, &w3_b, w0_b, w1_b, w2_b);
    }
    rounds2(&abcd_a, &efgh_a, w0_a, &abcd_b, &efgh_b, w0_b, 48);
    rounds2(&abcd_a, &efgh_a, w1_a, &abcd_b, &efgh_b, w1_b, 52);
    rounds2(&abcd_a, &efgh_a, w2_a, &abcd_b, &efgh_b, w2_b, 56);
    rounds2(&abcd_a, &efgh_a, w3_a, &abcd_b, &efgh_b, w3_b, 60);

    /* Bitcoin compares the digest as a little-endian integer. Reject by its
     * high word before writing the full digest for a possible hit. */
    efgh_a = vaddq_u32(efgh_a, init2_efgh);
    efgh_b = vaddq_u32(efgh_b, init2_efgh);
    unsigned candidates = 0;
    if (SHA256D_UNLIKELY(__builtin_bswap32(vgetq_lane_u32(efgh_a, 3)) <= target_top)) {
        store_digest_be(hashes[0], vaddq_u32(abcd_a, init2_abcd), efgh_a);
        candidates |= 1;
    }
    if (SHA256D_UNLIKELY(__builtin_bswap32(vgetq_lane_u32(efgh_b, 3)) <= target_top)) {
        store_digest_be(hashes[1], vaddq_u32(abcd_b, init2_abcd), efgh_b);
        candidates |= 2;
    }
    return candidates;
}
