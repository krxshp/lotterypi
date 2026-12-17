#include "sha256d_internal.h"

#include <arm_neon.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

static const _Alignas(16) uint32_t k_pad_w1[4] = { UINT32_C(0x80000000), 0, 0, 0 };
static const _Alignas(16) uint32_t k_pad1_w3[4] = { 0, 0, 0, 640 };
static const _Alignas(16) uint32_t k_pad2_w3[4] = { 0, 0, 0, 256 };

/* Pre-summed (W + K) constant vectors for padding rounds in Pass 1 and Pass 2. */
static const _Alignas(16) uint32_t k_p1_wk4[4] = {
    UINT32_C(0x3956c25b) + UINT32_C(0x80000000),
    UINT32_C(0x59f111f1),
    UINT32_C(0x923f82a4),
    UINT32_C(0xab1c5ed5),
};
static const _Alignas(16) uint32_t k_p1_wk8[4] = {
    UINT32_C(0xd807aa98),
    UINT32_C(0x12835b01),
    UINT32_C(0x243185be),
    UINT32_C(0x550c7dc3),
};
static const _Alignas(16) uint32_t k_p1_wk12[4] = {
    UINT32_C(0x72be5d74),
    UINT32_C(0x80deb1fe),
    UINT32_C(0x9bdc06a7),
    UINT32_C(0xc19bf174) + UINT32_C(640),
};
static const _Alignas(16) uint32_t k_p2_wk8[4] = {
    UINT32_C(0xd807aa98) + UINT32_C(0x80000000),
    UINT32_C(0x12835b01),
    UINT32_C(0x243185be),
    UINT32_C(0x550c7dc3),
};
static const _Alignas(16) uint32_t k_p2_wk12[4] = {
    UINT32_C(0x72be5d74),
    UINT32_C(0x80deb1fe),
    UINT32_C(0x9bdc06a7),
    UINT32_C(0xc19bf174) + UINT32_C(256),
};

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

static inline void rounds2_kp(uint32x4_t *abcd_a, uint32x4_t *efgh_a, uint32x4_t w_a,
                              uint32x4_t *abcd_b, uint32x4_t *efgh_b, uint32x4_t w_b,
                              const uint32_t *kp, unsigned offset)
{
    uint32x4_t k = vld1q_u32(kp + offset);
    uint32x4_t saved_a = *abcd_a;
    uint32x4_t saved_b = *abcd_b;
    uint32x4_t wk_a = vaddq_u32(w_a, k);
    uint32x4_t wk_b = vaddq_u32(w_b, k);
    *abcd_a = vsha256hq_u32(saved_a, *efgh_a, wk_a);
    *abcd_b = vsha256hq_u32(saved_b, *efgh_b, wk_b);
    *efgh_a = vsha256h2q_u32(*efgh_a, saved_a, wk_a);
    *efgh_b = vsha256h2q_u32(*efgh_b, saved_b, wk_b);
}

static inline void rounds2(uint32x4_t *abcd_a, uint32x4_t *efgh_a, uint32x4_t w_a,
                           uint32x4_t *abcd_b, uint32x4_t *efgh_b, uint32x4_t w_b,
                           unsigned offset)
{
    rounds2_kp(abcd_a, efgh_a, w_a, abcd_b, efgh_b, w_b, sha256d_round_constants, offset);
}

static inline void rounds2_const(uint32x4_t *abcd_a, uint32x4_t *efgh_a,
                                 uint32x4_t *abcd_b, uint32x4_t *efgh_b,
                                 uint32x4_t wk)
{
    uint32x4_t saved_a = *abcd_a;
    uint32x4_t saved_b = *abcd_b;
    *abcd_a = vsha256hq_u32(saved_a, *efgh_a, wk);
    *abcd_b = vsha256hq_u32(saved_b, *efgh_b, wk);
    *efgh_a = vsha256h2q_u32(*efgh_a, saved_a, wk);
    *efgh_b = vsha256h2q_u32(*efgh_b, saved_b, wk);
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

static inline void rounds3_kp(uint32x4_t *abcd_0, uint32x4_t *efgh_0, uint32x4_t w_0,
                              uint32x4_t *abcd_1, uint32x4_t *efgh_1, uint32x4_t w_1,
                              uint32x4_t *abcd_2, uint32x4_t *efgh_2, uint32x4_t w_2,
                              const uint32_t *kp, unsigned offset)
{
    uint32x4_t k = vld1q_u32(kp + offset);
    uint32x4_t wk_0 = vaddq_u32(w_0, k);
    uint32x4_t wk_1 = vaddq_u32(w_1, k);
    uint32x4_t wk_2 = vaddq_u32(w_2, k);
    uint32x4_t s_0 = *abcd_0;
    uint32x4_t s_1 = *abcd_1;
    uint32x4_t s_2 = *abcd_2;
    *abcd_0 = vsha256hq_u32(s_0, *efgh_0, wk_0);
    *abcd_1 = vsha256hq_u32(s_1, *efgh_1, wk_1);
    *abcd_2 = vsha256hq_u32(s_2, *efgh_2, wk_2);
    *efgh_0 = vsha256h2q_u32(*efgh_0, s_0, wk_0);
    *efgh_1 = vsha256h2q_u32(*efgh_1, s_1, wk_1);
    *efgh_2 = vsha256h2q_u32(*efgh_2, s_2, wk_2);
}

static inline void rounds3_const(uint32x4_t *abcd_0, uint32x4_t *efgh_0,
                                 uint32x4_t *abcd_1, uint32x4_t *efgh_1,
                                 uint32x4_t *abcd_2, uint32x4_t *efgh_2,
                                 uint32x4_t wk)
{
    uint32x4_t s_0 = *abcd_0;
    uint32x4_t s_1 = *abcd_1;
    uint32x4_t s_2 = *abcd_2;
    *abcd_0 = vsha256hq_u32(s_0, *efgh_0, wk);
    *abcd_1 = vsha256hq_u32(s_1, *efgh_1, wk);
    *abcd_2 = vsha256hq_u32(s_2, *efgh_2, wk);
    *efgh_0 = vsha256h2q_u32(*efgh_0, s_0, wk);
    *efgh_1 = vsha256h2q_u32(*efgh_1, s_1, wk);
    *efgh_2 = vsha256h2q_u32(*efgh_2, s_2, wk);
}

static inline void schedule3(uint32x4_t *w0_0, uint32x4_t w1_0, uint32x4_t w2_0, uint32x4_t w3_0,
                             uint32x4_t *w0_1, uint32x4_t w1_1, uint32x4_t w2_1, uint32x4_t w3_1,
                             uint32x4_t *w0_2, uint32x4_t w1_2, uint32x4_t w2_2, uint32x4_t w3_2)
{
    uint32x4_t su0_0 = vsha256su0q_u32(*w0_0, w1_0);
    uint32x4_t su0_1 = vsha256su0q_u32(*w0_1, w1_1);
    uint32x4_t su0_2 = vsha256su0q_u32(*w0_2, w1_2);
    *w0_0 = vsha256su1q_u32(su0_0, w2_0, w3_0);
    *w0_1 = vsha256su1q_u32(su0_1, w2_1, w3_1);
    *w0_2 = vsha256su1q_u32(su0_2, w2_2, w3_2);
}

/*
 * 4-way rounds scheduled as two 2-way sub-batches to stay within 29 NEON
 * registers (zero spills) while completely hiding the 4-cycle SHA256H/H2
 * latency on Cortex-A76 V0 even in rounds 48..63 without schedule ops.
 */
static inline void rounds4_kp(uint32x4_t *abcd_0, uint32x4_t *efgh_0, uint32x4_t w_0,
                              uint32x4_t *abcd_1, uint32x4_t *efgh_1, uint32x4_t w_1,
                              uint32x4_t *abcd_2, uint32x4_t *efgh_2, uint32x4_t w_2,
                              uint32x4_t *abcd_3, uint32x4_t *efgh_3, uint32x4_t w_3,
                              const uint32_t *kp, unsigned offset)
{
    uint32x4_t k = vld1q_u32(kp + offset);
    uint32x4_t wk_0 = vaddq_u32(w_0, k);
    uint32x4_t wk_1 = vaddq_u32(w_1, k);
    uint32x4_t s_0 = *abcd_0;
    uint32x4_t s_1 = *abcd_1;
    *abcd_0 = vsha256hq_u32(s_0, *efgh_0, wk_0);
    *abcd_1 = vsha256hq_u32(s_1, *efgh_1, wk_1);
    *efgh_0 = vsha256h2q_u32(*efgh_0, s_0, wk_0);
    *efgh_1 = vsha256h2q_u32(*efgh_1, s_1, wk_1);

    uint32x4_t wk_2 = vaddq_u32(w_2, k);
    uint32x4_t wk_3 = vaddq_u32(w_3, k);
    uint32x4_t s_2 = *abcd_2;
    uint32x4_t s_3 = *abcd_3;
    *abcd_2 = vsha256hq_u32(s_2, *efgh_2, wk_2);
    *abcd_3 = vsha256hq_u32(s_3, *efgh_3, wk_3);
    *efgh_2 = vsha256h2q_u32(*efgh_2, s_2, wk_2);
    *efgh_3 = vsha256h2q_u32(*efgh_3, s_3, wk_3);
}

static inline void rounds4_const(uint32x4_t *abcd_0, uint32x4_t *efgh_0,
                                 uint32x4_t *abcd_1, uint32x4_t *efgh_1,
                                 uint32x4_t *abcd_2, uint32x4_t *efgh_2,
                                 uint32x4_t *abcd_3, uint32x4_t *efgh_3,
                                 uint32x4_t wk)
{
    uint32x4_t s_0 = *abcd_0;
    uint32x4_t s_1 = *abcd_1;
    *abcd_0 = vsha256hq_u32(s_0, *efgh_0, wk);
    *abcd_1 = vsha256hq_u32(s_1, *efgh_1, wk);
    *efgh_0 = vsha256h2q_u32(*efgh_0, s_0, wk);
    *efgh_1 = vsha256h2q_u32(*efgh_1, s_1, wk);

    uint32x4_t s_2 = *abcd_2;
    uint32x4_t s_3 = *abcd_3;
    *abcd_2 = vsha256hq_u32(s_2, *efgh_2, wk);
    *abcd_3 = vsha256hq_u32(s_3, *efgh_3, wk);
    *efgh_2 = vsha256h2q_u32(*efgh_2, s_2, wk);
    *efgh_3 = vsha256h2q_u32(*efgh_3, s_3, wk);
}

static inline void schedule4(uint32x4_t *w0_0, uint32x4_t w1_0, uint32x4_t w2_0, uint32x4_t w3_0,
                             uint32x4_t *w0_1, uint32x4_t w1_1, uint32x4_t w2_1, uint32x4_t w3_1,
                             uint32x4_t *w0_2, uint32x4_t w1_2, uint32x4_t w2_2, uint32x4_t w3_2,
                             uint32x4_t *w0_3, uint32x4_t w1_3, uint32x4_t w2_3, uint32x4_t w3_3)
{
    uint32x4_t su0_0 = vsha256su0q_u32(*w0_0, w1_0);
    uint32x4_t su0_1 = vsha256su0q_u32(*w0_1, w1_1);
    *w0_0 = vsha256su1q_u32(su0_0, w2_0, w3_0);
    *w0_1 = vsha256su1q_u32(su0_1, w2_1, w3_1);

    uint32x4_t su0_2 = vsha256su0q_u32(*w0_2, w1_2);
    uint32x4_t su0_3 = vsha256su0q_u32(*w0_3, w1_3);
    *w0_2 = vsha256su1q_u32(su0_2, w2_2, w3_2);
    *w0_3 = vsha256su1q_u32(su0_3, w2_3, w3_3);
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

static inline void init_pass1_lane(uint32_t nonce,
                                   uint32_t r3_a_base, uint32_t r3_e_base,
                                   uint32_t w18_base, uint32_t w19_base,
                                   uint32x4_t abcd4_base, uint32x4_t efgh4_base,
                                   uint64x2_t w16_19_base64,
                                   uint32x4_t *abcd, uint32x4_t *efgh, uint32x4_t *w0)
{
    uint32_t w3 = __builtin_bswap32(nonce);
    uint32_t a4 = r3_a_base + w3;
    uint32_t e4 = r3_e_base + w3;
    uint32_t w18 = w18_base + sha256d_sigma0(w3);
    uint32_t w19 = w19_base + w3;
    *abcd = vsetq_lane_u32(a4, abcd4_base, 0);
    *efgh = vsetq_lane_u32(e4, efgh4_base, 0);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    uint64_t w18_19 = (uint64_t)w18 | ((uint64_t)w19 << 32);
    *w0 = vreinterpretq_u32_u64(vsetq_lane_u64(w18_19, w16_19_base64, 1));
#else
    uint32x4_t tmp = vreinterpretq_u32_u64(w16_19_base64);
    tmp = vsetq_lane_u32(w18, tmp, 2);
    *w0 = vsetq_lane_u32(w19, tmp, 3);
#endif
}

/*
 * Deep early-exit Pass 2 top-word evaluator:
 * Skips Pass 2 W[60..63] schedule (2 V0 ops), SHA256H(56..59) (1 V0 op),
 * and SHA256H/H2(60..63) (2 V0 ops) -> 5 fewer V0 crypto instructions per nonce.
 *
 * Uses h60 = e57 = d56 + t1_56 (from efgh_60 = SHA256H2(56..59)) to recover
 * d60 = a57 = (h60 - d56) + Sum0(a56) + Maj(a56, b56, c56) and then evaluates
 * final state[7] = H7 + h64 = H7 + e61 = d60 + h60 + Sum1(e60) + Ch(e60,f60,g60)
 * + W[60] + K[60] + H7 on the idle integer ALU pipes.
 */
static inline uint32_t pass2_w60_k60_h7(uint32x4_t w1_52_55, uint32x4_t w2_56_59,
                                        uint32x4_t w3_44_47)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    uint64_t w44_45 = vgetq_lane_u64(vreinterpretq_u64_u32(w3_44_47), 0);
    uint32_t w44 = (uint32_t)w44_45;
    uint32_t w45 = (uint32_t)(w44_45 >> 32);
#else
    uint32_t w44 = vgetq_lane_u32(w3_44_47, 0);
    uint32_t w45 = vgetq_lane_u32(w3_44_47, 1);
#endif
    uint32_t w53 = vgetq_lane_u32(w1_52_55, 1);
    uint32_t w58 = vgetq_lane_u32(w2_56_59, 2);
    return w44 + sha256d_sigma0(w45) + w53 + sha256d_sigma1(w58) + SHA256D_PASS2_K60_H7;
}

static inline uint32_t pass2_d60_base(uint32x4_t abcd_56)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    uint64_t ab = vgetq_lane_u64(vreinterpretq_u64_u32(abcd_56), 0);
    uint64_t cd = vgetq_lane_u64(vreinterpretq_u64_u32(abcd_56), 1);
    uint32_t a56 = (uint32_t)ab;
    uint32_t b56 = (uint32_t)(ab >> 32);
    uint32_t c56 = (uint32_t)cd;
    uint32_t d56 = (uint32_t)(cd >> 32);
#else
    uint32_t a56 = vgetq_lane_u32(abcd_56, 0);
    uint32_t b56 = vgetq_lane_u32(abcd_56, 1);
    uint32_t c56 = vgetq_lane_u32(abcd_56, 2);
    uint32_t d56 = vgetq_lane_u32(abcd_56, 3);
#endif
    uint32_t sum0 = sha256d_rotr(a56, 2) ^ sha256d_rotr(a56, 13) ^ sha256d_rotr(a56, 22);
    uint32_t maj = (a56 & (b56 | c56)) | (b56 & c56);
    return sum0 + maj - d56;
}

static inline uint32_t pass2_state7_from_efgh60(uint32x4_t efgh_60,
                                                uint32_t d60_base,
                                                uint32_t w60_k60_h7)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    uint64_t ef = vgetq_lane_u64(vreinterpretq_u64_u32(efgh_60), 0);
    uint64_t gh = vgetq_lane_u64(vreinterpretq_u64_u32(efgh_60), 1);
    uint32_t e60 = (uint32_t)ef;
    uint32_t f60 = (uint32_t)(ef >> 32);
    uint32_t g60 = (uint32_t)gh;
    uint32_t h60 = (uint32_t)(gh >> 32);
#else
    uint32_t e60 = vgetq_lane_u32(efgh_60, 0);
    uint32_t f60 = vgetq_lane_u32(efgh_60, 1);
    uint32_t g60 = vgetq_lane_u32(efgh_60, 2);
    uint32_t h60 = vgetq_lane_u32(efgh_60, 3);
#endif
    uint32_t sum1 = sha256d_rotr(e60, 6) ^ sha256d_rotr(e60, 11) ^ sha256d_rotr(e60, 25);
    uint32_t ch = g60 ^ (e60 & (f60 ^ g60));
    return (d60_base + (h60 << 1)) + sum1 + ch + w60_k60_h7;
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
    const uint32_t p1_su0_w3_arr[4] = { 0, 0, SHA256D_SIGMA0_640, ctx->w31_base };

    uint32x4_t abcd = vld1q_u32(abcd4);
    uint32x4_t efgh = vld1q_u32(efgh4);
    uint32x4_t w0 = vld1q_u32(w16_19);
    uint32x4_t pad_w1 = vld1q_u32(k_pad_w1);
    uint32x4_t pad1_w3 = vld1q_u32(k_pad1_w3);
    uint32x4_t zero = vdupq_n_u32(0);
    uint32x4_t p1_su0_w3 = vld1q_u32(p1_su0_w3_arr);

    uint32x4_t saved = abcd;
    uint32x4_t wk = vld1q_u32(k_p1_wk4);
    abcd = vsha256hq_u32(saved, efgh, wk);
    efgh = vsha256h2q_u32(efgh, saved, wk);
    uint32x4_t w1 = vsha256su1q_u32(pad_w1, pad1_w3, w0);

    saved = abcd;
    wk = vld1q_u32(k_p1_wk8);
    abcd = vsha256hq_u32(saved, efgh, wk);
    efgh = vsha256h2q_u32(efgh, saved, wk);
    uint32x4_t w2 = vsha256su1q_u32(zero, w0, w1);

    saved = abcd;
    wk = vld1q_u32(k_p1_wk12);
    abcd = vsha256hq_u32(saved, efgh, wk);
    efgh = vsha256h2q_u32(efgh, saved, wk);
    uint32x4_t w3 = vsha256su1q_u32(p1_su0_w3, w1, w2);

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

/* Baseline 2-way kernel preserved verbatim for side-by-side Pi 5 benchmarking. */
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

static bool meets_target_crypto(const uint8_t hash[32], const uint8_t target[32])
{
    for (unsigned i = 0; i < 32; ++i) {
        if (hash[31 - i] != target[i])
            return hash[31 - i] < target[i];
    }
    return true;
}

__attribute__((noinline))
static void eval_single_crypto_hash(const struct sha256d_midstate_ctx *ctx,
                                    uint32_t nonce, uint8_t out_hash[32])
{
    uint32_t second[16] = {0};
    second[8] = UINT32_C(0x80000000);
    second[15] = 256;
    sha256d_compress_midstate_crypto(ctx, sha256d_swap_word(nonce), second);
    uint32_t state[8];
    memcpy(state, sha256d_initial_state, sizeof(state));
    sha256d_compress_crypto(state, second);
    store_digest_be(out_hash, vld1q_u32(state), vld1q_u32(state + 4));
}

_Static_assert(offsetof(struct sha256d_crypto_prep, abcd4_base) == 0, "prep abcd4_base offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, efgh4_base) == 16, "prep efgh4_base offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, w16_19_base) == 32, "prep w16_19_base offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, p1_su0_w3) == 48, "prep p1_su0_w3 offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, midstate_abcd) == 64, "prep midstate_abcd offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, midstate_efgh) == 80, "prep midstate_efgh offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, r3_a_base) == 96, "prep r3_a_base offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, r3_e_base) == 100, "prep r3_e_base offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, w18_base) == 104, "prep w18_base offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, w19_base) == 108, "prep w19_base offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, w32_base) == 112, "prep w32_base offset");
_Static_assert(offsetof(struct sha256d_crypto_prep, midstate_abcd_k0) == 128, "prep midstate_abcd_k0 offset");

static void build_crypto_prep(struct sha256d_crypto_prep *p, const struct sha256d_midstate_ctx *ctx)
{
    p->abcd4_base[0] = 0;
    p->abcd4_base[1] = ctx->state3[0];
    p->abcd4_base[2] = ctx->state3[1];
    p->abcd4_base[3] = ctx->state3[2];

    p->efgh4_base[0] = 0;
    p->efgh4_base[1] = ctx->state3[4];
    p->efgh4_base[2] = ctx->state3[5];
    p->efgh4_base[3] = ctx->state3[6];

    p->w16_19_base[0] = ctx->w16;
    p->w16_19_base[1] = ctx->w17;
    p->w16_19_base[2] = 0;
    p->w16_19_base[3] = 0;

    p->p1_su0_w3[0] = 0;
    p->p1_su0_w3[1] = 0;
    p->p1_su0_w3[2] = SHA256D_SIGMA0_640;
    p->p1_su0_w3[3] = ctx->w31_base;

    memcpy(p->midstate_abcd, ctx->midstate, 16);
    memcpy(p->midstate_efgh, ctx->midstate + 4, 16);
    p->r3_a_base = ctx->r3_a_base;
    p->r3_e_base = ctx->r3_e_base;
    p->w18_base = ctx->w18_base;
    p->w19_base = ctx->w19_base;
    p->w32_base = ctx->w32_base;
    p->_pad[0] = 0;
    p->_pad[1] = 0;
    p->_pad[2] = 0;
    for (unsigned i = 0; i < 4; ++i)
        p->midstate_abcd_k0[i] = ctx->midstate[i] + sha256d_round_constants[i];
    memset(p->_pad2, 0, sizeof(p->_pad2));
}

typedef unsigned (*crypto_chunk_fn)(const struct sha256d_crypto_prep *prep,
                                    uint32_t nonce, uint32_t stride,
                                    uint32_t groups, uint32_t target_top,
                                    uint32_t *groups_done);

/* --- Leaf chunk runners (zero calls inside hot loop) --- */

static inline __attribute__((always_inline))
unsigned chunk_2way_impl(const struct sha256d_crypto_prep *prep,
                         uint32_t nonce, uint32_t stride,
                         uint32_t groups, uint32_t target_top,
                         uint32_t *groups_done, bool deep_early)
{
    const uint32_t *kp1 = sha256d_round_constants;
    const uint32_t *kp2 = sha256d_round_constants;

    const uint32_t r3_a_base = prep->r3_a_base;
    const uint32_t r3_e_base = prep->r3_e_base;
    const uint32_t w18_base = prep->w18_base;
    const uint32_t w19_base = prep->w19_base;
    const uint32_t stride2 = stride * 2;

    const uint32x4_t abcd4_base = vld1q_u32(prep->abcd4_base);
    const uint32x4_t efgh4_base = vld1q_u32(prep->efgh4_base);
    const uint64x2_t w16_19_base64 = vreinterpretq_u64_u32(vld1q_u32(prep->w16_19_base));
    const uint32x4_t p1_su0_w3 = vld1q_u32(prep->p1_su0_w3);
    const uint32x4_t initial_abcd = vld1q_u32(prep->midstate_abcd);
    const uint32x4_t initial_efgh = vld1q_u32(prep->midstate_efgh);
    const uint32x4_t init2_abcd = vld1q_u32(sha256d_initial_state);
    const uint32x4_t init2_efgh = vld1q_u32(sha256d_initial_state + 4);
    const uint32x4_t pad_w1 = vld1q_u32(k_pad_w1);
    const uint32x4_t pad1_w3 = vld1q_u32(k_pad1_w3);
    const uint32x4_t pad2_w3 = vld1q_u32(k_pad2_w3);
    const uint32x4_t zero = vdupq_n_u32(0);

    for (uint32_t g = 0; g < groups; ++g) {
        __asm__("" : "+r"(kp1), "+r"(kp2));
        uint32x4_t abcd_0, efgh_0, w0_0;
        uint32x4_t abcd_1, efgh_1, w0_1;
        init_pass1_lane(nonce, r3_a_base, r3_e_base, w18_base, w19_base,
                        abcd4_base, efgh4_base, w16_19_base64, &abcd_0, &efgh_0, &w0_0);
        init_pass1_lane(nonce + stride, r3_a_base, r3_e_base, w18_base, w19_base,
                        abcd4_base, efgh4_base, w16_19_base64, &abcd_1, &efgh_1, &w0_1);

        rounds2_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1, vld1q_u32(k_p1_wk4));
        uint32x4_t w1_0 = vsha256su1q_u32(pad_w1, pad1_w3, w0_0);
        uint32x4_t w1_1 = vsha256su1q_u32(pad_w1, pad1_w3, w0_1);

        rounds2_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1, vld1q_u32(k_p1_wk8));
        uint32x4_t w2_0 = vsha256su1q_u32(zero, w0_0, w1_0);
        uint32x4_t w2_1 = vsha256su1q_u32(zero, w0_1, w1_1);

        rounds2_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1, vld1q_u32(k_p1_wk12));
        uint32x4_t w3_0 = vsha256su1q_u32(p1_su0_w3, w1_0, w2_0);
        uint32x4_t w3_1 = vsha256su1q_u32(p1_su0_w3, w1_1, w2_1);

        rounds2_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, kp1, 16);
        schedule2(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1);
        rounds2_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, kp1, 20);
        schedule2(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1);
        rounds2_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, kp1, 24);
        schedule2(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1);
        rounds2_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, kp1, 28);
        schedule2(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1);

        rounds2_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, kp1, 32);
        schedule2(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1);
        rounds2_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, kp1, 36);
        schedule2(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1);
        rounds2_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, kp1, 40);
        schedule2(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1);
        rounds2_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, kp1, 44);
        schedule2(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1);

        rounds2_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, kp1, 48);
        rounds2_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, kp1, 52);
        rounds2_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, kp1, 56);
        rounds2_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, kp1, 60);

        w0_0 = vaddq_u32(abcd_0, initial_abcd);
        w1_0 = vaddq_u32(efgh_0, initial_efgh);
        w0_1 = vaddq_u32(abcd_1, initial_abcd);
        w1_1 = vaddq_u32(efgh_1, initial_efgh);
        abcd_0 = init2_abcd;
        efgh_0 = init2_efgh;
        abcd_1 = init2_abcd;
        efgh_1 = init2_efgh;

        rounds2_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, kp2, 0);
        schedule2(&w0_0, w1_0, pad_w1, pad2_w3, &w0_1, w1_1, pad_w1, pad2_w3);
        rounds2_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, kp2, 4);
        schedule2(&w1_0, pad_w1, pad2_w3, w0_0, &w1_1, pad_w1, pad2_w3, w0_1);

        rounds2_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1, vld1q_u32(k_p2_wk8));
        w2_0 = vsha256su1q_u32(pad_w1, w0_0, w1_0);
        w2_1 = vsha256su1q_u32(pad_w1, w0_1, w1_1);

        rounds2_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1, vld1q_u32(k_p2_wk12));
        w3_0 = pad2_w3;
        w3_1 = pad2_w3;
        schedule2(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1);

        rounds2_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, kp2, 16);
        schedule2(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1);
        rounds2_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, kp2, 20);
        schedule2(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1);
        rounds2_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, kp2, 24);
        schedule2(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1);
        rounds2_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, kp2, 28);
        schedule2(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1);

        rounds2_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, kp2, 32);
        schedule2(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1);
        rounds2_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, kp2, 36);
        schedule2(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1);
        rounds2_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, kp2, 40);
        schedule2(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1);

        uint32_t s7_0, s7_1;
        if (deep_early) {
            rounds2_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, kp2, 44);
            uint32_t w60_0 = pass2_w60_k60_h7(w1_0, w2_0, w3_0);
            uint32_t w60_1 = pass2_w60_k60_h7(w1_1, w2_1, w3_1);
            rounds2_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, kp2, 48);
            rounds2_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, kp2, 52);

            uint32x4_t k56 = vld1q_u32(kp2 + 56);
            efgh_0 = vsha256h2q_u32(efgh_0, abcd_0, vaddq_u32(w2_0, k56));
            efgh_1 = vsha256h2q_u32(efgh_1, abcd_1, vaddq_u32(w2_1, k56));

            uint32_t d60b_0 = pass2_d60_base(abcd_0);
            uint32_t d60b_1 = pass2_d60_base(abcd_1);
            s7_0 = pass2_state7_from_efgh60(efgh_0, d60b_0, w60_0);
            s7_1 = pass2_state7_from_efgh60(efgh_1, d60b_1, w60_1);
        } else {
            rounds2_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, kp2, 44);
            schedule2(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1);
            rounds2_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, kp2, 48);
            rounds2_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, kp2, 52);
            rounds2_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, kp2, 56);

            uint32x4_t k60 = vld1q_u32(kp2 + 60);
            efgh_0 = vsha256h2q_u32(efgh_0, abcd_0, vaddq_u32(w3_0, k60));
            efgh_1 = vsha256h2q_u32(efgh_1, abcd_1, vaddq_u32(w3_1, k60));
            s7_0 = vgetq_lane_u32(efgh_0, 3) + SHA256D_H7;
            s7_1 = vgetq_lane_u32(efgh_1, 3) + SHA256D_H7;
        }

        unsigned mask = (unsigned)(__builtin_bswap32(s7_0) <= target_top) |
                        ((unsigned)(__builtin_bswap32(s7_1) <= target_top) << 1);
        if (SHA256D_UNLIKELY(mask != 0)) {
            *groups_done = g;
            return mask;
        }
        nonce += stride2;
    }
    *groups_done = groups;
    return 0;
}

__attribute__((noinline))
static unsigned chunk_2way(const struct sha256d_crypto_prep *prep, uint32_t nonce, uint32_t stride,
                           uint32_t groups, uint32_t target_top, uint32_t *groups_done)
{
    return chunk_2way_impl(prep, nonce, stride, groups, target_top, groups_done, false);
}

__attribute__((noinline))
static unsigned chunk_2way_early(const struct sha256d_crypto_prep *prep, uint32_t nonce, uint32_t stride,
                                 uint32_t groups, uint32_t target_top, uint32_t *groups_done)
{
    return chunk_2way_impl(prep, nonce, stride, groups, target_top, groups_done, true);
}

static inline __attribute__((always_inline))
unsigned chunk_3way_impl(const struct sha256d_crypto_prep *prep,
                         uint32_t nonce, uint32_t stride,
                         uint32_t groups, uint32_t target_top,
                         uint32_t *groups_done, bool deep_early)
{
    const uint32_t *kp1 = sha256d_round_constants;
    const uint32_t *kp2 = sha256d_round_constants;

    const uint32_t r3_a_base = prep->r3_a_base;
    const uint32_t r3_e_base = prep->r3_e_base;
    const uint32_t w18_base = prep->w18_base;
    const uint32_t w19_base = prep->w19_base;
    const uint32_t stride2 = stride * 2;
    const uint32_t stride3 = stride * 3;

    for (uint32_t g = 0; g < groups; ++g) {
        __asm__("" : "+r"(kp1), "+r"(kp2), "+r"(prep));
        uint32x4_t abcd4_base = vld1q_u32(prep->abcd4_base);
        uint32x4_t efgh4_base = vld1q_u32(prep->efgh4_base);
        uint64x2_t w16_19_base64 = vreinterpretq_u64_u32(vld1q_u32(prep->w16_19_base));

        uint32x4_t abcd_0, efgh_0, w0_0;
        uint32x4_t abcd_1, efgh_1, w0_1;
        uint32x4_t abcd_2, efgh_2, w0_2;
        init_pass1_lane(nonce, r3_a_base, r3_e_base, w18_base, w19_base,
                        abcd4_base, efgh4_base, w16_19_base64, &abcd_0, &efgh_0, &w0_0);
        init_pass1_lane(nonce + stride, r3_a_base, r3_e_base, w18_base, w19_base,
                        abcd4_base, efgh4_base, w16_19_base64, &abcd_1, &efgh_1, &w0_1);
        init_pass1_lane(nonce + stride2, r3_a_base, r3_e_base, w18_base, w19_base,
                        abcd4_base, efgh4_base, w16_19_base64, &abcd_2, &efgh_2, &w0_2);

        uint32x4_t pad_w1 = vld1q_u32(k_pad_w1);
        uint32x4_t pad1_w3 = vld1q_u32(k_pad1_w3);
        rounds3_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1, &abcd_2, &efgh_2, vld1q_u32(k_p1_wk4));
        uint32x4_t w1_0 = vsha256su1q_u32(pad_w1, pad1_w3, w0_0);
        uint32x4_t w1_1 = vsha256su1q_u32(pad_w1, pad1_w3, w0_1);
        uint32x4_t w1_2 = vsha256su1q_u32(pad_w1, pad1_w3, w0_2);

        uint32x4_t zero = vdupq_n_u32(0);
        rounds3_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1, &abcd_2, &efgh_2, vld1q_u32(k_p1_wk8));
        uint32x4_t w2_0 = vsha256su1q_u32(zero, w0_0, w1_0);
        uint32x4_t w2_1 = vsha256su1q_u32(zero, w0_1, w1_1);
        uint32x4_t w2_2 = vsha256su1q_u32(zero, w0_2, w1_2);

        uint32x4_t p1_su0_w3 = vld1q_u32(prep->p1_su0_w3);
        rounds3_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1, &abcd_2, &efgh_2, vld1q_u32(k_p1_wk12));
        uint32x4_t w3_0 = vsha256su1q_u32(p1_su0_w3, w1_0, w2_0);
        uint32x4_t w3_1 = vsha256su1q_u32(p1_su0_w3, w1_1, w2_1);
        uint32x4_t w3_2 = vsha256su1q_u32(p1_su0_w3, w1_2, w2_2);

        rounds3_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, &abcd_2, &efgh_2, w0_2, kp1, 16);
        schedule3(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1, &w0_2, w1_2, w2_2, w3_2);
        rounds3_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, &abcd_2, &efgh_2, w1_2, kp1, 20);
        schedule3(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1, &w1_2, w2_2, w3_2, w0_2);
        rounds3_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, &abcd_2, &efgh_2, w2_2, kp1, 24);
        schedule3(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1, &w2_2, w3_2, w0_2, w1_2);
        rounds3_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, &abcd_2, &efgh_2, w3_2, kp1, 28);
        schedule3(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1, &w3_2, w0_2, w1_2, w2_2);

        rounds3_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, &abcd_2, &efgh_2, w0_2, kp1, 32);
        schedule3(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1, &w0_2, w1_2, w2_2, w3_2);
        rounds3_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, &abcd_2, &efgh_2, w1_2, kp1, 36);
        schedule3(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1, &w1_2, w2_2, w3_2, w0_2);
        rounds3_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, &abcd_2, &efgh_2, w2_2, kp1, 40);
        schedule3(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1, &w2_2, w3_2, w0_2, w1_2);
        rounds3_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, &abcd_2, &efgh_2, w3_2, kp1, 44);
        schedule3(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1, &w3_2, w0_2, w1_2, w2_2);

        rounds3_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, &abcd_2, &efgh_2, w0_2, kp1, 48);
        rounds3_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, &abcd_2, &efgh_2, w1_2, kp1, 52);
        rounds3_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, &abcd_2, &efgh_2, w2_2, kp1, 56);
        rounds3_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, &abcd_2, &efgh_2, w3_2, kp1, 60);

        uint32x4_t initial_abcd = vld1q_u32(prep->midstate_abcd);
        uint32x4_t initial_efgh = vld1q_u32(prep->midstate_efgh);
        w0_0 = vaddq_u32(abcd_0, initial_abcd);
        w1_0 = vaddq_u32(efgh_0, initial_efgh);
        w0_1 = vaddq_u32(abcd_1, initial_abcd);
        w1_1 = vaddq_u32(efgh_1, initial_efgh);
        w0_2 = vaddq_u32(abcd_2, initial_abcd);
        w1_2 = vaddq_u32(efgh_2, initial_efgh);

        uint32x4_t init2_abcd = vld1q_u32(sha256d_initial_state);
        uint32x4_t init2_efgh = vld1q_u32(sha256d_initial_state + 4);
        abcd_0 = init2_abcd;
        efgh_0 = init2_efgh;
        abcd_1 = init2_abcd;
        efgh_1 = init2_efgh;
        abcd_2 = init2_abcd;
        efgh_2 = init2_efgh;

        uint32x4_t pad2_w2 = vld1q_u32(k_pad_w1);
        uint32x4_t pad2_w3 = vld1q_u32(k_pad2_w3);
        rounds3_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, &abcd_2, &efgh_2, w0_2, kp2, 0);
        schedule3(&w0_0, w1_0, pad2_w2, pad2_w3, &w0_1, w1_1, pad2_w2, pad2_w3, &w0_2, w1_2, pad2_w2, pad2_w3);
        rounds3_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, &abcd_2, &efgh_2, w1_2, kp2, 4);
        schedule3(&w1_0, pad2_w2, pad2_w3, w0_0, &w1_1, pad2_w2, pad2_w3, w0_1, &w1_2, pad2_w2, pad2_w3, w0_2);

        rounds3_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1, &abcd_2, &efgh_2, vld1q_u32(k_p2_wk8));
        w2_0 = vsha256su1q_u32(pad2_w2, w0_0, w1_0);
        w2_1 = vsha256su1q_u32(pad2_w2, w0_1, w1_1);
        w2_2 = vsha256su1q_u32(pad2_w2, w0_2, w1_2);

        rounds3_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1, &abcd_2, &efgh_2, vld1q_u32(k_p2_wk12));
        w3_0 = pad2_w3;
        w3_1 = pad2_w3;
        w3_2 = pad2_w3;
        schedule3(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1, &w3_2, w0_2, w1_2, w2_2);

        rounds3_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, &abcd_2, &efgh_2, w0_2, kp2, 16);
        schedule3(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1, &w0_2, w1_2, w2_2, w3_2);
        rounds3_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, &abcd_2, &efgh_2, w1_2, kp2, 20);
        schedule3(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1, &w1_2, w2_2, w3_2, w0_2);
        rounds3_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, &abcd_2, &efgh_2, w2_2, kp2, 24);
        schedule3(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1, &w2_2, w3_2, w0_2, w1_2);
        rounds3_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, &abcd_2, &efgh_2, w3_2, kp2, 28);
        schedule3(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1, &w3_2, w0_2, w1_2, w2_2);

        rounds3_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, &abcd_2, &efgh_2, w0_2, kp2, 32);
        schedule3(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1, &w0_2, w1_2, w2_2, w3_2);
        rounds3_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, &abcd_2, &efgh_2, w1_2, kp2, 36);
        schedule3(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1, &w1_2, w2_2, w3_2, w0_2);
        rounds3_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, &abcd_2, &efgh_2, w2_2, kp2, 40);
        schedule3(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1, &w2_2, w3_2, w0_2, w1_2);

        uint32_t s7_0, s7_1, s7_2;
        if (deep_early) {
            rounds3_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, &abcd_2, &efgh_2, w3_2, kp2, 44);
            uint32_t w60_0 = pass2_w60_k60_h7(w1_0, w2_0, w3_0);
            uint32_t w60_1 = pass2_w60_k60_h7(w1_1, w2_1, w3_1);
            uint32_t w60_2 = pass2_w60_k60_h7(w1_2, w2_2, w3_2);
            rounds3_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, &abcd_2, &efgh_2, w0_2, kp2, 48);
            rounds3_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, &abcd_2, &efgh_2, w1_2, kp2, 52);

            uint32x4_t k56 = vld1q_u32(kp2 + 56);
            efgh_0 = vsha256h2q_u32(efgh_0, abcd_0, vaddq_u32(w2_0, k56));
            efgh_1 = vsha256h2q_u32(efgh_1, abcd_1, vaddq_u32(w2_1, k56));
            efgh_2 = vsha256h2q_u32(efgh_2, abcd_2, vaddq_u32(w2_2, k56));

            uint32_t d60b_0 = pass2_d60_base(abcd_0);
            uint32_t d60b_1 = pass2_d60_base(abcd_1);
            uint32_t d60b_2 = pass2_d60_base(abcd_2);
            s7_0 = pass2_state7_from_efgh60(efgh_0, d60b_0, w60_0);
            s7_1 = pass2_state7_from_efgh60(efgh_1, d60b_1, w60_1);
            s7_2 = pass2_state7_from_efgh60(efgh_2, d60b_2, w60_2);
        } else {
            rounds3_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1, &abcd_2, &efgh_2, w3_2, kp2, 44);
            schedule3(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1, &w3_2, w0_2, w1_2, w2_2);
            rounds3_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1, &abcd_2, &efgh_2, w0_2, kp2, 48);
            rounds3_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1, &abcd_2, &efgh_2, w1_2, kp2, 52);
            rounds3_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1, &abcd_2, &efgh_2, w2_2, kp2, 56);

            uint32x4_t k60 = vld1q_u32(kp2 + 60);
            efgh_0 = vsha256h2q_u32(efgh_0, abcd_0, vaddq_u32(w3_0, k60));
            efgh_1 = vsha256h2q_u32(efgh_1, abcd_1, vaddq_u32(w3_1, k60));
            efgh_2 = vsha256h2q_u32(efgh_2, abcd_2, vaddq_u32(w3_2, k60));
            s7_0 = vgetq_lane_u32(efgh_0, 3) + SHA256D_H7;
            s7_1 = vgetq_lane_u32(efgh_1, 3) + SHA256D_H7;
            s7_2 = vgetq_lane_u32(efgh_2, 3) + SHA256D_H7;
        }

        unsigned mask = (unsigned)(__builtin_bswap32(s7_0) <= target_top) |
                        ((unsigned)(__builtin_bswap32(s7_1) <= target_top) << 1) |
                        ((unsigned)(__builtin_bswap32(s7_2) <= target_top) << 2);
        if (SHA256D_UNLIKELY(mask != 0)) {
            *groups_done = g;
            return mask;
        }
        nonce += stride3;
    }
    *groups_done = groups;
    return 0;
}

__attribute__((noinline))
static unsigned chunk_3way(const struct sha256d_crypto_prep *prep, uint32_t nonce, uint32_t stride,
                           uint32_t groups, uint32_t target_top, uint32_t *groups_done)
{
    return chunk_3way_impl(prep, nonce, stride, groups, target_top, groups_done, false);
}

__attribute__((noinline))
static unsigned chunk_3way_early(const struct sha256d_crypto_prep *prep, uint32_t nonce, uint32_t stride,
                                 uint32_t groups, uint32_t target_top, uint32_t *groups_done)
{
    return chunk_3way_impl(prep, nonce, stride, groups, target_top, groups_done, true);
}

static inline __attribute__((always_inline))
unsigned chunk_4way_impl(const struct sha256d_crypto_prep *prep,
                         uint32_t nonce, uint32_t stride,
                         uint32_t groups, uint32_t target_top,
                         uint32_t *groups_done, bool deep_early)
{
    const uint32_t *kp1 = sha256d_round_constants;
    const uint32_t *kp2 = sha256d_round_constants;

    const uint32_t r3_a_base = prep->r3_a_base;
    const uint32_t r3_e_base = prep->r3_e_base;
    const uint32_t w18_base = prep->w18_base;
    const uint32_t w19_base = prep->w19_base;
    const uint32_t stride2 = stride * 2;
    const uint32_t stride3 = stride * 3;
    const uint32_t stride4 = stride * 4;

    for (uint32_t g = 0; g < groups; ++g) {
        __asm__("" : "+r"(kp1), "+r"(kp2), "+r"(prep));
        uint32x4_t abcd4_base = vld1q_u32(prep->abcd4_base);
        uint32x4_t efgh4_base = vld1q_u32(prep->efgh4_base);
        uint64x2_t w16_19_base64 = vreinterpretq_u64_u32(vld1q_u32(prep->w16_19_base));

        uint32x4_t abcd_0, efgh_0, w0_0;
        uint32x4_t abcd_1, efgh_1, w0_1;
        uint32x4_t abcd_2, efgh_2, w0_2;
        uint32x4_t abcd_3, efgh_3, w0_3;
        init_pass1_lane(nonce, r3_a_base, r3_e_base, w18_base, w19_base,
                        abcd4_base, efgh4_base, w16_19_base64, &abcd_0, &efgh_0, &w0_0);
        init_pass1_lane(nonce + stride, r3_a_base, r3_e_base, w18_base, w19_base,
                        abcd4_base, efgh4_base, w16_19_base64, &abcd_1, &efgh_1, &w0_1);
        init_pass1_lane(nonce + stride2, r3_a_base, r3_e_base, w18_base, w19_base,
                        abcd4_base, efgh4_base, w16_19_base64, &abcd_2, &efgh_2, &w0_2);
        init_pass1_lane(nonce + stride3, r3_a_base, r3_e_base, w18_base, w19_base,
                        abcd4_base, efgh4_base, w16_19_base64, &abcd_3, &efgh_3, &w0_3);

        uint32x4_t pad_w1 = vld1q_u32(k_pad_w1);
        uint32x4_t pad1_w3 = vld1q_u32(k_pad1_w3);
        rounds4_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1,
                      &abcd_2, &efgh_2, &abcd_3, &efgh_3, vld1q_u32(k_p1_wk4));
        uint32x4_t w1_0 = vsha256su1q_u32(pad_w1, pad1_w3, w0_0);
        uint32x4_t w1_1 = vsha256su1q_u32(pad_w1, pad1_w3, w0_1);
        uint32x4_t w1_2 = vsha256su1q_u32(pad_w1, pad1_w3, w0_2);
        uint32x4_t w1_3 = vsha256su1q_u32(pad_w1, pad1_w3, w0_3);

        uint32x4_t zero = vdupq_n_u32(0);
        rounds4_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1,
                      &abcd_2, &efgh_2, &abcd_3, &efgh_3, vld1q_u32(k_p1_wk8));
        uint32x4_t w2_0 = vsha256su1q_u32(zero, w0_0, w1_0);
        uint32x4_t w2_1 = vsha256su1q_u32(zero, w0_1, w1_1);
        uint32x4_t w2_2 = vsha256su1q_u32(zero, w0_2, w1_2);
        uint32x4_t w2_3 = vsha256su1q_u32(zero, w0_3, w1_3);

        uint32x4_t p1_su0_w3 = vld1q_u32(prep->p1_su0_w3);
        rounds4_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1,
                      &abcd_2, &efgh_2, &abcd_3, &efgh_3, vld1q_u32(k_p1_wk12));
        uint32x4_t w3_0 = vsha256su1q_u32(p1_su0_w3, w1_0, w2_0);
        uint32x4_t w3_1 = vsha256su1q_u32(p1_su0_w3, w1_1, w2_1);
        uint32x4_t w3_2 = vsha256su1q_u32(p1_su0_w3, w1_2, w2_2);
        uint32x4_t w3_3 = vsha256su1q_u32(p1_su0_w3, w1_3, w2_3);

        rounds4_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1,
                   &abcd_2, &efgh_2, w0_2, &abcd_3, &efgh_3, w0_3, kp1, 16);
        schedule4(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1,
                  &w0_2, w1_2, w2_2, w3_2, &w0_3, w1_3, w2_3, w3_3);
        rounds4_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1,
                   &abcd_2, &efgh_2, w1_2, &abcd_3, &efgh_3, w1_3, kp1, 20);
        schedule4(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1,
                  &w1_2, w2_2, w3_2, w0_2, &w1_3, w2_3, w3_3, w0_3);
        rounds4_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1,
                   &abcd_2, &efgh_2, w2_2, &abcd_3, &efgh_3, w2_3, kp1, 24);
        schedule4(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1,
                  &w2_2, w3_2, w0_2, w1_2, &w2_3, w3_3, w0_3, w1_3);
        rounds4_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1,
                   &abcd_2, &efgh_2, w3_2, &abcd_3, &efgh_3, w3_3, kp1, 28);
        schedule4(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1,
                  &w3_2, w0_2, w1_2, w2_2, &w3_3, w0_3, w1_3, w2_3);

        rounds4_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1,
                   &abcd_2, &efgh_2, w0_2, &abcd_3, &efgh_3, w0_3, kp1, 32);
        schedule4(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1,
                  &w0_2, w1_2, w2_2, w3_2, &w0_3, w1_3, w2_3, w3_3);
        rounds4_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1,
                   &abcd_2, &efgh_2, w1_2, &abcd_3, &efgh_3, w1_3, kp1, 36);
        schedule4(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1,
                  &w1_2, w2_2, w3_2, w0_2, &w1_3, w2_3, w3_3, w0_3);
        rounds4_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1,
                   &abcd_2, &efgh_2, w2_2, &abcd_3, &efgh_3, w2_3, kp1, 40);
        schedule4(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1,
                  &w2_2, w3_2, w0_2, w1_2, &w2_3, w3_3, w0_3, w1_3);
        rounds4_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1,
                   &abcd_2, &efgh_2, w3_2, &abcd_3, &efgh_3, w3_3, kp1, 44);
        schedule4(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1,
                  &w3_2, w0_2, w1_2, w2_2, &w3_3, w0_3, w1_3, w2_3);

        rounds4_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1,
                   &abcd_2, &efgh_2, w0_2, &abcd_3, &efgh_3, w0_3, kp1, 48);
        rounds4_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1,
                   &abcd_2, &efgh_2, w1_2, &abcd_3, &efgh_3, w1_3, kp1, 52);
        rounds4_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1,
                   &abcd_2, &efgh_2, w2_2, &abcd_3, &efgh_3, w2_3, kp1, 56);
        rounds4_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1,
                   &abcd_2, &efgh_2, w3_2, &abcd_3, &efgh_3, w3_3, kp1, 60);

        uint32x4_t initial_abcd = vld1q_u32(prep->midstate_abcd);
        uint32x4_t initial_efgh = vld1q_u32(prep->midstate_efgh);
        w0_0 = vaddq_u32(abcd_0, initial_abcd);
        w1_0 = vaddq_u32(efgh_0, initial_efgh);
        w0_1 = vaddq_u32(abcd_1, initial_abcd);
        w1_1 = vaddq_u32(efgh_1, initial_efgh);
        w0_2 = vaddq_u32(abcd_2, initial_abcd);
        w1_2 = vaddq_u32(efgh_2, initial_efgh);
        w0_3 = vaddq_u32(abcd_3, initial_abcd);
        w1_3 = vaddq_u32(efgh_3, initial_efgh);

        uint32x4_t init2_abcd = vld1q_u32(sha256d_initial_state);
        uint32x4_t init2_efgh = vld1q_u32(sha256d_initial_state + 4);
        abcd_0 = init2_abcd;
        efgh_0 = init2_efgh;
        abcd_1 = init2_abcd;
        efgh_1 = init2_efgh;
        abcd_2 = init2_abcd;
        efgh_2 = init2_efgh;
        abcd_3 = init2_abcd;
        efgh_3 = init2_efgh;

        uint32x4_t pad2_w2 = vld1q_u32(k_pad_w1);
        uint32x4_t pad2_w3 = vld1q_u32(k_pad2_w3);
        rounds4_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1,
                   &abcd_2, &efgh_2, w0_2, &abcd_3, &efgh_3, w0_3, kp2, 0);
        schedule4(&w0_0, w1_0, pad2_w2, pad2_w3, &w0_1, w1_1, pad2_w2, pad2_w3,
                  &w0_2, w1_2, pad2_w2, pad2_w3, &w0_3, w1_3, pad2_w2, pad2_w3);
        rounds4_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1,
                   &abcd_2, &efgh_2, w1_2, &abcd_3, &efgh_3, w1_3, kp2, 4);
        schedule4(&w1_0, pad2_w2, pad2_w3, w0_0, &w1_1, pad2_w2, pad2_w3, w0_1,
                  &w1_2, pad2_w2, pad2_w3, w0_2, &w1_3, pad2_w2, pad2_w3, w0_3);

        rounds4_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1,
                      &abcd_2, &efgh_2, &abcd_3, &efgh_3, vld1q_u32(k_p2_wk8));
        w2_0 = vsha256su1q_u32(pad2_w2, w0_0, w1_0);
        w2_1 = vsha256su1q_u32(pad2_w2, w0_1, w1_1);
        w2_2 = vsha256su1q_u32(pad2_w2, w0_2, w1_2);
        w2_3 = vsha256su1q_u32(pad2_w2, w0_3, w1_3);

        rounds4_const(&abcd_0, &efgh_0, &abcd_1, &efgh_1,
                      &abcd_2, &efgh_2, &abcd_3, &efgh_3, vld1q_u32(k_p2_wk12));
        w3_0 = pad2_w3;
        w3_1 = pad2_w3;
        w3_2 = pad2_w3;
        w3_3 = pad2_w3;
        schedule4(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1,
                  &w3_2, w0_2, w1_2, w2_2, &w3_3, w0_3, w1_3, w2_3);

        rounds4_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1,
                   &abcd_2, &efgh_2, w0_2, &abcd_3, &efgh_3, w0_3, kp2, 16);
        schedule4(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1,
                  &w0_2, w1_2, w2_2, w3_2, &w0_3, w1_3, w2_3, w3_3);
        rounds4_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1,
                   &abcd_2, &efgh_2, w1_2, &abcd_3, &efgh_3, w1_3, kp2, 20);
        schedule4(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1,
                  &w1_2, w2_2, w3_2, w0_2, &w1_3, w2_3, w3_3, w0_3);
        rounds4_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1,
                   &abcd_2, &efgh_2, w2_2, &abcd_3, &efgh_3, w2_3, kp2, 24);
        schedule4(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1,
                  &w2_2, w3_2, w0_2, w1_2, &w2_3, w3_3, w0_3, w1_3);
        rounds4_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1,
                   &abcd_2, &efgh_2, w3_2, &abcd_3, &efgh_3, w3_3, kp2, 28);
        schedule4(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1,
                  &w3_2, w0_2, w1_2, w2_2, &w3_3, w0_3, w1_3, w2_3);

        rounds4_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1,
                   &abcd_2, &efgh_2, w0_2, &abcd_3, &efgh_3, w0_3, kp2, 32);
        schedule4(&w0_0, w1_0, w2_0, w3_0, &w0_1, w1_1, w2_1, w3_1,
                  &w0_2, w1_2, w2_2, w3_2, &w0_3, w1_3, w2_3, w3_3);
        rounds4_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1,
                   &abcd_2, &efgh_2, w1_2, &abcd_3, &efgh_3, w1_3, kp2, 36);
        schedule4(&w1_0, w2_0, w3_0, w0_0, &w1_1, w2_1, w3_1, w0_1,
                  &w1_2, w2_2, w3_2, w0_2, &w1_3, w2_3, w3_3, w0_3);
        rounds4_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1,
                   &abcd_2, &efgh_2, w2_2, &abcd_3, &efgh_3, w2_3, kp2, 40);
        schedule4(&w2_0, w3_0, w0_0, w1_0, &w2_1, w3_1, w0_1, w1_1,
                  &w2_2, w3_2, w0_2, w1_2, &w2_3, w3_3, w0_3, w1_3);

        uint32_t s7_0, s7_1, s7_2, s7_3;
        if (deep_early) {
            rounds4_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1,
                       &abcd_2, &efgh_2, w3_2, &abcd_3, &efgh_3, w3_3, kp2, 44);
            uint32_t w60_0 = pass2_w60_k60_h7(w1_0, w2_0, w3_0);
            uint32_t w60_1 = pass2_w60_k60_h7(w1_1, w2_1, w3_1);
            uint32_t w60_2 = pass2_w60_k60_h7(w1_2, w2_2, w3_2);
            uint32_t w60_3 = pass2_w60_k60_h7(w1_3, w2_3, w3_3);
            rounds4_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1,
                       &abcd_2, &efgh_2, w0_2, &abcd_3, &efgh_3, w0_3, kp2, 48);
            rounds4_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1,
                       &abcd_2, &efgh_2, w1_2, &abcd_3, &efgh_3, w1_3, kp2, 52);

            uint32x4_t k56 = vld1q_u32(kp2 + 56);
            efgh_0 = vsha256h2q_u32(efgh_0, abcd_0, vaddq_u32(w2_0, k56));
            efgh_1 = vsha256h2q_u32(efgh_1, abcd_1, vaddq_u32(w2_1, k56));
            efgh_2 = vsha256h2q_u32(efgh_2, abcd_2, vaddq_u32(w2_2, k56));
            efgh_3 = vsha256h2q_u32(efgh_3, abcd_3, vaddq_u32(w2_3, k56));

            uint32_t d60b_0 = pass2_d60_base(abcd_0);
            uint32_t d60b_1 = pass2_d60_base(abcd_1);
            uint32_t d60b_2 = pass2_d60_base(abcd_2);
            uint32_t d60b_3 = pass2_d60_base(abcd_3);
            s7_0 = pass2_state7_from_efgh60(efgh_0, d60b_0, w60_0);
            s7_1 = pass2_state7_from_efgh60(efgh_1, d60b_1, w60_1);
            s7_2 = pass2_state7_from_efgh60(efgh_2, d60b_2, w60_2);
            s7_3 = pass2_state7_from_efgh60(efgh_3, d60b_3, w60_3);
        } else {
            rounds4_kp(&abcd_0, &efgh_0, w3_0, &abcd_1, &efgh_1, w3_1,
                       &abcd_2, &efgh_2, w3_2, &abcd_3, &efgh_3, w3_3, kp2, 44);
            schedule4(&w3_0, w0_0, w1_0, w2_0, &w3_1, w0_1, w1_1, w2_1,
                      &w3_2, w0_2, w1_2, w2_2, &w3_3, w0_3, w1_3, w2_3);
            rounds4_kp(&abcd_0, &efgh_0, w0_0, &abcd_1, &efgh_1, w0_1,
                       &abcd_2, &efgh_2, w0_2, &abcd_3, &efgh_3, w0_3, kp2, 48);
            rounds4_kp(&abcd_0, &efgh_0, w1_0, &abcd_1, &efgh_1, w1_1,
                       &abcd_2, &efgh_2, w1_2, &abcd_3, &efgh_3, w1_3, kp2, 52);
            rounds4_kp(&abcd_0, &efgh_0, w2_0, &abcd_1, &efgh_1, w2_1,
                       &abcd_2, &efgh_2, w2_2, &abcd_3, &efgh_3, w2_3, kp2, 56);

            uint32x4_t k60 = vld1q_u32(kp2 + 60);
            efgh_0 = vsha256h2q_u32(efgh_0, abcd_0, vaddq_u32(w3_0, k60));
            efgh_1 = vsha256h2q_u32(efgh_1, abcd_1, vaddq_u32(w3_1, k60));
            efgh_2 = vsha256h2q_u32(efgh_2, abcd_2, vaddq_u32(w3_2, k60));
            efgh_3 = vsha256h2q_u32(efgh_3, abcd_3, vaddq_u32(w3_3, k60));
            s7_0 = vgetq_lane_u32(efgh_0, 3) + SHA256D_H7;
            s7_1 = vgetq_lane_u32(efgh_1, 3) + SHA256D_H7;
            s7_2 = vgetq_lane_u32(efgh_2, 3) + SHA256D_H7;
            s7_3 = vgetq_lane_u32(efgh_3, 3) + SHA256D_H7;
        }

        unsigned mask = (unsigned)(__builtin_bswap32(s7_0) <= target_top) |
                        ((unsigned)(__builtin_bswap32(s7_1) <= target_top) << 1) |
                        ((unsigned)(__builtin_bswap32(s7_2) <= target_top) << 2) |
                        ((unsigned)(__builtin_bswap32(s7_3) <= target_top) << 3);
        if (SHA256D_UNLIKELY(mask != 0)) {
            *groups_done = g;
            return mask;
        }
        nonce += stride4;
    }
    *groups_done = groups;
    return 0;
}

__attribute__((noinline))
static unsigned chunk_4way(const struct sha256d_crypto_prep *prep, uint32_t nonce, uint32_t stride,
                           uint32_t groups, uint32_t target_top, uint32_t *groups_done)
{
    return chunk_4way_impl(prep, nonce, stride, groups, target_top, groups_done, false);
}

__attribute__((noinline))
static unsigned chunk_4way_early(const struct sha256d_crypto_prep *prep, uint32_t nonce, uint32_t stride,
                                 uint32_t groups, uint32_t target_top, uint32_t *groups_done)
{
    return chunk_4way_impl(prep, nonce, stride, groups, target_top, groups_done, true);
}

uint64_t sha256d_scan_crypto(const struct sha256d_midstate_ctx *ctx,
                             uint32_t nonce, uint32_t count, uint32_t stride,
                             const uint8_t target[32],
                             const atomic_bool *stop_flag,
                             const volatile int *abort_flag,
                             sha256d_hit_cb on_hit, void *hit_user,
                             int variant)
{
    crypto_chunk_fn chunk_fn;
    uint32_t lanes;
    const uint32_t target_top = sha256d_load_be(target);

    switch (variant) {
    case SHA256D_CRYPTO_VAR_2WAY:
        chunk_fn = chunk_2way;
        lanes = 2;
        break;
    case SHA256D_CRYPTO_VAR_3WAY:
        chunk_fn = chunk_3way;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_4WAY:
        chunk_fn = chunk_4way;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_2WAY_EARLY:
        chunk_fn = chunk_2way_early;
        lanes = 2;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_EARLY:
        chunk_fn = chunk_3way_early;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_EARLY:
        chunk_fn = chunk_4way_early;
        lanes = 4;
        break;
#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    case SHA256D_CRYPTO_VAR_3WAY_ASM:
        chunk_fn = sha256d_c3_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_R55:
        chunk_fn = sha256d_c3_r55_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S31:
        chunk_fn = sha256d_c3_s31_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35:
        chunk_fn = sha256d_c3_s35_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S36:
        chunk_fn = sha256d_c3_s36_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S40:
        chunk_fn = sha256d_c3_s40_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_V2:
        chunk_fn = sha256d_c3_v2_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S31_V2:
        chunk_fn = sha256d_c3_s31_v2_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V2:
        chunk_fn = sha256d_c3_s35_v2_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V3:
        chunk_fn = sha256d_c3_s35_v3_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_V4:
        chunk_fn = sha256d_c3_v4_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S31_V4:
        chunk_fn = sha256d_c3_s31_v4_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V3X:
        chunk_fn = sha256d_c3_s35_v3x_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V4:
        chunk_fn = sha256d_c3_s35_v4_r60_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S31_R3:
        chunk_fn = sha256d_c3_s31_r3_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35_R3:
        chunk_fn = sha256d_c3_s35_r3_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S36_R3:
        chunk_fn = sha256d_c3_s36_r3_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S40_R3:
    default:
        chunk_fn = sha256d_c3_s40_r3_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S44_R3:
        chunk_fn = sha256d_c3_s44_r3_chunk_aarch64;
        lanes = 3;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S31_PP:
        chunk_fn = sha256d_c4_s31_pp_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S35_PP:
        chunk_fn = sha256d_c4_s35_pp_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP:
        chunk_fn = sha256d_c4_s36_pp_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP:
        chunk_fn = sha256d_c4_s40_pp_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP:
        chunk_fn = sha256d_c4_s44_pp_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP2:
        chunk_fn = sha256d_c4_s36_pp2_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP2:
        chunk_fn = sha256d_c4_s40_pp2_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP2:
        chunk_fn = sha256d_c4_s41_pp2_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP2:
        chunk_fn = sha256d_c4_s42_pp2_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP2:
        chunk_fn = sha256d_c4_s44_pp2_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP3:
        chunk_fn = sha256d_c4_s36_pp3_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP3:
        chunk_fn = sha256d_c4_s40_pp3_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP3:
        chunk_fn = sha256d_c4_s41_pp3_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP3:
        chunk_fn = sha256d_c4_s42_pp3_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S43_PP3:
        chunk_fn = sha256d_c4_s43_pp3_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP4:
        chunk_fn = target_top == 0 ? sha256d_c4_s40_pp4_chunk_aarch64
                                   : sha256d_c4_s40_pp3_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP4:
        chunk_fn = target_top == 0 ? sha256d_c4_s41_pp4_chunk_aarch64
                                   : sha256d_c4_s41_pp3_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP4:
        chunk_fn = target_top == 0 ? sha256d_c4_s42_pp4_chunk_aarch64
                                   : sha256d_c4_s42_pp3_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S43_PP4:
        chunk_fn = target_top == 0 ? sha256d_c4_s43_pp4_chunk_aarch64
                                   : sha256d_c4_s43_pp3_chunk_aarch64;
        lanes = 4;
        break;
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP4:
        chunk_fn = target_top == 0 ? sha256d_c4_s44_pp4_chunk_aarch64
                                   : sha256d_c4_s43_pp3_chunk_aarch64;
        lanes = 4;
        break;
#else
    default:
        chunk_fn = chunk_3way_early;
        lanes = 3;
        break;
#endif
    }

    struct sha256d_crypto_prep prep;
    build_crypto_prep(&prep, ctx);
    const uint32_t chunk_groups = SHA256D_CRYPTO_CHUNK_NONCES / lanes;
    uint64_t done = 0;

    while (count - done >= lanes && !sha256d_should_stop(stop_flag, abort_flag)) {
        uint32_t groups = (uint32_t)((count - done) / lanes);
        if (groups > chunk_groups)
            groups = chunk_groups;

        uint32_t g_done = 0;
        unsigned mask = chunk_fn(&prep, nonce, stride, groups, target_top, &g_done);
        if (g_done > 0) {
            uint32_t advanced = g_done * lanes;
            done += advanced;
            nonce += advanced * stride;
        }
        if (SHA256D_UNLIKELY(mask != 0)) {
            for (unsigned k = 0; k < lanes; ++k) {
                if ((mask & (1u << k)) == 0)
                    continue;
                uint8_t hash[32];
                uint32_t cand_nonce = nonce + k * stride;
                eval_single_crypto_hash(ctx, cand_nonce, hash);
                if (meets_target_crypto(hash, target) && on_hit(hit_user, cand_nonce, hash))
                    return done + (uint64_t)(k + 1);
            }
            done += lanes;
            nonce += lanes * stride;
        }
    }

    while (done < count && !sha256d_should_stop(stop_flag, abort_flag)) {
        uint8_t hash[32];
        eval_single_crypto_hash(ctx, nonce, hash);
        ++done;
        if (meets_target_crypto(hash, target) && on_hit(hit_user, nonce, hash))
            return done;
        nonce += stride;
    }
    return done;
}
