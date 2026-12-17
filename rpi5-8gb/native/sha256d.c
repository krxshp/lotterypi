#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "sha256d_internal.h"

#if defined(_WIN32)
#include <process.h>
#include <windows.h>
#else
#include <pthread.h>
#endif
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <sched.h>
#include <time.h>
#include <unistd.h>
#endif

#if defined(__linux__) && defined(__aarch64__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

const uint32_t sha256d_round_constants[64] = {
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

const uint32_t sha256d_initial_state[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

static void compress_scalar(uint32_t state[8], const uint32_t block[16])
{
    uint32_t w[64];
    memcpy(w, block, 16 * sizeof(*w));
    for (unsigned i = 16; i < 64; ++i)
        w[i] = w[i - 16] + sha256d_sigma0(w[i - 15]) + w[i - 7] + sha256d_sigma1(w[i - 2]);

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (unsigned i = 0; i < 64; ++i) {
        uint32_t sum1 = sha256d_rotr(e, 6) ^ sha256d_rotr(e, 11) ^ sha256d_rotr(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t t1 = h + sum1 + choose + sha256d_round_constants[i] + w[i];
        uint32_t sum0 = sha256d_rotr(a, 2) ^ sha256d_rotr(a, 13) ^ sha256d_rotr(a, 22);
        uint32_t majority = (a & b) | ((a | b) & c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + sum0 + majority;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

static void init_midstate_ctx(struct sha256d_midstate_ctx *ctx,
                              const uint32_t midstate[8],
                              const uint8_t tail[16],
                              bool need_pi4_tables)
{
    uint32_t w[3];
    for (unsigned i = 0; i < 3; ++i)
        w[i] = sha256d_load_be(tail + 4 * i);

    memcpy(ctx->midstate, midstate, sizeof(ctx->midstate));

    uint32_t a = midstate[0], b = midstate[1], c = midstate[2], d = midstate[3];
    uint32_t e = midstate[4], f = midstate[5], g = midstate[6], h = midstate[7];
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t sum1 = sha256d_rotr(e, 6) ^ sha256d_rotr(e, 11) ^ sha256d_rotr(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t t1 = h + sum1 + choose + sha256d_round_constants[i] + w[i];
        uint32_t sum0 = sha256d_rotr(a, 2) ^ sha256d_rotr(a, 13) ^ sha256d_rotr(a, 22);
        uint32_t majority = (a & b) | ((a | b) & c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + sum0 + majority;
    }
    ctx->state3[0] = a;
    ctx->state3[1] = b;
    ctx->state3[2] = c;
    ctx->state3[3] = d;
    ctx->state3[4] = e;
    ctx->state3[5] = f;
    ctx->state3[6] = g;
    ctx->state3[7] = h;

    /* Round 3 depends on W[3] only through t1 = r3_t1_base + W[3]. */
    uint32_t sum1 = sha256d_rotr(e, 6) ^ sha256d_rotr(e, 11) ^ sha256d_rotr(e, 25);
    uint32_t choose = (e & f) ^ (~e & g);
    uint32_t r3_t1_base = h + sum1 + choose + sha256d_round_constants[3];
    uint32_t sum0 = sha256d_rotr(a, 2) ^ sha256d_rotr(a, 13) ^ sha256d_rotr(a, 22);
    uint32_t majority = (a & b) | ((a | b) & c);
    ctx->r3_e_base = d + r3_t1_base;
    ctx->r3_a_base = r3_t1_base + sum0 + majority;

    /* Rounds 4..6 have fixed h and constant padding words W[4..6]. */
    ctx->r4_hk = ctx->state3[6] + sha256d_round_constants[4] + UINT32_C(0x80000000);
    ctx->r5_hk = ctx->state3[5] + sha256d_round_constants[5];
    ctx->r6_hk = ctx->state3[4] + sha256d_round_constants[6];
    ctx->r4_bc_xor = ctx->state3[0] ^ ctx->state3[1];
    ctx->r4_bc_and = ctx->state3[0] & ctx->state3[1];
    ctx->r4_fg_xor = ctx->state3[4] ^ ctx->state3[5];

    /* W[4] = 0x80000000, W[5..14] = 0, W[15] = 640. */
    ctx->w16 = w[0] + sha256d_sigma0(w[1]);
    ctx->w17 = w[1] + sha256d_sigma0(w[2]) + SHA256D_SIGMA1_640;
    ctx->w18_base = w[2] + sha256d_sigma1(ctx->w16);
    ctx->w19_base = SHA256D_SIGMA0_0x80000000 + sha256d_sigma1(ctx->w17);
    ctx->w16_k16 = ctx->w16 + sha256d_round_constants[16];
    ctx->w17_k17 = ctx->w17 + sha256d_round_constants[17];
    ctx->w18_k18 = ctx->w18_base + sha256d_round_constants[18];
    ctx->w19_k19 = ctx->w19_base + sha256d_round_constants[19];
    ctx->w16_k23 = ctx->w16 + sha256d_round_constants[23];
    ctx->w17_k24 = ctx->w17 + sha256d_round_constants[24];
    ctx->w31_base = 640 + sha256d_sigma0(ctx->w16);
    ctx->w32_base = ctx->w16 + sha256d_sigma0(ctx->w17);
    ctx->w31_k31 = ctx->w31_base + sha256d_round_constants[31];
    ctx->w32_k32 = ctx->w32_base + sha256d_round_constants[32];
#if defined(__aarch64__)
    if (need_pi4_tables) {
#include "sha256d_pi4_tables.inc"
    }
#else
    (void)need_pi4_tables;
#endif
}

static inline uint32_t scalar_sum0(uint32_t x)
{
    return sha256d_rotr(x, 2) ^ sha256d_rotr(x, 13) ^ sha256d_rotr(x, 22);
}

static inline uint32_t scalar_sum1(uint32_t x)
{
    return sha256d_rotr(x, 6) ^ sha256d_rotr(x, 11) ^ sha256d_rotr(x, 25);
}

#define SCALAR_W_STEP(w, s) \
    ((w)[(s)] += sha256d_sigma0((w)[((s) + 1) & 15]) + \
                 (w)[((s) + 9) & 15] + sha256d_sigma1((w)[((s) + 14) & 15]))

#define SCALAR_ROUND_BC(a, b, c, d, e, f, g, h, wk, bcx) do { \
    uint32_t _ch = (g) ^ ((e) & ((f) ^ (g))); \
    uint32_t _t1 = (h) + (wk) + _ch + scalar_sum1(e); \
    uint32_t _abx = (a) ^ (b); \
    uint32_t _maj = (b) ^ (_abx & (bcx)); \
    (bcx) = _abx; \
    (d) += _t1; \
    (h) = _t1 + scalar_sum0(a) + _maj; \
} while (0)

#define SCALAR_ROUND_HK_BC(a, b, c, d, e, f, g, h, hwk, bcx) do { \
    uint32_t _ch = (g) ^ ((e) & ((f) ^ (g))); \
    uint32_t _t1 = (hwk) + _ch + scalar_sum1(e); \
    uint32_t _abx = (a) ^ (b); \
    uint32_t _maj = (b) ^ (_abx & (bcx)); \
    (bcx) = _abx; \
    (d) += _t1; \
    (h) = _t1 + scalar_sum0(a) + _maj; \
} while (0)

#define SCALAR_ROUND_CONST_STATE(a, d, e, h, hwk, bc_and, bc_xor, g_val, fg_xor) do { \
    uint32_t _ch = (g_val) ^ ((e) & (fg_xor)); \
    uint32_t _t1 = (hwk) + _ch + scalar_sum1(e); \
    uint32_t _maj = (bc_and) | ((a) & (bc_xor)); \
    (d) += _t1; \
    (h) = _t1 + scalar_sum0(a) + _maj; \
} while (0)

#define SCALAR_FULL_ROUND(a, b, c, d, e, f, g, h, w, s, r) do { \
    SCALAR_W_STEP((w), (s)); \
    uint32_t _ch = (g) ^ ((e) & ((f) ^ (g))); \
    uint32_t _t1 = (h) + ((w)[(s)] + sha256d_round_constants[(r)]) + _ch + scalar_sum1(e); \
    uint32_t _maj = ((a) & ((b) | (c))) | ((b) & (c)); \
    (d) += _t1; \
    (h) = _t1 + scalar_sum0(a) + _maj; \
} while (0)

#define SCALAR_FULL_ROUND_BC(a, b, c, d, e, f, g, h, w, s, kp, r, bcx) do { \
    SCALAR_W_STEP((w), (s)); \
    SCALAR_ROUND_BC(a, b, c, d, e, f, g, h, (w)[(s)] + (kp)[(r)], (bcx)); \
} while (0)

#define SCALAR_FULL_8_LO_BC(w, kp, r, bcx) do { \
    SCALAR_FULL_ROUND_BC(a, b, c, d, e, f, g, h, (w), 0, (kp), (r) + 0, (bcx)); \
    SCALAR_FULL_ROUND_BC(h, a, b, c, d, e, f, g, (w), 1, (kp), (r) + 1, (bcx)); \
    SCALAR_FULL_ROUND_BC(g, h, a, b, c, d, e, f, (w), 2, (kp), (r) + 2, (bcx)); \
    SCALAR_FULL_ROUND_BC(f, g, h, a, b, c, d, e, (w), 3, (kp), (r) + 3, (bcx)); \
    SCALAR_FULL_ROUND_BC(e, f, g, h, a, b, c, d, (w), 4, (kp), (r) + 4, (bcx)); \
    SCALAR_FULL_ROUND_BC(d, e, f, g, h, a, b, c, (w), 5, (kp), (r) + 5, (bcx)); \
    SCALAR_FULL_ROUND_BC(c, d, e, f, g, h, a, b, (w), 6, (kp), (r) + 6, (bcx)); \
    SCALAR_FULL_ROUND_BC(b, c, d, e, f, g, h, a, (w), 7, (kp), (r) + 7, (bcx)); \
} while (0)

#define SCALAR_FULL_8_HI_BC(w, kp, r, bcx) do { \
    SCALAR_FULL_ROUND_BC(a, b, c, d, e, f, g, h, (w),  8, (kp), (r) + 0, (bcx)); \
    SCALAR_FULL_ROUND_BC(h, a, b, c, d, e, f, g, (w),  9, (kp), (r) + 1, (bcx)); \
    SCALAR_FULL_ROUND_BC(g, h, a, b, c, d, e, f, (w), 10, (kp), (r) + 2, (bcx)); \
    SCALAR_FULL_ROUND_BC(f, g, h, a, b, c, d, e, (w), 11, (kp), (r) + 3, (bcx)); \
    SCALAR_FULL_ROUND_BC(e, f, g, h, a, b, c, d, (w), 12, (kp), (r) + 4, (bcx)); \
    SCALAR_FULL_ROUND_BC(d, e, f, g, h, a, b, c, (w), 13, (kp), (r) + 5, (bcx)); \
    SCALAR_FULL_ROUND_BC(c, d, e, f, g, h, a, b, (w), 14, (kp), (r) + 6, (bcx)); \
    SCALAR_FULL_ROUND_BC(b, c, d, e, f, g, h, a, (w), 15, (kp), (r) + 7, (bcx)); \
} while (0)

#define SCALAR_PARTIAL_ROUND(d, e, f, g, h, w, s, k_val) do { \
    SCALAR_W_STEP((w), (s)); \
    uint32_t _ch = (g) ^ ((e) & ((f) ^ (g))); \
    uint32_t _t1 = (h) + ((w)[(s)] + (k_val)) + _ch + scalar_sum1(e); \
    (d) += _t1; \
    (h) = _t1; \
} while (0)

/*
 * Cold path invoked only when a nonce passes the round-60 top-word check.
 * Reconstructs A57..A61 from the saved T1 values and finishes rounds 61..63.
 */
#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void finish_second_scalar(uint32_t a, uint32_t b, uint32_t c, uint32_t d,
                                 uint32_t e, uint32_t f, uint32_t g, uint32_t h,
                                 const uint32_t w_in[16], uint8_t out_hash[32])
{
    uint32_t w[16];
    memcpy(w, w_in, sizeof(w));

    /*
     * Inputs: a=E60, b=E59, c=E58, d=T1_60+H7, e=T1_59, f=T1_58, g=T1_57, h=E61+H7.
     * Since E_{r+1} = D_r + T1_r and D_60=A57, D_59=B57, D_58=C57, we recover A57..C57.
     */
    uint32_t a57 = h - d;
    uint32_t b57 = a - e;
    uint32_t c57 = b - f;
    h -= SHA256D_H7;
    d -= SHA256D_H7;

    uint32_t a58 = g + scalar_sum0(a57) + ((a57 & (b57 | c57)) | (b57 & c57));
    uint32_t a59 = f + scalar_sum0(a58) + ((a58 & (a57 | b57)) | (a57 & b57));
    uint32_t a60 = e + scalar_sum0(a59) + ((a59 & (a58 | a57)) | (a58 & a57));
    uint32_t a61 = d + scalar_sum0(a60) + ((a60 & (a59 | a58)) | (a59 & a58));

    /* State entering round 61: tuple (d, e, f, g, h, a, b, c) = (A61..H61). */
    d = a61;
    e = a60;
    f = a59;
    g = a58;

    SCALAR_FULL_ROUND(d, e, f, g, h, a, b, c, w, 13, 61);
    SCALAR_FULL_ROUND(c, d, e, f, g, h, a, b, w, 14, 62);
    SCALAR_FULL_ROUND(b, c, d, e, f, g, h, a, w, 15, 63);

    sha256d_store_be(out_hash + 0,  SHA256D_H0 + a);
    sha256d_store_be(out_hash + 4,  SHA256D_H1 + b);
    sha256d_store_be(out_hash + 8,  SHA256D_H2 + c);
    sha256d_store_be(out_hash + 12, SHA256D_H3 + d);
    sha256d_store_be(out_hash + 16, SHA256D_H4 + e);
    sha256d_store_be(out_hash + 20, SHA256D_H5 + f);
    sha256d_store_be(out_hash + 24, SHA256D_H6 + g);
    sha256d_store_be(out_hash + 28, SHA256D_H7 + h);
}

/*
 * Specialized scalar SHA-256d nonce evaluation from precomputed midstate context.
 * Uses folded constant schedules for both passes, carried (b ^ c) majority,
 * table-loaded round constants (offloading integer ALU pipes onto the load pipe),
 * and early rejection at Pass 2 round 60 without computing Sum0/Maj for rounds 57..60.
 */
static inline bool eval_nonce_scalar_check(const struct sha256d_midstate_ctx *ctx,
                                           const uint32_t *kp,
                                           uint32_t w3, uint32_t target_top,
                                           uint8_t out_hash[32])
{
    uint32_t w[16];

    /* Pass 1 state entering round 4: tuple (e, f, g, h, a, b, c, d). */
    uint32_t e = ctx->r3_a_base + w3;
    uint32_t f = ctx->state3[0];
    uint32_t g = ctx->state3[1];
    uint32_t h = ctx->state3[2];
    uint32_t a = ctx->r3_e_base + w3;
    uint32_t b = ctx->state3[4];
    uint32_t c = ctx->state3[5];
    uint32_t d = 0;

    /* Pass 1 rounds 4..17: fixed padding and precomputed W[16..17] folded into constants. */
    SCALAR_ROUND_CONST_STATE(e, h, a, d, ctx->r4_hk, ctx->r4_bc_and, ctx->r4_bc_xor, c, ctx->r4_fg_xor);
    uint32_t bcx = e ^ f;
    SCALAR_ROUND_HK_BC(d, e, f, g, h, a, b, c, ctx->r5_hk, bcx);
    SCALAR_ROUND_HK_BC(c, d, e, f, g, h, a, b, ctx->r6_hk, bcx);
    SCALAR_ROUND_BC(b, c, d, e, f, g, h, a, kp[7], bcx);

    SCALAR_ROUND_BC(a, b, c, d, e, f, g, h, kp[8], bcx);
    SCALAR_ROUND_BC(h, a, b, c, d, e, f, g, kp[9], bcx);
    SCALAR_ROUND_BC(g, h, a, b, c, d, e, f, kp[10], bcx);
    SCALAR_ROUND_BC(f, g, h, a, b, c, d, e, kp[11], bcx);
    SCALAR_ROUND_BC(e, f, g, h, a, b, c, d, kp[12], bcx);
    SCALAR_ROUND_BC(d, e, f, g, h, a, b, c, kp[13], bcx);
    SCALAR_ROUND_BC(c, d, e, f, g, h, a, b, kp[14], bcx);
    SCALAR_ROUND_BC(b, c, d, e, f, g, h, a, kp[15] + 640, bcx);

    SCALAR_ROUND_BC(a, b, c, d, e, f, g, h, ctx->w16_k16, bcx);
    SCALAR_ROUND_BC(h, a, b, c, d, e, f, g, ctx->w17_k17, bcx);

    /* Pass 1 rounds 18..33: sparse message schedule from W[3] and precomputed bases. */
    uint32_t s0_w3 = sha256d_sigma0(w3);
    w[2] = ctx->w18_base + s0_w3;
    SCALAR_ROUND_BC(g, h, a, b, c, d, e, f, ctx->w18_k18 + s0_w3, bcx);

    w[3] = ctx->w19_base + w3;
    SCALAR_ROUND_BC(f, g, h, a, b, c, d, e, ctx->w19_k19 + w3, bcx);

    uint32_t t = sha256d_sigma1(w[2]);
    w[4] = UINT32_C(0x80000000) + t;
    SCALAR_ROUND_BC(e, f, g, h, a, b, c, d, (kp[20] + UINT32_C(0x80000000)) + t, bcx);

    w[5] = sha256d_sigma1(w[3]);
    SCALAR_ROUND_BC(d, e, f, g, h, a, b, c, w[5] + kp[21], bcx);

    t = sha256d_sigma1(w[4]);
    w[6] = 640 + t;
    SCALAR_ROUND_BC(c, d, e, f, g, h, a, b, (kp[22] + 640) + t, bcx);

    t = sha256d_sigma1(w[5]);
    w[7] = ctx->w16 + t;
    SCALAR_ROUND_BC(b, c, d, e, f, g, h, a, ctx->w16_k23 + t, bcx);

    t = sha256d_sigma1(w[6]);
    w[8] = ctx->w17 + t;
    SCALAR_ROUND_BC(a, b, c, d, e, f, g, h, ctx->w17_k24 + t, bcx);

    w[9] = w[2] + sha256d_sigma1(w[7]);
    SCALAR_ROUND_BC(h, a, b, c, d, e, f, g, w[9] + kp[25], bcx);

    w[10] = w[3] + sha256d_sigma1(w[8]);
    SCALAR_ROUND_BC(g, h, a, b, c, d, e, f, w[10] + kp[26], bcx);

    w[11] = w[4] + sha256d_sigma1(w[9]);
    SCALAR_ROUND_BC(f, g, h, a, b, c, d, e, w[11] + kp[27], bcx);

    w[12] = w[5] + sha256d_sigma1(w[10]);
    SCALAR_ROUND_BC(e, f, g, h, a, b, c, d, w[12] + kp[28], bcx);

    w[13] = w[6] + sha256d_sigma1(w[11]);
    SCALAR_ROUND_BC(d, e, f, g, h, a, b, c, w[13] + kp[29], bcx);

    t = w[7] + sha256d_sigma1(w[12]);
    w[14] = SHA256D_SIGMA0_640 + t;
    SCALAR_ROUND_BC(c, d, e, f, g, h, a, b, (kp[30] + SHA256D_SIGMA0_640) + t, bcx);

    t = w[8] + sha256d_sigma1(w[13]);
    w[15] = ctx->w31_base + t;
    SCALAR_ROUND_BC(b, c, d, e, f, g, h, a, ctx->w31_k31 + t, bcx);

    t = w[9] + sha256d_sigma1(w[14]);
    w[0] = ctx->w32_base + t;
    SCALAR_ROUND_BC(a, b, c, d, e, f, g, h, ctx->w32_k32 + t, bcx);

    w[1] = ctx->w17 + sha256d_sigma0(w[2]) + w[10] + sha256d_sigma1(w[15]);
    SCALAR_ROUND_BC(h, a, b, c, d, e, f, g, w[1] + kp[33], bcx);

    /* Pass 1 rounds 34..63. */
    SCALAR_FULL_ROUND_BC(g, h, a, b, c, d, e, f, w, 2, kp, 34, bcx);
    SCALAR_FULL_ROUND_BC(f, g, h, a, b, c, d, e, w, 3, kp, 35, bcx);
    SCALAR_FULL_ROUND_BC(e, f, g, h, a, b, c, d, w, 4, kp, 36, bcx);
    SCALAR_FULL_ROUND_BC(d, e, f, g, h, a, b, c, w, 5, kp, 37, bcx);
    SCALAR_FULL_ROUND_BC(c, d, e, f, g, h, a, b, w, 6, kp, 38, bcx);
    SCALAR_FULL_ROUND_BC(b, c, d, e, f, g, h, a, w, 7, kp, 39, bcx);

    SCALAR_FULL_8_HI_BC(w, kp, 40, bcx);
    SCALAR_FULL_8_LO_BC(w, kp, 48, bcx);
    SCALAR_FULL_8_HI_BC(w, kp, 56, bcx);

    /* Feed Pass 1 digest directly into Pass 2 W[0..7]. */
    w[0] = ctx->midstate[0] + a;
    w[1] = ctx->midstate[1] + b;
    w[2] = ctx->midstate[2] + c;
    w[3] = ctx->midstate[3] + d;
    w[4] = ctx->midstate[4] + e;
    w[5] = ctx->midstate[5] + f;
    w[6] = ctx->midstate[6] + g;
    w[7] = ctx->midstate[7] + h;

    /* Pass 2 round 0 precomputed; enter round 1 with tuple (h, a, b, c, d, e, f, g). */
    h = SHA256D_PASS2_R0_A_BASE + w[0];
    a = SHA256D_H0;
    b = SHA256D_H1;
    c = SHA256D_H2;
    d = SHA256D_PASS2_R0_E_BASE + w[0];
    e = SHA256D_H4;
    f = SHA256D_H5;
    g = 0;

    /* Pass 2 rounds 1..7: H6+K1, H5+K2, H4+K3 folded into constants. */
    SCALAR_ROUND_CONST_STATE(h, c, d, g, SHA256D_PASS2_R1_HK + w[1],
                             SHA256D_PASS2_R1_BC_AND, SHA256D_PASS2_R1_BC_XOR,
                             SHA256D_H5, SHA256D_PASS2_R1_FG_XOR);
    bcx = h ^ a;
    SCALAR_ROUND_HK_BC(g, h, a, b, c, d, e, f, SHA256D_PASS2_R2_HK + w[2], bcx);
    SCALAR_ROUND_HK_BC(f, g, h, a, b, c, d, e, SHA256D_PASS2_R3_HK + w[3], bcx);
    SCALAR_ROUND_BC(e, f, g, h, a, b, c, d, w[4] + kp[4], bcx);
    SCALAR_ROUND_BC(d, e, f, g, h, a, b, c, w[5] + kp[5], bcx);
    SCALAR_ROUND_BC(c, d, e, f, g, h, a, b, w[6] + kp[6], bcx);
    SCALAR_ROUND_BC(b, c, d, e, f, g, h, a, w[7] + kp[7], bcx);

    /* Pass 2 rounds 8..15: constant padding W[8..15] folded into K[8..15]. */
    SCALAR_ROUND_BC(a, b, c, d, e, f, g, h, SHA256D_PASS2_K8_W8, bcx);
    SCALAR_ROUND_BC(h, a, b, c, d, e, f, g, kp[9], bcx);
    SCALAR_ROUND_BC(g, h, a, b, c, d, e, f, kp[10], bcx);
    SCALAR_ROUND_BC(f, g, h, a, b, c, d, e, kp[11], bcx);
    SCALAR_ROUND_BC(e, f, g, h, a, b, c, d, kp[12], bcx);
    SCALAR_ROUND_BC(d, e, f, g, h, a, b, c, kp[13], bcx);
    SCALAR_ROUND_BC(c, d, e, f, g, h, a, b, kp[14], bcx);
    SCALAR_ROUND_BC(b, c, d, e, f, g, h, a, SHA256D_PASS2_K15_W15, bcx);

    /* Pass 2 rounds 16..31: sparse message schedule for constant padding W[8..15]. */
    w[0] += sha256d_sigma0(w[1]);
    SCALAR_ROUND_BC(a, b, c, d, e, f, g, h, w[0] + kp[16], bcx);

    t = w[1] + sha256d_sigma0(w[2]);
    w[1] = t + SHA256D_SIGMA1_256;
    SCALAR_ROUND_BC(h, a, b, c, d, e, f, g, t + (kp[17] + SHA256D_SIGMA1_256), bcx);

    w[2] += sha256d_sigma0(w[3]) + sha256d_sigma1(w[0]);
    SCALAR_ROUND_BC(g, h, a, b, c, d, e, f, w[2] + kp[18], bcx);

    w[3] += sha256d_sigma0(w[4]) + sha256d_sigma1(w[1]);
    SCALAR_ROUND_BC(f, g, h, a, b, c, d, e, w[3] + kp[19], bcx);

    w[4] += sha256d_sigma0(w[5]) + sha256d_sigma1(w[2]);
    SCALAR_ROUND_BC(e, f, g, h, a, b, c, d, w[4] + kp[20], bcx);

    w[5] += sha256d_sigma0(w[6]) + sha256d_sigma1(w[3]);
    SCALAR_ROUND_BC(d, e, f, g, h, a, b, c, w[5] + kp[21], bcx);

    t = w[6] + sha256d_sigma0(w[7]) + sha256d_sigma1(w[4]);
    w[6] = t + 256;
    SCALAR_ROUND_BC(c, d, e, f, g, h, a, b, t + (kp[22] + 256), bcx);

    t = w[7] + w[0] + sha256d_sigma1(w[5]);
    w[7] = t + SHA256D_SIGMA0_0x80000000;
    SCALAR_ROUND_BC(b, c, d, e, f, g, h, a, t + (kp[23] + SHA256D_SIGMA0_0x80000000), bcx);

    t = w[1] + sha256d_sigma1(w[6]);
    w[8] = t + UINT32_C(0x80000000);
    SCALAR_ROUND_BC(a, b, c, d, e, f, g, h, t + (kp[24] + UINT32_C(0x80000000)), bcx);

    w[9] = w[2] + sha256d_sigma1(w[7]);
    SCALAR_ROUND_BC(h, a, b, c, d, e, f, g, w[9] + kp[25], bcx);

    w[10] = w[3] + sha256d_sigma1(w[8]);
    SCALAR_ROUND_BC(g, h, a, b, c, d, e, f, w[10] + kp[26], bcx);

    w[11] = w[4] + sha256d_sigma1(w[9]);
    SCALAR_ROUND_BC(f, g, h, a, b, c, d, e, w[11] + kp[27], bcx);

    w[12] = w[5] + sha256d_sigma1(w[10]);
    SCALAR_ROUND_BC(e, f, g, h, a, b, c, d, w[12] + kp[28], bcx);

    w[13] = w[6] + sha256d_sigma1(w[11]);
    SCALAR_ROUND_BC(d, e, f, g, h, a, b, c, w[13] + kp[29], bcx);

    t = w[7] + sha256d_sigma1(w[12]);
    w[14] = t + SHA256D_SIGMA0_256;
    SCALAR_ROUND_BC(c, d, e, f, g, h, a, b, t + (kp[30] + SHA256D_SIGMA0_256), bcx);

    t = sha256d_sigma0(w[0]) + w[8] + sha256d_sigma1(w[13]);
    w[15] = t + 256;
    SCALAR_ROUND_BC(b, c, d, e, f, g, h, a, t + (kp[31] + 256), bcx);

    /* Pass 2 rounds 32..56. */
    SCALAR_FULL_8_LO_BC(w, kp, 32, bcx);
    SCALAR_FULL_8_HI_BC(w, kp, 40, bcx);
    SCALAR_FULL_8_LO_BC(w, kp, 48, bcx);
    SCALAR_FULL_ROUND_BC(a, b, c, d, e, f, g, h, w, 8, kp, 56, bcx);

    /*
     * Pass 2 rounds 57..60 partial updates: only the E/T1 chain affects final state[7].
     * H7 is folded into K[60], so h becomes state[7] = H7 + E61 directly.
     */
    SCALAR_PARTIAL_ROUND(c, d, e, f, g, w,  9, kp[57]);
    SCALAR_PARTIAL_ROUND(b, c, d, e, f, w, 10, kp[58]);
    SCALAR_PARTIAL_ROUND(a, b, c, d, e, w, 11, kp[59]);
    SCALAR_PARTIAL_ROUND(h, a, b, c, d, w, 12, SHA256D_PASS2_K60_H7);

    if (SHA256D_UNLIKELY(sha256d_swap_word(h) <= target_top)) {
        uint32_t w_cold[16] = {
            w[0],  w[1],  w[2],  w[3],  w[4],  w[5],  w[6],  w[7],
            w[8],  w[9],  w[10], w[11], w[12], w[13], w[14], w[15],
        };
        finish_second_scalar(a, b, c, d, e, f, g, h, w_cold, out_hash);
        return true;
    }

    return false;
}

int sha256d_best_impl(void)
{
#if defined(__linux__) && defined(__aarch64__)
    unsigned long hwcap = getauxval(AT_HWCAP);
    if (hwcap & HWCAP_SHA2)
        return SHA256D_IMPL_ARMV8_CRYPTO;
    if (hwcap & HWCAP_ASIMD)
        return SHA256D_IMPL_NEON_HYBRID;
#endif
    return SHA256D_IMPL_SCALAR;
}

int sha256d_impl_available(int impl)
{
    if (impl == SHA256D_IMPL_SCALAR)
        return 1;
#if defined(__linux__) && defined(__aarch64__)
    unsigned long hwcap = getauxval(AT_HWCAP);
    if (impl == SHA256D_IMPL_NEON || impl == SHA256D_IMPL_NEON_HYBRID)
        return (hwcap & HWCAP_ASIMD) != 0;
    if (impl == SHA256D_IMPL_ARMV8_CRYPTO)
        return (hwcap & HWCAP_SHA2) != 0;
#endif
    return 0;
}

const char *sha256d_impl_name(int impl)
{
    switch (impl) {
    case SHA256D_IMPL_SCALAR: return "scalar";
    case SHA256D_IMPL_NEON: return "NEON";
    case SHA256D_IMPL_ARMV8_CRYPTO: return "crypto";
    case SHA256D_IMPL_NEON_HYBRID: return "NEON+scalar";
    default: return "unknown";
    }
}

static int available_impl(int impl)
{
    if (sha256d_impl_available(impl))
        return impl;
    return SHA256D_IMPL_SCALAR;
}

static sha256d_compress_fn compressor(int impl)
{
#if defined(__aarch64__)
    if (impl == SHA256D_IMPL_NEON || impl == SHA256D_IMPL_NEON_HYBRID)
        return sha256d_compress_neon;
    if (impl == SHA256D_IMPL_ARMV8_CRYPTO)
        return sha256d_compress_crypto;
#else
    (void)impl;
#endif
    return compress_scalar;
}

static void compress_bytes(sha256d_compress_fn compress, uint32_t state[8],
                           const uint8_t bytes[64])
{
    uint32_t block[16];
    for (unsigned i = 0; i < 16; ++i)
        block[i] = sha256d_load_be(bytes + 4 * i);
    compress(state, block);
}

static void hash_data(sha256d_compress_fn compress, const uint8_t *data,
                      size_t len, uint8_t out[32])
{
    uint32_t state[8];
    uint8_t pad[64] = {0};
    uint64_t bits = (uint64_t)len * 8;

    memcpy(state, sha256d_initial_state, sizeof(state));
    while (len >= 64) {
        compress_bytes(compress, state, data);
        data += 64;
        len -= 64;
    }

    if (len != 0)
        memcpy(pad, data, len);
    pad[len] = 0x80;
    if (len >= 56) {
        compress_bytes(compress, state, pad);
        memset(pad, 0, sizeof(pad));
    }
    for (unsigned i = 0; i < 8; ++i)
        pad[63 - i] = (uint8_t)(bits >> (8 * i));
    compress_bytes(compress, state, pad);

    /* SHA-256 consumes the first digest as eight big-endian words. */
    uint32_t block[16] = {0};
    memcpy(block, state, sizeof(state));
    block[8] = UINT32_C(0x80000000);
    block[15] = 256;
    memcpy(state, sha256d_initial_state, sizeof(state));
    compress(state, block);
    for (unsigned i = 0; i < 8; ++i)
        sha256d_store_be(out + 4 * i, state[i]);
}

void sha256d_hash_impl(int impl, const uint8_t *data, size_t len, uint8_t out[32])
{
    hash_data(compressor(available_impl(impl)), data, len, out);
}

void sha256d_hash(const uint8_t *data, size_t len, uint8_t out[32])
{
    hash_data(compressor(sha256d_best_impl()), data, len, out);
}

void sha256d_midstate_from_header(const uint8_t header[80], uint32_t midstate[8],
                                  uint8_t tail[16])
{
    memcpy(midstate, sha256d_initial_state, sizeof(sha256d_initial_state));
    compress_bytes(compressor(sha256d_best_impl()), midstate, header);
    memcpy(tail, header + 64, 16);
}

struct scan_work {
    struct sha256d_midstate_ctx ctx;
    const uint8_t *target;
    int impl;
    int crypto_variant;
    sha256d_compress_fn compress;
    const volatile int *abort_flag;
    bool multi;
    uint32_t *found_nonce;
    uint8_t *found_hash;
    sha256d_hit_t *hits;
    uint32_t max_hits;
    /* Isolate atomics on their own cache line from read-only hot scan context. */
    _Alignas(64) atomic_bool stop;
    atomic_uint_fast32_t hit_claim;
    atomic_uint_fast32_t hit_stored;
};

#if defined(__aarch64__)
#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define SHA256D_CRYPTO_VAR_FALLBACK SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP4
#else
#define SHA256D_CRYPTO_VAR_FALLBACK SHA256D_CRYPTO_VAR_3WAY_EARLY
#endif

static int get_autotuned_crypto_variant(void);

static const char *crypto_variant_id_name(int variant)
{
    switch (variant) {
    case SHA256D_CRYPTO_VAR_BASELINE: return "baseline";
    case SHA256D_CRYPTO_VAR_2WAY: return "2way";
    case SHA256D_CRYPTO_VAR_3WAY: return "3way";
    case SHA256D_CRYPTO_VAR_4WAY: return "4way";
    case SHA256D_CRYPTO_VAR_2WAY_EARLY: return "2way-early";
    case SHA256D_CRYPTO_VAR_3WAY_EARLY: return "3way-early";
    case SHA256D_CRYPTO_VAR_4WAY_EARLY: return "4way-early";
    case SHA256D_CRYPTO_VAR_3WAY_ASM: return "3way-asm";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_R55: return "3way-asm-r55";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S31: return "3way-asm-s31";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35: return "3way-asm-s35";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S36: return "3way-asm-s36";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S40: return "3way-asm-s40";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_V2: return "3way-asm-v2";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S31_V2: return "3way-asm-s31-v2";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V2: return "3way-asm-s35-v2";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V3: return "3way-asm-s35-v3";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_V4: return "3way-asm-v4";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S31_V4: return "3way-asm-s31-v4";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V3X: return "3way-asm-s35-v3x";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V4: return "3way-asm-s35-v4";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S31_R3: return "3way-asm-s31-r3";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S35_R3: return "3way-asm-s35-r3";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S36_R3: return "3way-asm-s36-r3";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S40_R3: return "3way-asm-s40-r3";
    case SHA256D_CRYPTO_VAR_3WAY_ASM_S44_R3: return "3way-asm-s44-r3";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S31_PP: return "4way-asm-s31-pp";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S35_PP: return "4way-asm-s35-pp";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP: return "4way-asm-s36-pp";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP: return "4way-asm-s40-pp";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP: return "4way-asm-s44-pp";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP2: return "4way-asm-s36-pp2";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP2: return "4way-asm-s40-pp2";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP2: return "4way-asm-s41-pp2";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP2: return "4way-asm-s42-pp2";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP2: return "4way-asm-s44-pp2";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP3: return "4way-asm-s36-pp3";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP3: return "4way-asm-s40-pp3";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP3: return "4way-asm-s41-pp3";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP3: return "4way-asm-s42-pp3";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S43_PP3: return "4way-asm-s43-pp3";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP4: return "4way-asm-s40-pp4";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP4: return "4way-asm-s41-pp4";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP4: return "4way-asm-s42-pp4";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S43_PP4: return "4way-asm-s43-pp4";
    case SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP4: return "4way-asm-s44-pp4";
    default: return crypto_variant_id_name(SHA256D_CRYPTO_VAR_FALLBACK);
    }
}

static int parse_explicit_crypto_variant(const char *env)
{
    if (env == NULL || env[0] == '\0' || strcmp(env, "auto") == 0 ||
        strcmp(env, "autotune") == 0 || strcmp(env, "default") == 0)
        return SHA256D_CRYPTO_VAR_DEFAULT;
    if (strcmp(env, "baseline") == 0 || strcmp(env, "legacy") == 0)
        return SHA256D_CRYPTO_VAR_BASELINE;
    if (strcmp(env, "2way") == 0)
        return SHA256D_CRYPTO_VAR_2WAY;
    if (strcmp(env, "3way") == 0)
        return SHA256D_CRYPTO_VAR_3WAY;
    if (strcmp(env, "4way") == 0)
        return SHA256D_CRYPTO_VAR_4WAY;
    if (strcmp(env, "2way-early") == 0)
        return SHA256D_CRYPTO_VAR_2WAY_EARLY;
    if (strcmp(env, "3way-early") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_EARLY;
    if (strcmp(env, "4way-early") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_EARLY;
    if (strcmp(env, "3way-asm") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM;
    if (strcmp(env, "3way-asm-r55") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_R55;
    if (strcmp(env, "3way-asm-s31") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S31;
    if (strcmp(env, "3way-asm-s35") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S35;
    if (strcmp(env, "3way-asm-s36") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S36;
    if (strcmp(env, "3way-asm-s40") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S40;
    if (strcmp(env, "3way-asm-v2") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_V2;
    if (strcmp(env, "3way-asm-s31-v2") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S31_V2;
    if (strcmp(env, "3way-asm-s35-v2") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V2;
    if (strcmp(env, "3way-asm-s35-v3") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V3;
    if (strcmp(env, "3way-asm-v4") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_V4;
    if (strcmp(env, "3way-asm-s31-v4") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S31_V4;
    if (strcmp(env, "3way-asm-s35-v3x") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V3X;
    if (strcmp(env, "3way-asm-s35-v4") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V4;
    if (strcmp(env, "3way-asm-s31-r3") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S31_R3;
    if (strcmp(env, "3way-asm-s35-r3") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S35_R3;
    if (strcmp(env, "3way-asm-s36-r3") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S36_R3;
    if (strcmp(env, "3way-asm-s40-r3") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S40_R3;
    if (strcmp(env, "3way-asm-s44-r3") == 0)
        return SHA256D_CRYPTO_VAR_3WAY_ASM_S44_R3;
    if (strcmp(env, "4way-asm-s31-pp") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S31_PP;
    if (strcmp(env, "4way-asm-s35-pp") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S35_PP;
    if (strcmp(env, "4way-asm-s36-pp") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP;
    if (strcmp(env, "4way-asm-s40-pp") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP;
    if (strcmp(env, "4way-asm-s44-pp") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP;
    if (strcmp(env, "4way-asm-s36-pp2") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP2;
    if (strcmp(env, "4way-asm-s40-pp2") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP2;
    if (strcmp(env, "4way-asm-s41-pp2") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP2;
    if (strcmp(env, "4way-asm-s42-pp2") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP2;
    if (strcmp(env, "4way-asm-s44-pp2") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP2;
    if (strcmp(env, "4way-asm-s36-pp3") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP3;
    if (strcmp(env, "4way-asm-s40-pp3") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP3;
    if (strcmp(env, "4way-asm-s41-pp3") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP3;
    if (strcmp(env, "4way-asm-s42-pp3") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP3;
    if (strcmp(env, "4way-asm-s43-pp3") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S43_PP3;
    if (strcmp(env, "4way-asm-s40-pp4") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP4;
    if (strcmp(env, "4way-asm-s41-pp4") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP4;
    if (strcmp(env, "4way-asm-s42-pp4") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP4;
    if (strcmp(env, "4way-asm-s43-pp4") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S43_PP4;
    if (strcmp(env, "4way-asm-s44-pp4") == 0)
        return SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP4;
    return SHA256D_CRYPTO_VAR_DEFAULT;
}

static int selected_crypto_variant(void)
{
    int explicit_var = parse_explicit_crypto_variant(getenv("SHA256D_CRYPTO_VARIANT"));
    if (explicit_var != SHA256D_CRYPTO_VAR_DEFAULT)
        return explicit_var;
    return get_autotuned_crypto_variant();
}
#endif

const char *sha256d_crypto_variant_name(void)
{
#if defined(__aarch64__)
    if (!sha256d_impl_available(SHA256D_IMPL_ARMV8_CRYPTO))
        return NULL;
    return crypto_variant_id_name(selected_crypto_variant());
#else
    return NULL;
#endif
}

static void init_scan(struct scan_work *work, const uint32_t midstate[8],
                      const uint8_t tail[16], const uint8_t target[32], int impl,
                      uint32_t *found_nonce, uint8_t found_hash[32])
{
    work->impl = available_impl(impl);
    init_midstate_ctx(&work->ctx, midstate, tail,
                      work->impl == SHA256D_IMPL_NEON ||
                          work->impl == SHA256D_IMPL_NEON_HYBRID);
    work->target = target;
#if defined(__aarch64__)
    work->crypto_variant = (work->impl == SHA256D_IMPL_ARMV8_CRYPTO)
                               ? selected_crypto_variant()
                               : SHA256D_CRYPTO_VAR_DEFAULT;
#else
    work->crypto_variant = SHA256D_CRYPTO_VAR_DEFAULT;
#endif
    work->compress = (work->impl == SHA256D_IMPL_NEON ||
                      work->impl == SHA256D_IMPL_NEON_HYBRID)
                         ? compress_scalar
                         : compressor(work->impl);
    atomic_init(&work->stop, false);
    work->abort_flag = NULL;
    work->multi = false;
    work->found_nonce = found_nonce;
    work->found_hash = found_hash;
    work->hits = NULL;
    work->max_hits = 0;
    atomic_init(&work->hit_claim, 0);
    atomic_init(&work->hit_stored, 0);
    *found_nonce = UINT32_MAX;
}

static void init_scan_multi(struct scan_work *work, const uint32_t midstate[8],
                            const uint8_t tail[16], const uint8_t target[32],
                            int impl, const volatile int *abort_flag,
                            sha256d_hit_t *hits, uint32_t max_hits)
{
    work->impl = available_impl(impl);
    init_midstate_ctx(&work->ctx, midstate, tail,
                      work->impl == SHA256D_IMPL_NEON ||
                          work->impl == SHA256D_IMPL_NEON_HYBRID);
    work->target = target;
#if defined(__aarch64__)
    work->crypto_variant = (work->impl == SHA256D_IMPL_ARMV8_CRYPTO)
                               ? selected_crypto_variant()
                               : SHA256D_CRYPTO_VAR_DEFAULT;
#else
    work->crypto_variant = SHA256D_CRYPTO_VAR_DEFAULT;
#endif
    work->compress = (work->impl == SHA256D_IMPL_NEON ||
                      work->impl == SHA256D_IMPL_NEON_HYBRID)
                         ? compress_scalar
                         : compressor(work->impl);
    atomic_init(&work->stop, false);
    work->abort_flag = abort_flag;
    work->multi = true;
    work->found_nonce = NULL;
    work->found_hash = NULL;
    work->hits = hits;
    work->max_hits = hits != NULL ? max_hits : 0;
    atomic_init(&work->hit_claim, 0);
    atomic_init(&work->hit_stored, 0);
}

static bool meets_target(const uint8_t hash[32], const uint8_t target[32])
{
    for (unsigned i = 0; i < 32; ++i) {
        if (hash[31 - i] != target[i])
            return hash[31 - i] < target[i];
    }
    return true;
}

static int on_scan_hit(void *user, uint32_t nonce, const uint8_t hash[32])
{
    struct scan_work *work = user;
    if (!work->multi) {
        bool expected = false;
        if (atomic_compare_exchange_strong_explicit(&work->stop, &expected, true,
                                                    memory_order_relaxed, memory_order_relaxed)) {
            /* Only the winner writes the outputs. The caller joins all workers. */
            *work->found_nonce = nonce;
            memcpy(work->found_hash, hash, 32);
        }
        return 1;
    }

    if (work->hits == NULL || work->max_hits == 0)
        return 0;

    uint32_t slot = (uint32_t)atomic_fetch_add_explicit(&work->hit_claim, 1,
                                                        memory_order_relaxed);
    if (slot < work->max_hits) {
        work->hits[slot].nonce = nonce;
        memcpy(work->hits[slot].hash, hash, 32);
        atomic_fetch_add_explicit(&work->hit_stored, 1, memory_order_release);
        if (slot + 1 >= work->max_hits) {
            atomic_store_explicit(&work->stop, true, memory_order_relaxed);
            return 1;
        }
        return 0;
    }

    atomic_store_explicit(&work->stop, true, memory_order_relaxed);
    return 1;
}

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static uint64_t scan_scalar_range(struct scan_work *work, uint32_t nonce,
                                  uint32_t count, uint32_t stride,
                                  uint32_t target_top)
{
    uint64_t done = 0;
    const struct sha256d_midstate_ctx *ctx = &work->ctx;
    const uint32_t *kp = sha256d_round_constants;
#if defined(__GNUC__)
    __asm__("" : "+r"(kp));
#endif
    while (done < count && !sha256d_should_stop(&work->stop, work->abort_flag)) {
        uint8_t hash[32];
        uint32_t w3 = sha256d_swap_word(nonce);
        ++done;
        if (SHA256D_UNLIKELY(eval_nonce_scalar_check(ctx, kp, w3, target_top, hash)) &&
            meets_target(hash, work->target) &&
            on_scan_hit(work, nonce, hash))
            break;
        nonce += stride;
    }
    return done;
}

static uint64_t scan_range(struct scan_work *work, uint32_t nonce,
                           uint32_t count, uint32_t stride)
{
#if defined(__aarch64__)
    uint32_t second[16] = {0};
    second[8] = UINT32_C(0x80000000);
    second[15] = 256;
#endif
    uint64_t done = 0;
    const uint32_t target_top = sha256d_load_be(work->target);

#if defined(__aarch64__)
    if ((work->impl == SHA256D_IMPL_NEON || work->impl == SHA256D_IMPL_NEON_HYBRID) &&
        count >= SHA256D_LANES &&
        !sha256d_should_stop(&work->stop, work->abort_flag)) {
        int stopped_on_hit = 0;
        uint64_t scanned = (work->impl == SHA256D_IMPL_NEON_HYBRID)
                               ? sha256d_scan_neon_hybrid(&work->ctx, nonce, count, stride,
                                                          work->target, &work->stop,
                                                          work->abort_flag, on_scan_hit,
                                                          work, &stopped_on_hit)
                               : sha256d_scan_neon(&work->ctx, nonce, count, stride,
                                                   work->target, &work->stop,
                                                   work->abort_flag, on_scan_hit,
                                                   work, &stopped_on_hit);
        done += scanned;
        if (stopped_on_hit)
            return done;
        nonce += (uint32_t)scanned * stride;
    }

    if (work->impl == SHA256D_IMPL_ARMV8_CRYPTO) {
        if (work->crypto_variant != SHA256D_CRYPTO_VAR_BASELINE) {
            return sha256d_scan_crypto(&work->ctx, nonce, count, stride,
                                       work->target, &work->stop,
                                       work->abort_flag, on_scan_hit,
                                       work, work->crypto_variant);
        }
        while (done < count && !sha256d_should_stop(&work->stop, work->abort_flag)) {
            if (count - done >= 2) {
                uint8_t hashes[2][32];
                unsigned candidates = sha256d_nonces2_crypto(&work->ctx, nonce, stride,
                                                               target_top, hashes);
                if ((candidates & 1) && meets_target(hashes[0], work->target) &&
                    on_scan_hit(work, nonce, hashes[0]))
                    return done + 1;
                if ((candidates & 2) && meets_target(hashes[1], work->target) &&
                    on_scan_hit(work, nonce + stride, hashes[1]))
                    return done + 2;
                done += 2;
                nonce += 2 * stride;
                continue;
            }
            uint8_t hash[32];
            uint32_t state[8];
            uint32_t w3 = sha256d_swap_word(nonce);
            sha256d_compress_midstate_crypto(&work->ctx, w3, second);
            memcpy(state, sha256d_initial_state, sizeof(state));
            work->compress(state, second);
            for (unsigned i = 0; i < 8; ++i)
                sha256d_store_be(hash + 4 * i, state[i]);
            ++done;
            if (meets_target(hash, work->target) &&
                on_scan_hit(work, nonce, hash))
                break;
            nonce += stride;
        }
        return done;
    }
#endif

    if (done < count && !sha256d_should_stop(&work->stop, work->abort_flag))
        done += scan_scalar_range(work, nonce, (uint32_t)(count - done), stride, target_top);
    return done;
}

uint64_t sha256d_scan(const uint32_t midstate[8], const uint8_t tail[16],
                      uint32_t nonce_start, uint32_t count, uint32_t stride,
                      const uint8_t target_be[32], int impl, uint32_t *found_nonce,
                      uint8_t found_hash[32])
{
    struct scan_work work;
    init_scan(&work, midstate, tail, target_be, impl, found_nonce, found_hash);
    return scan_range(&work, nonce_start, count, stride);
}

struct scan_thread {
    _Alignas(64) struct scan_work *work;
    uint32_t start, count, stride;
    uint64_t done;
#if defined(_WIN32)
    HANDLE id;
#else
    pthread_t id;
#endif
#if defined(__linux__)
    int cpu;
#endif
};

#if defined(__linux__)
static long online_cpu_count(void)
{
    long ncpus = sysconf(_SC_NPROCESSORS_ONLN);
    return ncpus > 0 ? ncpus : 0;
}

static void pin_current_thread(int cpu)
{
    if (cpu < 0 || cpu >= CPU_SETSIZE)
        return;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    (void)sched_setaffinity(0, sizeof(set), &set);
}
#endif

#if defined(__aarch64__)
#if defined(__linux__)
static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static bool selftest_crypto_variant(int variant)
{
    /* Bitcoin genesis block header (80 bytes) and raw SHA-256d digest. */
    static const uint8_t genesis_header[80] = {
        0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2, 0x7a, 0xc7, 0x2c, 0x3e,
        0x67, 0x76, 0x8f, 0x61, 0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32,
        0x3a, 0x9f, 0xb8, 0xaa, 0x4b, 0x1e, 0x5e, 0x4a,
        0x29, 0xab, 0x5f, 0x49, 0xff, 0xff, 0x00, 0x1d, 0x1d, 0xac, 0x2b, 0x7c,
    };
    static const uint8_t genesis_digest[32] = {
        0x6f, 0xe2, 0x8c, 0x0a, 0xb6, 0xf1, 0xb3, 0x72,
        0xc1, 0xa6, 0xa2, 0x46, 0xae, 0x63, 0xf7, 0x4f,
        0x93, 0x1e, 0x83, 0x65, 0xe1, 0x5a, 0x08, 0x9c,
        0x68, 0xd6, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    const uint32_t genesis_nonce = UINT32_C(2083236893);

    uint32_t midstate[8];
    memcpy(midstate, sha256d_initial_state, sizeof(midstate));
    compress_bytes(compress_scalar, midstate, genesis_header);

    uint8_t target[32];
    for (unsigned i = 0; i < 32; ++i)
        target[i] = genesis_digest[31 - i];

    struct scan_work work;
    uint32_t found_nonce = UINT32_MAX;
    uint8_t found_hash[32];

    work.impl = SHA256D_IMPL_ARMV8_CRYPTO;
    init_midstate_ctx(&work.ctx, midstate, genesis_header + 64, false);
    work.target = target;
    work.crypto_variant = variant;
    work.compress = sha256d_compress_crypto;
    work.abort_flag = NULL;
    work.multi = false;
    work.found_nonce = &found_nonce;
    work.found_hash = found_hash;
    work.hits = NULL;
    work.max_hits = 0;
    atomic_init(&work.hit_claim, 0);
    atomic_init(&work.hit_stored, 0);

    /* 1. Multi-group exact genesis hit (stride 1). */
    atomic_init(&work.stop, false);
    found_nonce = UINT32_MAX;
    memset(found_hash, 0, sizeof(found_hash));
    uint64_t done = scan_range(&work, genesis_nonce - 5, 12, 1);
    if (done == 0 || done > 12 || found_nonce != genesis_nonce ||
        memcmp(found_hash, genesis_digest, 32) != 0)
        return false;

    /* 2. Top-word false positive rejection (1 ULP below genesis target). */
    --target[31];
    atomic_init(&work.stop, false);
    found_nonce = UINT32_MAX;
    memset(found_hash, 0xa5, sizeof(found_hash));
    done = scan_range(&work, genesis_nonce - 5, 12, 1);
    ++target[31];
    if (done != 12 || found_nonce != UINT32_MAX || found_hash[0] != 0xa5)
        return false;

    /* 3. Non-unit stride exact hit with odd tail (stride 3, count 5). */
    atomic_init(&work.stop, false);
    found_nonce = UINT32_MAX;
    memset(found_hash, 0, sizeof(found_hash));
    done = scan_range(&work, genesis_nonce - 6, 5, 3);
    if (done == 0 || done > 5 || found_nonce != genesis_nonce ||
        memcmp(found_hash, genesis_digest, 32) != 0)
        return false;

    return true;
}

static uint64_t bench_crypto_variant_ns(int variant, const uint32_t midstate[8],
                                        const uint8_t tail[16], uint32_t count)
{
    static const uint8_t zero_target[32] = {0};
    struct scan_work work;
    uint32_t found_nonce = UINT32_MAX;
    uint8_t found_hash[32];

    work.impl = SHA256D_IMPL_ARMV8_CRYPTO;
    init_midstate_ctx(&work.ctx, midstate, tail, false);
    work.target = zero_target;
    work.crypto_variant = variant;
    work.compress = sha256d_compress_crypto;
    atomic_init(&work.stop, false);
    work.abort_flag = NULL;
    work.multi = false;
    work.found_nonce = &found_nonce;
    work.found_hash = found_hash;
    work.hits = NULL;
    work.max_hits = 0;
    atomic_init(&work.hit_claim, 0);
    atomic_init(&work.hit_stored, 0);

    uint64_t t0 = monotonic_ns();
    uint64_t done = scan_range(&work, 0, count, 1);
    uint64_t t1 = monotonic_ns();
    if (done != count || found_nonce != UINT32_MAX || t0 == 0 || t1 <= t0)
        return 0;
    return t1 - t0;
}

static pthread_once_t g_crypto_autotune_once = PTHREAD_ONCE_INIT;
static int g_crypto_autotune_var = SHA256D_CRYPTO_VAR_FALLBACK;

static void run_crypto_autotune_once(void)
{
    if (!sha256d_impl_available(SHA256D_IMPL_ARMV8_CRYPTO))
        return;

    static const int candidates[] = {
#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        SHA256D_CRYPTO_VAR_3WAY_ASM,
        SHA256D_CRYPTO_VAR_3WAY_ASM_R55,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S31,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S35,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S36,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S40,
        SHA256D_CRYPTO_VAR_3WAY_ASM_V2,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S31_V2,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V2,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V3,
        SHA256D_CRYPTO_VAR_3WAY_ASM_V4,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S31_V4,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V3X,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S35_V4,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S31_R3,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S35_R3,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S36_R3,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S40_R3,
        SHA256D_CRYPTO_VAR_3WAY_ASM_S44_R3,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S31_PP,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S35_PP,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP2,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP2,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP2,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP2,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP2,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S36_PP3,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP3,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP3,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP3,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S43_PP3,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S40_PP4,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S41_PP4,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S42_PP4,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S43_PP4,
        SHA256D_CRYPTO_VAR_4WAY_ASM_S44_PP4,
#endif
        SHA256D_CRYPTO_VAR_2WAY_EARLY,
        SHA256D_CRYPTO_VAR_3WAY_EARLY,
        SHA256D_CRYPTO_VAR_4WAY_EARLY,
    };
    const size_t ncand = sizeof(candidates) / sizeof(*candidates);
    bool valid[sizeof(candidates) / sizeof(*candidates)];
    uint64_t best_ns[sizeof(candidates) / sizeof(*candidates)];
    int first_valid = -1;
    int fallback_idx = -1;

    for (size_t i = 0; i < ncand; ++i) {
        valid[i] = selftest_crypto_variant(candidates[i]);
        best_ns[i] = UINT64_MAX;
        if (valid[i]) {
            if (first_valid < 0)
                first_valid = (int)i;
            if (candidates[i] == SHA256D_CRYPTO_VAR_FALLBACK)
                fallback_idx = (int)i;
        }
    }

    if (first_valid < 0) {
        g_crypto_autotune_var = selftest_crypto_variant(SHA256D_CRYPTO_VAR_BASELINE)
                                    ? SHA256D_CRYPTO_VAR_BASELINE
                                    : SHA256D_CRYPTO_VAR_FALLBACK;
        return;
    }

    /* Pin briefly to CPU 0 during microbenchmarking to prevent core migration noise. */
    cpu_set_t saved_mask;
    int restore_mask = online_cpu_count() > 0 &&
                       sched_getaffinity(0, sizeof(saved_mask), &saved_mask) == 0;
    if (restore_mask)
        pin_current_thread(0);

    uint8_t header[80] = {1};
    uint32_t midstate[8];
    memcpy(midstate, sha256d_initial_state, sizeof(midstate));
    compress_bytes(compress_scalar, midstate, header);
    const uint8_t *tail = header + 64;

    /* Warm up CPU clock governor and calibrate 2-stage tournament (~160 ms total). */
    uint32_t cal_nonces = 16384;
    uint64_t cal_ns = bench_crypto_variant_ns(candidates[first_valid], midstate, tail, cal_nonces);
    while (cal_ns > 0 && cal_ns < UINT64_C(2000000) && cal_nonces < 131072) {
        cal_nonces *= 2;
        cal_ns = bench_crypto_variant_ns(candidates[first_valid], midstate, tail, cal_nonces);
    }

    int winner = (fallback_idx >= 0) ? candidates[fallback_idx] : candidates[first_valid];
    if (cal_ns > 0) {
        /* Stage 1: screen all candidates (~2.5 ms/pass, forward + reverse, best-of-2). */
        uint64_t s1_scaled = ((uint64_t)cal_nonces * UINT64_C(2500000)) / cal_ns;
        if (s1_scaled < 4092)
            s1_scaled = 4092;
        if (s1_scaled > 131064)
            s1_scaled = 131064;
        uint32_t s1_nonces = (uint32_t)((s1_scaled / 12) * 12);
        if (s1_nonces < 4092)
            s1_nonces = 4092;

        for (size_t i = 0; i < ncand; ++i) {
            if (!valid[i])
                continue;
            uint64_t dt = bench_crypto_variant_ns(candidates[i], midstate, tail, s1_nonces);
            if (dt > 0 && dt < best_ns[i])
                best_ns[i] = dt;
        }
        for (size_t rev = ncand; rev > 0; --rev) {
            size_t i = rev - 1;
            if (!valid[i])
                continue;
            uint64_t dt = bench_crypto_variant_ns(candidates[i], midstate, tail, s1_nonces);
            if (dt > 0 && dt < best_ns[i])
                best_ns[i] = dt;
        }

        /* Select up to 4 fastest Stage 1 finalists for a longer runoff. */
        size_t finalists[4];
        uint64_t s2_best_ns[4];
        size_t nfin = 0;
        bool picked[sizeof(candidates) / sizeof(*candidates)];
        memset(picked, 0, sizeof(picked));
        while (nfin < 4) {
            size_t best_idx = ncand;
            uint64_t min_dt = UINT64_MAX;
            for (size_t i = 0; i < ncand; ++i) {
                if (valid[i] && !picked[i] && best_ns[i] < min_dt) {
                    min_dt = best_ns[i];
                    best_idx = i;
                }
            }
            if (best_idx >= ncand)
                break;
            picked[best_idx] = true;
            finalists[nfin] = best_idx;
            s2_best_ns[nfin] = UINT64_MAX;
            ++nfin;
        }

        /* Stage 2: longer runoff among top finalists (~6 ms/pass, fwd + rev + fwd, best-of-3). */
        uint64_t s2_scaled = ((uint64_t)cal_nonces * UINT64_C(6000000)) / cal_ns;
        if (s2_scaled < 12288)
            s2_scaled = 12288;
        if (s2_scaled > 262140)
            s2_scaled = 262140;
        uint32_t s2_nonces = (uint32_t)((s2_scaled / 12) * 12);
        if (s2_nonces < 12288)
            s2_nonces = 12288;

        for (unsigned pass = 0; pass < 3; ++pass) {
            for (size_t step = 0; step < nfin; ++step) {
                size_t f = (pass & 1u) ? (nfin - 1 - step) : step;
                uint64_t dt = bench_crypto_variant_ns(candidates[finalists[f]], midstate, tail, s2_nonces);
                if (dt > 0 && dt < s2_best_ns[f])
                    s2_best_ns[f] = dt;
            }
        }

        uint64_t min_ns = UINT64_MAX;
        for (size_t f = 0; f < nfin; ++f) {
            if (s2_best_ns[f] < min_ns) {
                min_ns = s2_best_ns[f];
                winner = candidates[finalists[f]];
            }
        }
        if (min_ns == UINT64_MAX && nfin > 0)
            winner = candidates[finalists[0]];

        const char *verbose = getenv("SHA256D_AUTOTUNE_VERBOSE");
        if (verbose != NULL && verbose[0] != '\0' && strcmp(verbose, "0") != 0) {
            fprintf(stderr, "sha256d autotune stage 1 (%u nonces/pass, best-of-2):\n", s1_nonces);
            for (size_t i = 0; i < ncand; ++i) {
                if (!valid[i]) {
                    fprintf(stderr, "  %-17s FAILED self-test\n",
                            crypto_variant_id_name(candidates[i]));
                } else if (best_ns[i] < UINT64_MAX) {
                    uint64_t khps = ((uint64_t)s1_nonces * UINT64_C(1000000)) / best_ns[i];
                    fprintf(stderr, "  %-17s %u.%03u MH/s%s\n",
                            crypto_variant_id_name(candidates[i]),
                            (unsigned)(khps / 1000), (unsigned)(khps % 1000),
                            picked[i] ? "  [finalist]" : "");
                }
            }
            if (nfin > 0) {
                fprintf(stderr, "sha256d autotune stage 2 runoff (%u nonces/pass, best-of-3):\n", s2_nonces);
                for (size_t f = 0; f < nfin; ++f) {
                    size_t i = finalists[f];
                    if (s2_best_ns[f] < UINT64_MAX) {
                        uint64_t khps = ((uint64_t)s2_nonces * UINT64_C(1000000)) / s2_best_ns[f];
                        fprintf(stderr, "  %-17s %u.%03u MH/s%s\n",
                                crypto_variant_id_name(candidates[i]),
                                (unsigned)(khps / 1000), (unsigned)(khps % 1000),
                                candidates[i] == winner ? "  <-- selected" : "");
                    }
                }
            }
        }
    }

    if (restore_mask)
        (void)sched_setaffinity(0, sizeof(saved_mask), &saved_mask);

    g_crypto_autotune_var = winner;
}

static int get_autotuned_crypto_variant(void)
{
    pthread_once(&g_crypto_autotune_once, run_crypto_autotune_once);
    return g_crypto_autotune_var;
}
#else
static int get_autotuned_crypto_variant(void)
{
    return SHA256D_CRYPTO_VAR_FALLBACK;
}
#endif
#endif

#if defined(_WIN32)
static unsigned __stdcall scan_worker_win(void *arg)
{
    struct scan_thread *thread = arg;
    thread->done = scan_range(thread->work, thread->start, thread->count, thread->stride);
    return 0;
}
#else
static void *scan_worker(void *arg)
{
    struct scan_thread *thread = arg;
#if defined(__linux__)
    pin_current_thread(thread->cpu);
#endif
    thread->done = scan_range(thread->work, thread->start, thread->count, thread->stride);
    return NULL;
}
#endif

static uint64_t run_scan_threaded(struct scan_work *work, uint32_t nonce_start,
                                  uint32_t count, int nthreads)
{
    if (count == 0 || sha256d_should_stop(&work->stop, work->abort_flag))
        return 0;

    uint32_t workers = nthreads > 0 ? (uint32_t)nthreads : 4;
    if (workers > count)
        workers = count;
    if (workers <= 1)
        return scan_range(work, nonce_start, count, 1);

    struct scan_thread stack_threads[8];
    struct scan_thread *threads = stack_threads;
    bool heap_threads = false;
    if (workers > (uint32_t)(sizeof(stack_threads) / sizeof(*stack_threads))) {
        threads = calloc(workers, sizeof(*threads));
        if (threads == NULL)
            return scan_range(work, nonce_start, count, 1);
        heap_threads = true;
    } else {
        memset(stack_threads, 0, workers * sizeof(*stack_threads));
    }

#if defined(__linux__)
    long ncpus = online_cpu_count();
#endif
    for (uint32_t t = 0; t < workers; ++t) {
        threads[t].work = work;
        threads[t].start = nonce_start + t;
        threads[t].count = count / workers + (t < count % workers);
        threads[t].stride = workers;
#if defined(__linux__)
        threads[t].cpu = ncpus > 0 ? (int)(t % (uint32_t)ncpus) : -1;
#endif
    }

    uint32_t launched = 1;
#if defined(_WIN32)
    while (launched < workers) {
        uintptr_t handle = _beginthreadex(NULL, 0, scan_worker_win, &threads[launched], 0, NULL);
        if (handle == 0)
            break;
        threads[launched].id = (HANDLE)handle;
        ++launched;
    }

    threads[0].done = scan_range(threads[0].work, threads[0].start,
                                 threads[0].count, threads[0].stride);
    for (uint32_t t = launched; t < workers; ++t)
        threads[t].done = scan_range(threads[t].work, threads[t].start,
                                     threads[t].count, threads[t].stride);
    for (uint32_t t = 1; t < launched; ++t) {
        WaitForSingleObject(threads[t].id, INFINITE);
        CloseHandle(threads[t].id);
    }
#else
    while (launched < workers &&
           pthread_create(&threads[launched].id, NULL, scan_worker, &threads[launched]) == 0)
        ++launched;

#if defined(__linux__)
    cpu_set_t saved_mask;
    int restore_mask = threads[0].cpu >= 0 &&
                       sched_getaffinity(0, sizeof(saved_mask), &saved_mask) == 0;
    if (restore_mask)
        pin_current_thread(threads[0].cpu);
#endif
    threads[0].done = scan_range(threads[0].work, threads[0].start,
                                 threads[0].count, threads[0].stride);
    for (uint32_t t = launched; t < workers; ++t)
        threads[t].done = scan_range(threads[t].work, threads[t].start,
                                     threads[t].count, threads[t].stride);
#if defined(__linux__)
    if (restore_mask)
        (void)sched_setaffinity(0, sizeof(saved_mask), &saved_mask);
#endif
    for (uint32_t t = 1; t < launched; ++t)
        pthread_join(threads[t].id, NULL);
#endif

    uint64_t done = 0;
    for (uint32_t t = 0; t < workers; ++t)
        done += threads[t].done;
    if (heap_threads)
        free(threads);
    return done;
}

uint64_t sha256d_scan_threaded(const uint32_t midstate[8], const uint8_t tail[16],
                               uint32_t nonce_start, uint32_t count,
                               const uint8_t target_be[32], int impl, int nthreads,
                               uint32_t *found_nonce, uint8_t found_hash[32])
{
    struct scan_work work;
    init_scan(&work, midstate, tail, target_be, impl, found_nonce, found_hash);
    return run_scan_threaded(&work, nonce_start, count, nthreads);
}

static void sort_hits_from(sha256d_hit_t *hits, uint32_t count, uint32_t nonce_start)
{
    for (uint32_t i = 1; i < count; ++i) {
        sha256d_hit_t key = hits[i];
        uint32_t key_off = key.nonce - nonce_start;
        uint32_t j = i;
        while (j > 0 && (hits[j - 1].nonce - nonce_start) > key_off) {
            hits[j] = hits[j - 1];
            --j;
        }
        hits[j] = key;
    }
}

uint64_t sha256d_scan_threaded_multi(const uint32_t midstate[8], const uint8_t tail[16],
                                     uint32_t nonce_start, uint32_t count,
                                     const uint8_t target_be[32], int impl, int nthreads,
                                     const volatile int *abort_flag,
                                     sha256d_hit_t *hits, uint32_t max_hits,
                                     uint32_t *hit_count)
{
    if (hit_count != NULL)
        *hit_count = 0;
    if (count == 0 || (abort_flag != NULL && *abort_flag != 0))
        return 0;

    struct scan_work work;
    init_scan_multi(&work, midstate, tail, target_be, impl, abort_flag, hits, max_hits);
    uint64_t done = run_scan_threaded(&work, nonce_start, count, nthreads);

    uint32_t stored = (uint32_t)atomic_load_explicit(&work.hit_stored, memory_order_acquire);
    if (stored > work.max_hits)
        stored = work.max_hits;
    if (stored > 1 && hits != NULL)
        sort_hits_from(hits, stored, nonce_start);
    if (hit_count != NULL)
        *hit_count = stored;
    return done;
}
