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
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <sched.h>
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
                              const uint8_t tail[16])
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

    /* W[4] = 0x80000000, W[5..14] = 0, W[15] = 640. */
    ctx->w16 = w[0] + sha256d_sigma0(w[1]);
    ctx->w17 = w[1] + sha256d_sigma0(w[2]) + sha256d_sigma1(640);
    ctx->w18_base = w[2] + sha256d_sigma1(ctx->w16);
    ctx->w19_base = sha256d_sigma0(UINT32_C(0x80000000)) + sha256d_sigma1(ctx->w17);
}

static void compress_midstate_scalar(const struct sha256d_midstate_ctx *ctx,
                                     uint32_t w3, uint32_t out[8])
{
    uint32_t w[64];
    w[3] = w3;
    w[4] = UINT32_C(0x80000000);
    w[5] = 0; w[6] = 0; w[7] = 0; w[8] = 0; w[9] = 0;
    w[10] = 0; w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0;
    w[15] = 640;
    w[16] = ctx->w16;
    w[17] = ctx->w17;
    w[18] = ctx->w18_base + sha256d_sigma0(w3);
    w[19] = w3 + ctx->w19_base;
    w[20] = UINT32_C(0x80000000) + sha256d_sigma1(w[18]);
    w[21] = sha256d_sigma1(w[19]);
    w[22] = 640 + sha256d_sigma1(w[20]);
    w[23] = w[16] + sha256d_sigma1(w[21]);
    w[24] = w[17] + sha256d_sigma1(w[22]);
    w[25] = w[18] + sha256d_sigma1(w[23]);
    w[26] = w[19] + sha256d_sigma1(w[24]);
    w[27] = w[20] + sha256d_sigma1(w[25]);
    w[28] = w[21] + sha256d_sigma1(w[26]);
    w[29] = w[22] + sha256d_sigma1(w[27]);
    for (unsigned i = 30; i < 64; ++i)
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

    out[0] = ctx->midstate[0] + a;
    out[1] = ctx->midstate[1] + b;
    out[2] = ctx->midstate[2] + c;
    out[3] = ctx->midstate[3] + d;
    out[4] = ctx->midstate[4] + e;
    out[5] = ctx->midstate[5] + f;
    out[6] = ctx->midstate[6] + g;
    out[7] = ctx->midstate[7] + h;
}

int sha256d_best_impl(void)
{
#if defined(__linux__) && defined(__aarch64__)
    unsigned long hwcap = getauxval(AT_HWCAP);
    if (hwcap & HWCAP_SHA2)
        return SHA256D_IMPL_ARMV8_CRYPTO;
    if (hwcap & HWCAP_ASIMD)
        return SHA256D_IMPL_NEON;
#endif
    return SHA256D_IMPL_SCALAR;
}

const char *sha256d_impl_name(int impl)
{
    switch (impl) {
    case SHA256D_IMPL_SCALAR: return "scalar";
    case SHA256D_IMPL_NEON: return "NEON";
    case SHA256D_IMPL_ARMV8_CRYPTO: return "crypto";
    default: return "unknown";
    }
}

static int available_impl(int impl)
{
#if defined(__linux__) && defined(__aarch64__)
    if (impl == SHA256D_IMPL_NEON && (getauxval(AT_HWCAP) & HWCAP_ASIMD))
        return impl;
    if (impl == SHA256D_IMPL_ARMV8_CRYPTO && (getauxval(AT_HWCAP) & HWCAP_SHA2))
        return impl;
#else
    (void)impl;
#endif
    return SHA256D_IMPL_SCALAR;
}

static sha256d_compress_fn compressor(int impl)
{
#if defined(__aarch64__)
    if (impl == SHA256D_IMPL_NEON)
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
    sha256d_compress_fn compress;
    atomic_bool found;
    uint32_t *found_nonce;
    uint8_t *found_hash;
};

static void init_scan(struct scan_work *work, const uint32_t midstate[8],
                      const uint8_t tail[16], const uint8_t target[32], int impl,
                      uint32_t *found_nonce, uint8_t found_hash[32])
{
    init_midstate_ctx(&work->ctx, midstate, tail);
    work->target = target;
    work->impl = available_impl(impl);
    work->compress = work->impl == SHA256D_IMPL_NEON ? compress_scalar : compressor(work->impl);
    atomic_init(&work->found, false);
    work->found_nonce = found_nonce;
    work->found_hash = found_hash;
    *found_nonce = UINT32_MAX;
}

static bool meets_target(const uint8_t hash[32], const uint8_t target[32])
{
    for (unsigned i = 0; i < 32; ++i) {
        if (hash[31 - i] != target[i])
            return hash[31 - i] < target[i];
    }
    return true;
}

static void record_hit(struct scan_work *work, uint32_t nonce, const uint8_t hash[32])
{
    bool expected = false;
    if (atomic_compare_exchange_strong_explicit(&work->found, &expected, true,
                                                memory_order_relaxed, memory_order_relaxed)) {
        /* Only the winner writes the outputs. The caller joins all workers. */
        *work->found_nonce = nonce;
        memcpy(work->found_hash, hash, 32);
    }
}

static uint64_t scan_range(struct scan_work *work, uint32_t nonce,
                           uint32_t count, uint32_t stride)
{
    uint32_t second[16] = {0};
    uint64_t done = 0;

    second[8] = UINT32_C(0x80000000);
    second[15] = 256;

    while (done < count && !atomic_load_explicit(&work->found, memory_order_relaxed)) {
#if defined(__aarch64__)
        if (work->impl == SHA256D_IMPL_ARMV8_CRYPTO && count - done >= 2) {
            uint8_t hashes[2][32];
            sha256d_nonces2_crypto(&work->ctx, nonce, stride, hashes);
            if (meets_target(hashes[0], work->target)) {
                record_hit(work, nonce, hashes[0]);
                return done + 1;
            }
            if (meets_target(hashes[1], work->target)) {
                record_hit(work, nonce + stride, hashes[1]);
                return done + 2;
            }
            done += 2;
            nonce += 2 * stride;
            continue;
        }
        if (work->impl == SHA256D_IMPL_NEON && count - done >= SHA256D_LANES) {
            uint8_t hashes[SHA256D_LANES][32];
            sha256d_nonces_neon(&work->ctx, nonce, stride, hashes);
            done += SHA256D_LANES;
            for (unsigned lane = 0; lane < SHA256D_LANES; ++lane) {
                if (meets_target(hashes[lane], work->target)) {
                    record_hit(work, nonce + lane * stride, hashes[lane]);
                    return done;
                }
            }
            nonce += SHA256D_LANES * stride;
            continue;
        }
#endif
        uint32_t state[8];
        uint8_t hash[32];
        uint32_t w3 = sha256d_swap_word(nonce);
#if defined(__aarch64__)
        if (work->impl == SHA256D_IMPL_ARMV8_CRYPTO)
            sha256d_compress_midstate_crypto(&work->ctx, w3, second);
        else
#endif
            compress_midstate_scalar(&work->ctx, w3, second);
        memcpy(state, sha256d_initial_state, sizeof(state));
        work->compress(state, second);
        for (unsigned i = 0; i < 8; ++i)
            sha256d_store_be(hash + 4 * i, state[i]);

        ++done;
        if (meets_target(hash, work->target)) {
            record_hit(work, nonce, hash);
            break;
        }
        nonce += stride;
    }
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
    struct scan_work *work;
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

uint64_t sha256d_scan_threaded(const uint32_t midstate[8], const uint8_t tail[16],
                               uint32_t nonce_start, uint32_t count,
                               const uint8_t target_be[32], int impl, int nthreads,
                               uint32_t *found_nonce, uint8_t found_hash[32])
{
    struct scan_work work;
    init_scan(&work, midstate, tail, target_be, impl, found_nonce, found_hash);

    uint32_t workers = nthreads > 0 ? (uint32_t)nthreads : 4;
    if (workers > count)
        workers = count;
    if (workers <= 1)
        return scan_range(&work, nonce_start, count, 1);

    struct scan_thread *threads = calloc(workers, sizeof(*threads));
    if (threads == NULL)
        return scan_range(&work, nonce_start, count, 1);

#if defined(__linux__)
    long ncpus = online_cpu_count();
#endif
    for (uint32_t t = 0; t < workers; ++t) {
        threads[t].work = &work;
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
    free(threads);
    return done;
}
