/* SHA-256d (SHA-256(SHA-256(data))) for the Lottery Pi miner.
 * Public ABI — keep this file's declarations stable; Python loads libsha256d
 * through ctypes. Implementations: scalar (reference), multi-way NEON
 * (default runtime path on Raspberry Pi 4 / BCM2711 Cortex-A72, which lacks
 * ARMv8 SHA2 extensions), and optional ARMv8 Crypto for chips with SHA2
 * support such as Raspberry Pi 5 / Cortex-A76.
 */
#ifndef LOTTERYPI_SHA256D_H
#define LOTTERYPI_SHA256D_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    SHA256D_IMPL_SCALAR = 0,
    SHA256D_IMPL_NEON = 1,
    SHA256D_IMPL_ARMV8_CRYPTO = 2,
    SHA256D_IMPL_NEON_HYBRID = 3
};

/* Best available implementation at runtime (crypto, else NEON, else scalar). */
int sha256d_best_impl(void);
int sha256d_impl_available(int impl);
const char *sha256d_impl_name(int impl);
/* Active ARMv8 SHA2 crypto variant name (runs one-time calibrated auto-tune
 * when SHA256D_CRYPTO_VARIANT is unset/auto), or NULL if SHA2 is unavailable. */
const char *sha256d_crypto_variant_name(void);

/* General-purpose SHA-256d. sha256d_hash uses the best impl. */
void sha256d_hash(const uint8_t *data, size_t len, uint8_t out[32]);
void sha256d_hash_impl(int impl, const uint8_t *data, size_t len, uint8_t out[32]);

/*
 * Midstate of an 80-byte Bitcoin block header: SHA-256 state after the first
 * 64-byte chunk. tail[16] is header[64..79] (last 4 bytes of merkle, ntime,
 * nbits, nonce) in header byte order (little-endian fields).
 */
void sha256d_midstate_from_header(const uint8_t header[80],
                                  uint32_t midstate[8],
                                  uint8_t tail[16]);

/*
 * Scan nonces [nonce_start, nonce_start + count * stride) stepping by stride.
 * Completes SHA-256d from midstate+tail, comparing the digest against
 * target_be (32-byte big-endian target, same layout as Python
 * int.to_bytes(32, "big")). A hash meets the target when, walking i from
 * 0 to 31, hash[31-i] is less than target_be[i] at the first differing byte
 * (equal bytes continue). Returns the number of hashes performed. On a hit,
 * stops, writes the nonce and the raw 32-byte digest (SHA-256d byte order,
 * not display-reversed), and returns including that hash. If no hit,
 * *found_nonce is 0xFFFFFFFF.
 */
uint64_t sha256d_scan(const uint32_t midstate[8],
                      const uint8_t tail[16],
                      uint32_t nonce_start,
                      uint32_t count,
                      uint32_t stride,
                      const uint8_t target_be[32],
                      int impl,
                      uint32_t *found_nonce,
                      uint8_t found_hash[32]);

/*
 * Same scan across nthreads cores (use 4 on a Pi 4). Thread t starts at
 * nonce_start + t and strides by nthreads. Stops early if any thread hits.
 * count is the total number of nonces to try, split across threads.
 */
uint64_t sha256d_scan_threaded(const uint32_t midstate[8],
                               const uint8_t tail[16],
                               uint32_t nonce_start,
                               uint32_t count,
                               const uint8_t target_be[32],
                               int impl,
                               int nthreads,
                               uint32_t *found_nonce,
                               uint8_t found_hash[32]);

typedef struct sha256d_hit {
    uint32_t nonce;
    uint8_t hash[32];
} sha256d_hit_t;

/*
 * Multi-hit, abortable threaded scan across nthreads cores.
 * Scans [nonce_start, nonce_start + count) across nthreads threads.
 * Records every qualifying hit into hits[0..max_hits-1] sorted by
 * (nonce - nonce_start) and writes the stored hit count to *hit_count.
 * Does not stop on the first hit unless hits[] reaches max_hits.
 * If abort_flag is non-NULL and becomes non-zero, all threads exit promptly.
 * Returns total hashes actually performed across all threads.
 */
uint64_t sha256d_scan_threaded_multi(const uint32_t midstate[8],
                                     const uint8_t tail[16],
                                     uint32_t nonce_start,
                                     uint32_t count,
                                     const uint8_t target_be[32],
                                     int impl,
                                     int nthreads,
                                     const volatile int *abort_flag,
                                     sha256d_hit_t *hits,
                                     uint32_t max_hits,
                                     uint32_t *hit_count);

#ifdef __cplusplus
}
#endif

#endif /* LOTTERYPI_SHA256D_H */
