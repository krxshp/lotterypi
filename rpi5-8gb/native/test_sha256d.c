#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "sha256d_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <process.h>
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#endif

#if defined(__linux__) && defined(__aarch64__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

static const char genesis_header[] =
    "010000000000000000000000000000000000000000000000000000000000000000000000"
    "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49"
    "ffff001d1dac2b7c";
static const char genesis_digest[] =
    "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000";
static const uint32_t genesis_nonce = UINT32_C(2083236893);

/* Historical Bitcoin mainnet block 125552 (non-genesis 80-byte header). */
static const char block_125552_header[] =
    "0100000081cd02ab7e569e8bcd9317e2fe99f2de44d49ab2b8851ba4a308000000000000"
    "e320b6c2fffc8d750423db8b1eb942ae710e951ed797f7affc8892b0f1fc122bc7f5d74d"
    "f2b9441a42a14695";
static const char block_125552_digest[] =
    "1dbd981fe6985776b644b173a4d0385ddc1aa2a829688d1e0000000000000000";
static const uint32_t block_125552_nonce = UINT32_C(2504433986);

static void decode_hex(const char *hex, uint8_t *out, size_t len)
{
    const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        unsigned hi = (unsigned)(strchr(digits, hex[2 * i]) - digits);
        unsigned lo = (unsigned)(strchr(digits, hex[2 * i + 1]) - digits);
        out[i] = (uint8_t)(16 * hi + lo);
    }
}

static void require(int ok, int impl, const char *test)
{
    if (!ok) {
        fprintf(stderr, "%s failed: %s\n", sha256d_impl_name(impl), test);
        exit(EXIT_FAILURE);
    }
}

static void check_hash(int impl, const uint8_t *data, size_t len, const char *hex)
{
    uint8_t expected[32], actual[32];
    decode_hex(hex, expected, sizeof(expected));
    sha256d_hash_impl(impl, data, len, actual);
    if (memcmp(actual, expected, sizeof(actual)) != 0) {
        fprintf(stderr, "%s failed: digest for %zu-byte message\n",
                sha256d_impl_name(impl), len);
        exit(EXIT_FAILURE);
    }
}

static void check_hashes(int impl, const uint8_t header[80])
{
    static const struct {
        size_t len;
        const char *digest;
    } vectors[] = {
        {55, "8a3a6ac185dbd014986ec846c2aab4b7c6d8dea541708282beaea823250965db"},
        {56, "88d1631b07e2987ff3af8522823121f5673803719e961c7335a81aebb0a9c30e"},
        {63, "1e4722f81594549b242919cb5348f5347db8793eff7c334e2c018aeb690f8662"},
        {64, "7b0e9bafe0222f907eddaeb3bb667715b240be79ac876ef01f682b2b7929122b"},
        {65, "8c33577340effe71dbbb46c7d6a6bb8b58f2d533069e1ecc9a15f7e9778578ca"},
        {80, "4b42f9ad45a01a2e7a82b8a806060882f724cc748db55347bc9740ece9966946"},
        {100, "beeb60f01453994b2fda02584bcf76be3c124c703ccbbbebea1a9af06cbfd03d"},
        {129, "bfad4c0cab0a8f9f8d39a59ab2c64fa02089e6ac6af7c02585e41f06dd483bc9"},
    };
    uint8_t data[129];
    for (unsigned i = 0; i < sizeof(data); ++i)
        data[i] = (uint8_t)(i * 73 + (i >> 1) * 19 + 0xa5);

    check_hash(impl, NULL, 0, "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456");
    check_hash(impl, (const uint8_t *)"abc", 3,
               "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358");
    check_hash(impl,
               (const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
               "0cffe17f68954dac3a84fb1458bd5ec99209449749b2b308b7cb55812f9563af");
    check_hash(impl,
               (const uint8_t *)"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                                "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112,
               "accd7bd1cb0fcbd85cf0ba5ba96945127776373a7d47891eb43ed6b1e2ee60fe");
    check_hash(impl, header, 80, genesis_digest);
    for (size_t i = 0; i < sizeof(vectors) / sizeof(*vectors); ++i)
        check_hash(impl, data, vectors[i].len, vectors[i].digest);
}

static void check_scans(int impl, const uint8_t header[80], const uint8_t expected[32])
{
    uint32_t midstate[8], nonce;
    uint8_t tail[16], target[32], hash[32];
    uint8_t zero[32] = {0};
    sha256d_midstate_from_header(header, midstate, tail);
    require(memcmp(tail, header + 64, sizeof(tail)) == 0, impl, "midstate tail");
    for (unsigned i = 0; i < sizeof(target); ++i)
        target[i] = expected[31 - i];

    uint64_t done = sha256d_scan(midstate, tail, genesis_nonce, 1, 1, target, impl, &nonce, hash);
    require(done == 1 && nonce == genesis_nonce && memcmp(hash, expected, sizeof(hash)) == 0,
            impl, "single genesis nonce at exact target");

    for (unsigned lane = 0; lane < 4; ++lane) {
        uint32_t start = genesis_nonce - lane * 7;
        done = sha256d_scan(midstate, tail, start, 4, 7, target, impl, &nonce, hash);
        uint64_t expected_done = (impl == SHA256D_IMPL_NEON || impl == SHA256D_IMPL_NEON_HYBRID) ? 4 : lane + 1;
        require(done == expected_done && nonce == genesis_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0, impl, "genesis with stride and every lane");
    }

    for (unsigned lane = 0; lane < 6; ++lane) {
        uint32_t start = genesis_nonce - lane * 7;
        done = sha256d_scan(midstate, tail, start, 6, 7, target, impl, &nonce, hash);
        uint64_t expected_done = (impl == SHA256D_IMPL_NEON || impl == SHA256D_IMPL_NEON_HYBRID)
                                     ? (lane < 4 ? 4 : lane + 1)
                                     : lane + 1;
        require(done == expected_done && nonce == genesis_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0, impl, "genesis in every 6-way lane");
    }

    for (unsigned lane = 0; lane < 8; ++lane) {
        uint32_t start = genesis_nonce - lane * 7;
        done = sha256d_scan(midstate, tail, start, 8, 7, target, impl, &nonce, hash);
        uint64_t expected_done = (impl == SHA256D_IMPL_NEON || impl == SHA256D_IMPL_NEON_HYBRID)
                                     ? (lane < 4 ? 4 : 8)
                                     : lane + 1;
        require(done == expected_done && nonce == genesis_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0, impl, "genesis in every 8-way lane");
    }

    for (unsigned lane = 0; lane < 13; ++lane) {
        uint32_t start = genesis_nonce - lane * 5;
        done = sha256d_scan(midstate, tail, start, 13, 5, target, impl, &nonce, hash);
        uint64_t expected_done;
        if (impl == SHA256D_IMPL_NEON_HYBRID)
            expected_done = 13;
        else if (impl == SHA256D_IMPL_NEON)
            expected_done = lane < 4 ? 4 : (lane < 8 ? 8 : (lane < 12 ? 12 : 13));
        else
            expected_done = lane + 1;
        require(done == expected_done && nonce == genesis_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0, impl, "genesis in every 13-way lane");
    }

    /* Exercise full and partial hybrid macro-batches, including their replay bounds. */
    const uint32_t group = SHA256D_NEON_HYBRID_LANES;
    const uint32_t macro_batch = group * SHA256D_NEON_HYBRID_BATCH_GROUPS;
    const uint32_t count = macro_batch + 2 * group;
    const uint32_t offsets[] = {
        0, group - 1, macro_batch - group, macro_batch - 1,
        macro_batch, macro_batch + group - 1, count - 1,
    };
    for (size_t i = 0; i < sizeof(offsets) / sizeof(*offsets); ++i) {
        uint32_t idx = offsets[i];
        uint32_t start = genesis_nonce - idx * 3;
        done = sha256d_scan(midstate, tail, start, count, 3, target, impl, &nonce, hash);
        require(done > idx && done <= count && nonce == genesis_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0, impl, "genesis across 13-way macro-batches");
        if (impl == SHA256D_IMPL_NEON_HYBRID) {
            uint32_t batch_end = (idx / macro_batch + 1) * macro_batch;
            require(done == (batch_end < count ? batch_end : count),
                    impl, "hybrid hit reports the end of its macro-batch");

            --target[31];
            memset(hash, 0xa5, sizeof(hash));
            done = sha256d_scan(midstate, tail, start, count, 3, target, impl, &nonce, hash);
            require(done == count && nonce == UINT32_MAX && hash[0] == 0xa5,
                    impl, "hybrid scan resumes after a top-word false positive");
            ++target[31];
        }
    }

    done = sha256d_scan(midstate, tail, genesis_nonce - 6, 7, 1, target, impl, &nonce, hash);
    require(done == 7 && nonce == genesis_nonce && memcmp(hash, expected, sizeof(hash)) == 0,
            impl, "genesis after a complete vector batch");

    done = sha256d_scan(midstate, tail, genesis_nonce - 14, 15, 1, target, impl, &nonce, hash);
    require(done == 15 && nonce == genesis_nonce && memcmp(hash, expected, sizeof(hash)) == 0,
            impl, "genesis after 8-way + 4-way vector batches");

    --target[31];
    memset(hash, 0xa5, sizeof(hash));
    done = sha256d_scan(midstate, tail, genesis_nonce, 1, 1, target, impl, &nonce, hash);
    require(done == 1 && nonce == UINT32_MAX && hash[0] == 0xa5, impl, "just below target");
    done = sha256d_scan(midstate, tail, genesis_nonce - 3, 8, 1, target, impl, &nonce, hash);
    require(done == 8 && nonce == UINT32_MAX && hash[0] == 0xa5,
            impl, "just below target in 8-way batch (top-word match false positive)");
    ++target[31];

    for (unsigned t = 0; t < 4; ++t) {
        done = sha256d_scan_threaded(midstate, tail, genesis_nonce - 12 - t, 19,
                                     target, impl, 4, &nonce, hash);
        require(done > 0 && done <= 19 && nonce == genesis_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0, impl, "genesis in every thread shard");
    }

    done = sha256d_scan_threaded(midstate, tail, UINT32_MAX - 4, 19, zero, impl, 0, &nonce, hash);
    require(done == 19 && nonce == UINT32_MAX, impl, "no hit with default thread count and wrap");
    done = sha256d_scan_threaded(midstate, tail, genesis_nonce, 3, zero, impl, 4, &nonce, hash);
    require(done == 3 && nonce == UINT32_MAX, impl, "fewer nonces than threads");
    done = sha256d_scan_threaded(midstate, tail, genesis_nonce, 0, target, impl, 4, &nonce, hash);
    require(done == 0 && nonce == UINT32_MAX, impl, "empty scan");

    uint8_t last_header[80], last_hash[32];
    memcpy(last_header, header, sizeof(last_header));
    memset(last_header + 76, 0xff, 4);
    sha256d_hash_impl(SHA256D_IMPL_SCALAR, last_header, sizeof(last_header), last_hash);
    memset(target, 0xff, sizeof(target));
    done = sha256d_scan(midstate, tail, UINT32_MAX, 1, 1, target, impl, &nonce, hash);
    require(done == 1 && nonce == UINT32_MAX && memcmp(hash, last_hash, sizeof(hash)) == 0,
            impl, "maximum nonce hit");

    done = sha256d_scan_threaded(midstate, tail, UINT32_MAX - 3, 19,
                                 target, impl, 4, &nonce, hash);
    require(done > 0 && done <= 19 && nonce - (UINT32_MAX - 3) < 4,
            impl, "first hit wins across threads");
    for (unsigned i = 0; i < 4; ++i)
        last_header[76 + i] = (uint8_t)(nonce >> (8 * i));
    sha256d_hash_impl(SHA256D_IMPL_SCALAR, last_header, sizeof(last_header), last_hash);
    require(memcmp(hash, last_hash, sizeof(hash)) == 0, impl, "winning thread nonce and digest agree");
}

static void set_header_nonce(uint8_t header[80], uint32_t nonce)
{
    for (unsigned i = 0; i < 4; ++i)
        header[76 + i] = (uint8_t)(nonce >> (8 * i));
}

static void target_from_digest(const uint8_t digest[32], uint8_t target[32])
{
    for (unsigned i = 0; i < 32; ++i)
        target[i] = digest[31 - i];
}

static int digest_meets_target(const uint8_t hash[32], const uint8_t target[32])
{
    for (unsigned i = 0; i < 32; ++i) {
        if (hash[31 - i] != target[i])
            return hash[31 - i] < target[i];
    }
    return 1;
}

static void hash_with_nonce(int impl, const uint8_t base_header[80],
                            uint32_t nonce, uint8_t out[32])
{
    uint8_t header[80];
    memcpy(header, base_header, sizeof(header));
    set_header_nonce(header, nonce);
    sha256d_hash_impl(impl, header, sizeof(header), out);
}

static void check_consecutive_nonce_scans(int impl, const uint8_t base_header[80], int is_genesis)
{
    static const uint32_t window_starts[] = {
        UINT32_C(2083236891), /* genesis_nonce - 2 .. genesis_nonce + 3 */
        UINT32_C(0xFFFFFFFD), /* wraps across 0xFFFFFFFF -> 0x00000002 */
    };
    uint32_t midstate[8];
    uint8_t tail[16], max_target[32];
    sha256d_midstate_from_header(base_header, midstate, tail);
    memset(max_target, 0xff, sizeof(max_target));

    for (size_t w = 0; w < sizeof(window_starts) / sizeof(*window_starts); ++w) {
        for (uint32_t offset = 0; offset < 6; ++offset) {
            uint32_t nonce = window_starts[w] + offset;
            uint8_t ref_hash[32], prev_hash[32], prev2_hash[32], target[32], scan_hash[32];
            uint32_t found_nonce = 0;

            hash_with_nonce(impl, base_header, nonce, ref_hash);
            target_from_digest(ref_hash, target);

            /* Slot 0 of a 2-nonce batch (including genesis_nonce and 0xFFFFFFFF). */
            uint64_t done = sha256d_scan(midstate, tail, nonce, 2, 1, max_target,
                                         impl, &found_nonce, scan_hash);
            require(done == 1 && found_nonce == nonce &&
                    memcmp(scan_hash, ref_hash, sizeof(scan_hash)) == 0,
                    impl, "consecutive 2-nonce scan slot 0 matches sha256d_hash_impl");

            /* Slot 1 of a 2-nonce batch. */
            hash_with_nonce(impl, base_header, nonce - 1, prev_hash);
            uint32_t exp_nonce = digest_meets_target(prev_hash, target) ? nonce - 1 : nonce;
            const uint8_t *exp_hash = exp_nonce == nonce ? ref_hash : prev_hash;
            done = sha256d_scan(midstate, tail, nonce - 1, 2, 1, target,
                                impl, &found_nonce, scan_hash);
            require(done >= 1 && done <= 2 && found_nonce == exp_nonce &&
                    memcmp(scan_hash, exp_hash, sizeof(scan_hash)) == 0,
                    impl, "consecutive 2-nonce scan slot 1 matches sha256d_hash_impl");

            /* Leftover single nonce after a 2-nonce batch. */
            hash_with_nonce(impl, base_header, nonce - 2, prev2_hash);
            if (digest_meets_target(prev2_hash, target)) {
                exp_nonce = nonce - 2;
                exp_hash = prev2_hash;
            }
            done = sha256d_scan(midstate, tail, nonce - 2, 3, 1, target,
                                impl, &found_nonce, scan_hash);
            require(done >= 1 && done <= 3 && found_nonce == exp_nonce &&
                    memcmp(scan_hash, exp_hash, sizeof(scan_hash)) == 0,
                    impl, "consecutive 3-nonce scan leftover matches sha256d_hash_impl");
        }
    }

    if (!is_genesis)
        return;

    /* Explicit genesis checks in pair slot 0, pair slot 1, and odd leftover. */
    uint8_t gen_hash[32], gen_target[32], scan_hash[32];
    uint32_t found_nonce = 0;
    hash_with_nonce(impl, base_header, genesis_nonce, gen_hash);
    target_from_digest(gen_hash, gen_target);

    uint64_t done = sha256d_scan(midstate, tail, genesis_nonce, 2, 1, gen_target,
                                 impl, &found_nonce, scan_hash);
    require(done == 1 && found_nonce == genesis_nonce &&
            memcmp(scan_hash, gen_hash, sizeof(scan_hash)) == 0,
            impl, "genesis nonce in 2-nonce pair slot 0");

    done = sha256d_scan(midstate, tail, genesis_nonce - 1, 2, 1, gen_target,
                        impl, &found_nonce, scan_hash);
    require(done == 2 && found_nonce == genesis_nonce &&
            memcmp(scan_hash, gen_hash, sizeof(scan_hash)) == 0,
            impl, "genesis nonce in 2-nonce pair slot 1");

    done = sha256d_scan(midstate, tail, genesis_nonce - 2, 3, 1, gen_target,
                        impl, &found_nonce, scan_hash);
    require(done == 3 && found_nonce == genesis_nonce &&
            memcmp(scan_hash, gen_hash, sizeof(scan_hash)) == 0,
            impl, "genesis nonce in odd leftover after pair");
}

static void check_scan_vectors_for_header(int impl, const uint8_t base_header[80])
{
    static const uint32_t nonces[] = {
        UINT32_C(0),
        UINT32_C(1),
        UINT32_C(2),
        UINT32_C(3),
        UINT32_C(4),
        UINT32_C(7),
        UINT32_C(255),
        UINT32_C(256),
        UINT32_C(65535),
        UINT32_C(0x12345678),
        UINT32_C(0x80000000),
        UINT32_C(2083236888),
        UINT32_C(2083236889),
        UINT32_C(2083236892),
        UINT32_C(2083236893),
        UINT32_C(2083236894),
        UINT32_C(2083236897),
        UINT32_C(2083236898),
        UINT32_C(0xFFFFFFFB),
        UINT32_C(0xFFFFFFFC),
        UINT32_C(0xFFFFFFFE),
        UINT32_C(0xFFFFFFFF),
    };
    uint32_t midstate[8];
    uint8_t tail[16], max_target[32];
    sha256d_midstate_from_header(base_header, midstate, tail);
    memset(max_target, 0xff, sizeof(max_target));

    for (size_t i = 0; i < sizeof(nonces) / sizeof(*nonces); ++i) {
        uint8_t header[80], ref_hash[32], scalar_hash[32], scan_hash[32];
        uint32_t found_nonce = 0;
        memcpy(header, base_header, sizeof(header));
        set_header_nonce(header, nonces[i]);
        sha256d_hash_impl(SHA256D_IMPL_SCALAR, header, sizeof(header), scalar_hash);
        sha256d_hash_impl(impl, header, sizeof(header), ref_hash);
        require(memcmp(ref_hash, scalar_hash, sizeof(ref_hash)) == 0,
                impl, "reconstructed header hash matches scalar");

        uint64_t done = sha256d_scan(midstate, tail, nonces[i], 1, 1, max_target,
                                     impl, &found_nonce, scan_hash);
        require(done == 1 && found_nonce == nonces[i] &&
                memcmp(scan_hash, ref_hash, sizeof(scan_hash)) == 0,
                impl, "scan digest matches sha256d_hash_impl");
    }
}

static void check_cross_impl_ranges(const uint8_t genesis[80],
                                    const uint8_t alt_header[80],
                                    int has_neon, int has_crypto)
{
    static const struct {
        int use_alt;
        uint32_t start;
        uint32_t count;
        uint32_t stride;
        uint32_t win_offset;
    } cases[] = {
        {0, UINT32_C(2083236892), 2, 1, 1},
        {0, UINT32_C(2083236891), 3, 1, 2},
        {0, UINT32_C(0xFFFFFFFE), 2, 1, 1},
        {0, UINT32_C(0xFFFFFFFD), 3, 1, 2},
        {0, UINT32_C(2083236888), 12, 1, 5},
        {0, UINT32_C(2083236881), 8, 4, 3},
        {0, UINT32_C(0), 10, 1, 6},
        {0, UINT32_C(0), 10, 4, 5},
        {0, UINT32_C(0xFFFFFFFA), 12, 1, 5},
        {0, UINT32_C(0xFFFFFFF3), 8, 4, 3},
        {1, UINT32_C(100), 11, 1, 7},
        {1, UINT32_C(100), 11, 4, 6},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        const uint8_t *base = cases[i].use_alt ? alt_header : genesis;
        uint32_t midstate[8], ref_nonce = 0;
        uint8_t tail[16], target[32], win_header[80], win_digest[32], ref_hash[32];
        uint32_t target_nonce = cases[i].start + cases[i].win_offset * cases[i].stride;

        sha256d_midstate_from_header(base, midstate, tail);
        memcpy(win_header, base, sizeof(win_header));
        set_header_nonce(win_header, target_nonce);
        sha256d_hash_impl(SHA256D_IMPL_SCALAR, win_header, sizeof(win_header), win_digest);
        target_from_digest(win_digest, target);

        memset(ref_hash, 0xa5, sizeof(ref_hash));
        uint64_t ref_done = sha256d_scan(midstate, tail, cases[i].start, cases[i].count,
                                         cases[i].stride, target, SHA256D_IMPL_SCALAR,
                                         &ref_nonce, ref_hash);
        require(ref_done > 0 && ref_done <= cases[i].count,
                SHA256D_IMPL_SCALAR, "short range scan hit");
        set_header_nonce(win_header, ref_nonce);
        sha256d_hash_impl(SHA256D_IMPL_SCALAR, win_header, sizeof(win_header), win_digest);
        require(memcmp(ref_hash, win_digest, sizeof(ref_hash)) == 0,
                SHA256D_IMPL_SCALAR, "short range scan digest matches hash");

        for (int impl = SHA256D_IMPL_NEON; impl <= SHA256D_IMPL_NEON_HYBRID; ++impl) {
            if (((impl == SHA256D_IMPL_NEON || impl == SHA256D_IMPL_NEON_HYBRID) && !has_neon) ||
                (impl == SHA256D_IMPL_ARMV8_CRYPTO && !has_crypto))
                continue;
            uint32_t found_nonce = 0;
            uint8_t found_hash[32];
            uint64_t done = sha256d_scan(midstate, tail, cases[i].start, cases[i].count,
                                         cases[i].stride, target, impl,
                                         &found_nonce, found_hash);
            require(done > 0 && done <= cases[i].count &&
                    found_nonce == ref_nonce &&
                    memcmp(found_hash, ref_hash, sizeof(found_hash)) == 0,
                    impl, "short range scan agrees with scalar");
        }
    }
}

static void check_historical_block(int impl, const uint8_t header[80],
                                   const uint8_t expected[32], uint32_t block_nonce)
{
    uint32_t midstate[8], nonce;
    uint8_t tail[16], target[32], hash[32];

    sha256d_hash_impl(impl, header, 80, hash);
    require(memcmp(hash, expected, sizeof(hash)) == 0, impl, "block 125552 full header hash");

    sha256d_midstate_from_header(header, midstate, tail);
    target_from_digest(expected, target);

    for (unsigned lane = 0; lane < 4; ++lane) {
        uint64_t done = sha256d_scan(midstate, tail, block_nonce - lane * 3, 4, 3,
                                     target, impl, &nonce, hash);
        uint64_t expected_done = (impl == SHA256D_IMPL_NEON || impl == SHA256D_IMPL_NEON_HYBRID) ? 4 : lane + 1;
        require(done == expected_done && nonce == block_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0,
                impl, "block 125552 midstate scan every 4-way lane");
    }

    for (unsigned lane = 0; lane < 6; ++lane) {
        uint64_t done = sha256d_scan(midstate, tail, block_nonce - lane * 3, 6, 3,
                                     target, impl, &nonce, hash);
        uint64_t expected_done = (impl == SHA256D_IMPL_NEON || impl == SHA256D_IMPL_NEON_HYBRID)
                                     ? (lane < 4 ? 4 : lane + 1)
                                     : lane + 1;
        require(done == expected_done && nonce == block_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0,
                impl, "block 125552 midstate scan every 6-way lane");
    }

    for (unsigned lane = 0; lane < 8; ++lane) {
        uint64_t done = sha256d_scan(midstate, tail, block_nonce - lane * 3, 8, 3,
                                     target, impl, &nonce, hash);
        uint64_t expected_done = (impl == SHA256D_IMPL_NEON || impl == SHA256D_IMPL_NEON_HYBRID)
                                     ? (lane < 4 ? 4 : 8)
                                     : lane + 1;
        require(done == expected_done && nonce == block_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0,
                impl, "block 125552 midstate scan every 8-way lane");
    }

    for (unsigned lane = 0; lane < 13; ++lane) {
        uint64_t done = sha256d_scan(midstate, tail, block_nonce - lane * 3, 13, 3,
                                     target, impl, &nonce, hash);
        uint64_t expected_done;
        if (impl == SHA256D_IMPL_NEON_HYBRID)
            expected_done = 13;
        else if (impl == SHA256D_IMPL_NEON)
            expected_done = lane < 4 ? 4 : (lane < 8 ? 8 : (lane < 12 ? 12 : 13));
        else
            expected_done = lane + 1;
        require(done == expected_done && nonce == block_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0,
                impl, "block 125552 midstate scan every 13-way lane");
    }

    /* Block 125552 placed at the end of every batch tail size 1..27. */
    for (uint32_t count = 1; count <= 27; ++count) {
        uint64_t done = sha256d_scan(midstate, tail, block_nonce - (count - 1), count, 1,
                                     target, impl, &nonce, hash);
        require(done == count && nonce == block_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0,
                impl, "block 125552 at end of batch tail size");
    }

    /* Top-word match false positive (target - 1) across 1-, 4-, 8-, 13-, 26-, and 104-nonce batches. */
    --target[31];
    static const uint32_t fp_counts[] = { 1, 4, 8, 13, 26, 104 };
    for (size_t i = 0; i < sizeof(fp_counts) / sizeof(*fp_counts); ++i) {
        uint32_t cnt = fp_counts[i];
        memset(hash, 0x5a, sizeof(hash));
        uint64_t done = sha256d_scan(midstate, tail, block_nonce - (cnt - 1), cnt, 1,
                                     target, impl, &nonce, hash);
        require(done == cnt && nonce == UINT32_MAX && hash[0] == 0x5a,
                impl, "block 125552 round-60 false positive rejected");
    }
    ++target[31];

    for (unsigned t = 0; t < 4; ++t) {
        uint64_t done = sha256d_scan_threaded(midstate, tail, block_nonce - 16 - t, 23,
                                              target, impl, 4, &nonce, hash);
        require(done > 0 && done <= 23 && nonce == block_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0,
                impl, "block 125552 4-thread scan in every shard");
    }

    /* Exercise software-pipelined chunk boundaries (> SHA256D_CRYPTO_CHUNK_NONCES). */
    static const uint32_t chunk_offsets[] = {
        SHA256D_CRYPTO_CHUNK_NONCES - 4,
        SHA256D_CRYPTO_CHUNK_NONCES - 1,
        SHA256D_CRYPTO_CHUNK_NONCES,
        SHA256D_CRYPTO_CHUNK_NONCES + 2,
    };
    for (size_t i = 0; i < sizeof(chunk_offsets) / sizeof(*chunk_offsets); ++i) {
        uint32_t idx = chunk_offsets[i];
        uint32_t cnt = idx + 5;
        uint64_t done = sha256d_scan(midstate, tail, block_nonce - idx, cnt, 1,
                                     target, impl, &nonce, hash);
        require(done > idx && done <= cnt && nonce == block_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0,
                impl, "block 125552 across crypto chunk boundary");
    }
}

static uint32_t test_xorshift32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void decrement_be32(uint8_t target[32])
{
    for (int i = 31; i >= 0; --i) {
        if (target[i] != 0) {
            --target[i];
            return;
        }
        target[i] = 0xff;
    }
}

/*
 * Verify random 80-byte headers across every batch tail size (1..27) and
 * multiple strides against the un-specialized scalar SHA-256d reference.
 */
static void check_random_headers_and_tails(int impl)
{
    static const uint32_t strides[] = { 1, 3, 4 };
    uint32_t rng = UINT32_C(0x9e3779b9);
    uint8_t max_target[32];
    memset(max_target, 0xff, sizeof(max_target));

    for (unsigned trial = 0; trial < 12; ++trial) {
        uint8_t base_header[80], tail[16];
        uint32_t midstate[8];
        for (unsigned i = 0; i < sizeof(base_header); ++i)
            base_header[i] = (uint8_t)test_xorshift32(&rng);

        /* Full 80-byte hash must agree with scalar reference. */
        uint8_t ref_full[32], impl_full[32];
        sha256d_hash_impl(SHA256D_IMPL_SCALAR, base_header, sizeof(base_header), ref_full);
        sha256d_hash_impl(impl, base_header, sizeof(base_header), impl_full);
        require(memcmp(impl_full, ref_full, sizeof(ref_full)) == 0,
                impl, "random header sha256d_hash_impl matches scalar");

        sha256d_midstate_from_header(base_header, midstate, tail);
        uint32_t start = (trial == 0) ? UINT32_C(0xFFFFFFF7) : test_xorshift32(&rng);
        uint32_t stride = strides[trial % (sizeof(strides) / sizeof(*strides))];

        /* Precompute scalar reference digests for 27 nonces in this sequence. */
        uint8_t ref_digests[27][32];
        for (uint32_t i = 0; i < 27; ++i)
            hash_with_nonce(SHA256D_IMPL_SCALAR, base_header, start + i * stride, ref_digests[i]);

        /* Check every batch tail size 1..27 (covers mod 4, mod 8, and mod 9 tails). */
        for (uint32_t count = 1; count <= 27; ++count) {
            /* Find the unique minimum digest in [0..count-1] for exact target testing. */
            uint32_t min_idx = 0;
            uint8_t min_target[32];
            target_from_digest(ref_digests[0], min_target);
            for (uint32_t i = 1; i < count; ++i) {
                if (digest_meets_target(ref_digests[i], min_target)) {
                    min_idx = i;
                    target_from_digest(ref_digests[i], min_target);
                }
            }

            uint32_t found_nonce = 0;
            uint8_t found_hash[32];
            uint64_t done = sha256d_scan(midstate, tail, start, count, stride,
                                         min_target, impl, &found_nonce, found_hash);
            uint32_t expected_nonce = start + min_idx * stride;
            require(done > 0 && done <= count &&
                    found_nonce == expected_nonce &&
                    memcmp(found_hash, ref_digests[min_idx], 32) == 0,
                    impl, "random header exact hit matches scalar reference");

            /* One ULP below minimum target: top word still matches -> round-60 false positive. */
            uint8_t miss_target[32];
            memcpy(miss_target, min_target, sizeof(miss_target));
            decrement_be32(miss_target);
            memset(found_hash, 0x3c, sizeof(found_hash));
            done = sha256d_scan(midstate, tail, start, count, stride,
                                miss_target, impl, &found_nonce, found_hash);
            require(done == count && found_nonce == UINT32_MAX && found_hash[0] == 0x3c,
                    impl, "random header round-60 false positive rejected");
        }

        /* Collect every digest across 1..27 via multi-hit threaded scan (1 and 4 threads). */
        if (stride == 1) {
            sha256d_hit_t hits[32];
            uint32_t hit_count = 0;
            static const uint32_t tail_counts[] = { 1, 3, 4, 7, 8, 9, 11, 12, 15, 16, 17, 19, 27 };
            for (size_t ci = 0; ci < sizeof(tail_counts) / sizeof(*tail_counts); ++ci) {
                uint32_t count = tail_counts[ci];
                for (int nt = 1; nt <= 4; nt += 3) {
                    uint64_t done = sha256d_scan_threaded_multi(midstate, tail, start, count,
                                                                max_target, impl, nt, NULL,
                                                                hits, 32, &hit_count);
                    require(done == count && hit_count == count,
                            impl, "random header multi-hit tail count");
                    for (uint32_t i = 0; i < count; ++i) {
                        require(hits[i].nonce == start + i &&
                                memcmp(hits[i].hash, ref_digests[i], 32) == 0,
                                impl, "random header multi-hit digest matches scalar");
                    }
                }
            }
        }
    }
}

/*
 * Verify that rescanning the remainder of a vector group after an early hit
 * (mirroring lottery_miner/workers.py:_scan_batch) finds every qualifying
 * nonce in the group without skipping later lanes, including across wrap.
 */
static void check_group_rescan_all_hits(int impl, const uint8_t base_header[80])
{
    static const uint32_t starts[] = {
        UINT32_C(1000),
        UINT32_C(0xFFFFFFFA),
    };
    uint32_t midstate[8];
    uint8_t tail[16], max_target[32];
    sha256d_midstate_from_header(base_header, midstate, tail);
    memset(max_target, 0xff, sizeof(max_target));

    for (size_t si = 0; si < sizeof(starts) / sizeof(*starts); ++si) {
        uint32_t start = starts[si];
        uint32_t total_count = 13;
        uint32_t found_nonces[13];
        uint8_t found_hashes[13][32];
        uint32_t found_count = 0;

        uint32_t pos = 0;
        while (pos < total_count) {
            uint32_t cur_nonce = start + pos;
            uint32_t rem = total_count - pos;
            uint32_t hit_nonce = 0;
            uint8_t hit_hash[32];
            uint64_t done = sha256d_scan(midstate, tail, cur_nonce, rem, 1,
                                         max_target, impl, &hit_nonce, hit_hash);
            require(done > 0 && done <= rem, impl, "group rescan valid done");
            uint32_t next_pos = pos + (uint32_t)done;

            /* Replay suffix of any vector batch just like _scan_batch. */
            uint32_t replay_cur = cur_nonce;
            while (1) {
                require(found_count < total_count, impl, "group rescan count bound");
                found_nonces[found_count] = hit_nonce;
                memcpy(found_hashes[found_count], hit_hash, 32);
                ++found_count;

                uint32_t next_replay = hit_nonce + 1;
                uint32_t group_end = start + next_pos;
                if (next_replay == group_end)
                    break;
                uint32_t replay_rem = group_end - next_replay;
                replay_cur = next_replay;
                uint64_t rdone = sha256d_scan(midstate, tail, replay_cur, replay_rem, 1,
                                              max_target, impl, &hit_nonce, hit_hash);
                require(rdone > 0 && rdone <= replay_rem, impl, "group replay valid done");
            }
            pos = next_pos;
        }

        require(found_count == total_count, impl, "group rescan finds every nonce");
        for (uint32_t i = 0; i < total_count; ++i) {
            uint32_t expected_nonce = start + i;
            uint8_t expected_hash[32];
            hash_with_nonce(SHA256D_IMPL_SCALAR, base_header, expected_nonce, expected_hash);
            require(found_nonces[i] == expected_nonce &&
                    memcmp(found_hashes[i], expected_hash, 32) == 0,
                    impl, "group rescan nonce order and digest match scalar");
        }
    }
}

struct abort_trigger {
    volatile int *flag;
};

#if defined(_WIN32)
static unsigned __stdcall delayed_abort_thread(void *arg)
{
    struct abort_trigger *trig = arg;
    Sleep(5);
    *trig->flag = 1;
    return 0;
}
#else
static void *delayed_abort_thread(void *arg)
{
    struct abort_trigger *trig = arg;
    usleep(5000);
    *trig->flag = 1;
    return NULL;
}
#endif

static void check_multi_hit_and_abort(int impl, const uint8_t genesis[80],
                                      const uint8_t genesis_exp[32],
                                      const uint8_t blk125552[80],
                                      const uint8_t blk125552_exp[32])
{
    uint32_t midstate[8];
    uint8_t tail[16], target[32], max_target[32], zero_target[32] = {0};
    sha256d_hit_t hits[64];
    uint32_t hit_count = 0;
    volatile int abort_flag = 0;
    memset(max_target, 0xff, sizeof(max_target));

    /* 1. Genesis and Block 125552 via multi-hit threaded scan. */
    sha256d_midstate_from_header(genesis, midstate, tail);
    target_from_digest(genesis_exp, target);
    uint64_t done = sha256d_scan_threaded_multi(midstate, tail, genesis_nonce - 17, 37,
                                                target, impl, 4, &abort_flag,
                                                hits, 64, &hit_count);
    require(done == 37 && hit_count == 1 && hits[0].nonce == genesis_nonce &&
            memcmp(hits[0].hash, genesis_exp, 32) == 0,
            impl, "multi-hit scan finds genesis");

    sha256d_midstate_from_header(blk125552, midstate, tail);
    target_from_digest(blk125552_exp, target);
    done = sha256d_scan_threaded_multi(midstate, tail, block_125552_nonce - 19, 41,
                                       target, impl, 4, &abort_flag,
                                       hits, 64, &hit_count);
    require(done == 41 && hit_count == 1 && hits[0].nonce == block_125552_nonce &&
            memcmp(hits[0].hash, blk125552_exp, 32) == 0,
            impl, "multi-hit scan finds block 125552");

    /* 2. Multiple hits across threads and within vector groups, including wraparound. */
    sha256d_midstate_from_header(genesis, midstate, tail);
    static const uint32_t starts[] = { UINT32_C(100), UINT32_C(0xFFFFFFF5) };
    for (size_t si = 0; si < sizeof(starts) / sizeof(*starts); ++si) {
        uint32_t start = starts[si];
        uint32_t count = 36;
        for (int nthreads = 1; nthreads <= 4; nthreads += 3) {
            done = sha256d_scan_threaded_multi(midstate, tail, start, count,
                                               max_target, impl, nthreads, &abort_flag,
                                               hits, 64, &hit_count);
            require(done == count && hit_count == count,
                    impl, "multi-hit scan collects every nonce in range");
            for (uint32_t i = 0; i < count; ++i) {
                uint32_t exp_nonce = start + i;
                uint8_t exp_hash[32];
                hash_with_nonce(SHA256D_IMPL_SCALAR, genesis, exp_nonce, exp_hash);
                require(hits[i].nonce == exp_nonce &&
                        memcmp(hits[i].hash, exp_hash, 32) == 0,
                        impl, "multi-hit sorted order and digest match scalar");
            }
        }
    }

    /* 3. Selective multi-hit target (exactly 5 qualifying hits out of 40). */
    uint8_t all_digests[40][32];
    uint32_t rank_idx[40];
    for (uint32_t i = 0; i < 40; ++i) {
        hash_with_nonce(SHA256D_IMPL_SCALAR, genesis, 500 + i, all_digests[i]);
        rank_idx[i] = i;
    }
    for (uint32_t i = 1; i < 40; ++i) {
        uint32_t key = rank_idx[i];
        uint32_t j = i;
        while (j > 0) {
            uint8_t t_cmp[32];
            target_from_digest(all_digests[rank_idx[j - 1]], t_cmp);
            if (!digest_meets_target(all_digests[key], t_cmp))
                break;
            rank_idx[j] = rank_idx[j - 1];
            --j;
        }
        rank_idx[j] = key;
    }
    target_from_digest(all_digests[rank_idx[4]], target);
    uint32_t exp_nonces[40];
    uint32_t exp_count = 0;
    for (uint32_t i = 0; i < 40; ++i) {
        if (digest_meets_target(all_digests[i], target))
            exp_nonces[exp_count++] = 500 + i;
    }
    require(exp_count >= 5, impl, "selective multi-hit fixture");
    done = sha256d_scan_threaded_multi(midstate, tail, 500, 40, target, impl, 4,
                                       &abort_flag, hits, 64, &hit_count);
    require(done == 40 && hit_count == exp_count,
            impl, "selective multi-hit count matches");
    for (uint32_t i = 0; i < exp_count; ++i) {
        require(hits[i].nonce == exp_nonces[i] &&
                memcmp(hits[i].hash, all_digests[exp_nonces[i] - 500], 32) == 0,
                impl, "selective multi-hit nonces and digests match");
    }

    /* 4. max_hits cap bounds output safely. */
    done = sha256d_scan_threaded_multi(midstate, tail, 0, 32, max_target, impl, 4,
                                       &abort_flag, hits, 5, &hit_count);
    require(done > 0 && done <= 32 && hit_count == 5,
            impl, "multi-hit respects max_hits cap");
    for (uint32_t i = 0; i < hit_count; ++i) {
        uint8_t exp_hash[32];
        hash_with_nonce(SHA256D_IMPL_SCALAR, genesis, hits[i].nonce, exp_hash);
        require(memcmp(hits[i].hash, exp_hash, 32) == 0,
                impl, "capped multi-hit digest matches scalar");
    }

    /* 5. Pre-set abort_flag returns immediately without hashing. */
    abort_flag = 1;
    done = sha256d_scan_threaded_multi(midstate, tail, 0, 100000, max_target, impl, 4,
                                       &abort_flag, hits, 64, &hit_count);
    require(done == 0 && hit_count == 0, impl, "pre-set abort flag skips scan");

    /* 6. Concurrent abort stops a large scan promptly. */
    abort_flag = 0;
    struct abort_trigger trig = { &abort_flag };
    uint32_t huge_count = UINT32_C(200000000);
#if defined(_WIN32)
    HANDLE th = (HANDLE)_beginthreadex(NULL, 0, delayed_abort_thread, &trig, 0, NULL);
    require(th != NULL, impl, "spawn abort thread");
    done = sha256d_scan_threaded_multi(midstate, tail, 0, huge_count, zero_target, impl, 4,
                                       &abort_flag, hits, 64, &hit_count);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
#else
    pthread_t th;
    require(pthread_create(&th, NULL, delayed_abort_thread, &trig) == 0,
            impl, "spawn abort thread");
    done = sha256d_scan_threaded_multi(midstate, tail, 0, huge_count, zero_target, impl, 4,
                                       &abort_flag, hits, 64, &hit_count);
    pthread_join(th, NULL);
#endif
    require(done < huge_count && hit_count == 0, impl, "concurrent abort exits early");
}

/*
 * Differential test against the scalar reference over randomized 80-byte
 * headers, targets, nonce boundaries, strides, and multi-hit / threaded scans.
 */
static void check_randomized_differential(int impl)
{
    static const uint32_t strides[] = { 1, 2, 3, 4, 7 };
    static const uint32_t counts[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 15, 16, 17, 25, 33, 47, 64 };
    uint32_t rng = UINT32_C(0x243f6a88);

    for (unsigned trial = 0; trial < 32; ++trial) {
        uint8_t header[80], tail[16];
        uint32_t midstate[8];
        for (unsigned i = 0; i < sizeof(header); ++i)
            header[i] = (uint8_t)test_xorshift32(&rng);
        sha256d_midstate_from_header(header, midstate, tail);

        uint32_t start;
        if (trial == 0)
            start = UINT32_C(0xFFFFFFE0);
        else if (trial == 1)
            start = UINT32_C(0xFFFFFFFF);
        else if (trial == 2)
            start = UINT32_C(0);
        else if (trial == 3)
            start = UINT32_C(0x7FFFFFFD);
        else
            start = test_xorshift32(&rng);

        uint32_t stride = strides[trial % (sizeof(strides) / sizeof(*strides))];
        uint32_t count = counts[trial % (sizeof(counts) / sizeof(*counts))];

        /* Compute reference digests with scalar hash_impl and rank them. */
        uint8_t ref_digests[64][32];
        uint32_t order[64];
        for (uint32_t i = 0; i < count; ++i) {
            hash_with_nonce(SHA256D_IMPL_SCALAR, header, start + i * stride, ref_digests[i]);
            order[i] = i;
        }
        for (uint32_t i = 1; i < count; ++i) {
            uint32_t key = order[i];
            uint32_t j = i;
            while (j > 0) {
                uint8_t cmp_target[32];
                target_from_digest(ref_digests[order[j - 1]], cmp_target);
                if (!digest_meets_target(ref_digests[key], cmp_target))
                    break;
                order[j] = order[j - 1];
                --j;
            }
            order[j] = key;
        }

        /* Case A: exact target matching the k-th smallest digest (1..min(4, count) hits). */
        uint32_t pick = (count >= 4) ? (trial % 4) : (count - 1);
        uint8_t target[32];
        target_from_digest(ref_digests[order[pick]], target);

        uint32_t ref_nonce = 0, got_nonce = 0;
        uint8_t ref_hash[32], got_hash[32];
        memset(ref_hash, 0xaa, sizeof(ref_hash));
        memset(got_hash, 0x55, sizeof(got_hash));

        uint64_t ref_done = sha256d_scan(midstate, tail, start, count, stride,
                                         target, SHA256D_IMPL_SCALAR, &ref_nonce, ref_hash);
        uint64_t got_done = sha256d_scan(midstate, tail, start, count, stride,
                                         target, impl, &got_nonce, got_hash);
        require(ref_done > 0 && got_done > 0 && got_done <= count &&
                got_nonce == ref_nonce && memcmp(got_hash, ref_hash, 32) == 0,
                impl, "randomized differential single-hit scan agrees with scalar");

        /* Case B: 1 ULP below minimum digest -> guaranteed miss with top-word false positive. */
        uint8_t miss_target[32];
        target_from_digest(ref_digests[order[0]], miss_target);
        decrement_be32(miss_target);
        memset(got_hash, 0x77, sizeof(got_hash));
        got_done = sha256d_scan(midstate, tail, start, count, stride,
                                miss_target, impl, &got_nonce, got_hash);
        require(got_done == count && got_nonce == UINT32_MAX && got_hash[0] == 0x77,
                impl, "randomized differential top-word false positive rejected");

        /* Case C: multi-hit threaded scan (1 and 4 threads) agrees on every hit and digest. */
        if (stride == 1) {
            sha256d_hit_t ref_hits[64], got_hits[64];
            uint32_t ref_n = 0, got_n = 0;
            uint64_t r_done = sha256d_scan_threaded_multi(midstate, tail, start, count,
                                                          target, SHA256D_IMPL_SCALAR, 1, NULL,
                                                          ref_hits, 64, &ref_n);
            for (int nt = 1; nt <= 4; nt += 3) {
                uint64_t g_done = sha256d_scan_threaded_multi(midstate, tail, start, count,
                                                              target, impl, nt, NULL,
                                                              got_hits, 64, &got_n);
                require(g_done == r_done && got_n == ref_n,
                        impl, "randomized differential multi-hit count agrees with scalar");
                for (uint32_t h = 0; h < ref_n; ++h) {
                    require(got_hits[h].nonce == ref_hits[h].nonce &&
                            memcmp(got_hits[h].hash, ref_hits[h].hash, 32) == 0,
                            impl, "randomized differential multi-hit nonce/digest agree with scalar");
                }
            }
        }
    }
}

#if !defined(_WIN32)
static void set_env_var(const char *name, const char *val)
{
    if (val != NULL)
        setenv(name, val, 1);
    else
        unsetenv(name);
}
#endif

static void run_impl_suite(int impl, const uint8_t header[80], const uint8_t expected[32],
                           const uint8_t alt_header[80], const uint8_t blk125552[80],
                           const uint8_t blk125552_exp[32])
{
    check_hashes(impl, header);
    check_scans(impl, header, expected);
    check_historical_block(impl, blk125552, blk125552_exp, block_125552_nonce);
    check_group_rescan_all_hits(impl, header);
    check_scan_vectors_for_header(impl, header);
    check_scan_vectors_for_header(impl, alt_header);
    check_consecutive_nonce_scans(impl, header, 1);
    check_consecutive_nonce_scans(impl, alt_header, 0);
    check_multi_hit_and_abort(impl, header, expected, blk125552, blk125552_exp);
    check_random_headers_and_tails(impl);
    check_randomized_differential(impl);
}

int main(void)
{
    int has_neon = sha256d_impl_available(SHA256D_IMPL_NEON);
    int has_crypto = sha256d_impl_available(SHA256D_IMPL_ARMV8_CRYPTO);
    int best = has_crypto ? SHA256D_IMPL_ARMV8_CRYPTO :
               has_neon ? SHA256D_IMPL_NEON_HYBRID : SHA256D_IMPL_SCALAR;
    require(sha256d_best_impl() == best, best, "runtime implementation selection");
    if (!has_crypto)
        require(sha256d_crypto_variant_name() == NULL, best,
                "crypto variant name is NULL when SHA2 unavailable");

    uint8_t header[80], alt_header[80], blk125552[80], expected[32], blk125552_exp[32], actual[32];
    decode_hex(genesis_header, header, sizeof(header));
    decode_hex(genesis_digest, expected, sizeof(expected));
    decode_hex(block_125552_header, blk125552, sizeof(blk125552));
    decode_hex(block_125552_digest, blk125552_exp, sizeof(blk125552_exp));
    for (unsigned i = 0; i < sizeof(alt_header); ++i)
        alt_header[i] = (uint8_t)(i * 37 + 0x5a);
    sha256d_hash(header, sizeof(header), actual);
    require(memcmp(actual, expected, sizeof(actual)) == 0, best, "default genesis hash");
    sha256d_hash(blk125552, sizeof(blk125552), actual);
    require(memcmp(actual, blk125552_exp, sizeof(actual)) == 0, best, "default block 125552 hash");

    for (int impl = SHA256D_IMPL_SCALAR; impl <= SHA256D_IMPL_NEON_HYBRID; ++impl) {
        if (!sha256d_impl_available(impl)) {
            printf("%s: skipped (%s unavailable)\n",
                   sha256d_impl_name(impl),
                   impl == SHA256D_IMPL_ARMV8_CRYPTO ? "SHA2" : "ASIMD");
            check_hash(impl, header, sizeof(header), genesis_digest);
            continue;
        }
        run_impl_suite(impl, header, expected, alt_header, blk125552, blk125552_exp);
#if !defined(_WIN32) && defined(__aarch64__)
        if (impl == SHA256D_IMPL_ARMV8_CRYPTO) {
            static const char *const variants[] = {
                "baseline", "2way", "3way", "4way",
                "2way-early", "3way-early", "4way-early",
                "3way-asm", "3way-asm-r55",
                "3way-asm-s31", "3way-asm-s35",
                "3way-asm-s36", "3way-asm-s40",
                "3way-asm-v2", "3way-asm-s31-v2",
                "3way-asm-s35-v2", "3way-asm-s35-v3",
                "3way-asm-v4", "3way-asm-s31-v4",
                "3way-asm-s35-v3x", "3way-asm-s35-v4",
                "3way-asm-s31-r3", "3way-asm-s35-r3",
                "3way-asm-s36-r3", "3way-asm-s40-r3",
                "3way-asm-s44-r3",
                "4way-asm-s31-pp", "4way-asm-s35-pp",
                "4way-asm-s36-pp", "4way-asm-s40-pp",
                "4way-asm-s44-pp",
                "4way-asm-s36-pp2", "4way-asm-s40-pp2",
                "4way-asm-s41-pp2", "4way-asm-s42-pp2",
                "4way-asm-s44-pp2",
                "4way-asm-s36-pp3", "4way-asm-s40-pp3",
                "4way-asm-s41-pp3", "4way-asm-s42-pp3",
                "4way-asm-s43-pp3",
                "4way-asm-s40-pp4", "4way-asm-s41-pp4",
                "4way-asm-s42-pp4", "4way-asm-s43-pp4",
                "4way-asm-s44-pp4",
            };
            const char *saved_env = getenv("SHA256D_CRYPTO_VARIANT");
            char saved_copy[64] = {0};
            if (saved_env != NULL)
                snprintf(saved_copy, sizeof(saved_copy), "%s", saved_env);

            set_env_var("SHA256D_CRYPTO_VARIANT", NULL);
            const char *auto_var = sha256d_crypto_variant_name();
            require(auto_var != NULL && auto_var[0] != '\0', impl,
                    "autotune selects a valid crypto variant");
            require(strcmp(sha256d_crypto_variant_name(), auto_var) == 0, impl,
                    "autotune caches selected crypto variant");
            run_impl_suite(impl, header, expected, alt_header, blk125552, blk125552_exp);
            printf("crypto[auto -> %s]: passed\n", auto_var);

            for (size_t vi = 0; vi < sizeof(variants) / sizeof(*variants); ++vi) {
                set_env_var("SHA256D_CRYPTO_VARIANT", variants[vi]);
                const char *active = sha256d_crypto_variant_name();
                require(active != NULL && strcmp(active, variants[vi]) == 0, impl,
                        "SHA256D_CRYPTO_VARIANT override selects requested kernel");
                run_impl_suite(impl, header, expected, alt_header, blk125552, blk125552_exp);
                printf("crypto[%s]: passed\n", variants[vi]);
            }
            set_env_var("SHA256D_CRYPTO_VARIANT", "auto");
            require(strcmp(sha256d_crypto_variant_name(), auto_var) == 0, impl,
                    "auto returns cached autotuned crypto variant");
            set_env_var("SHA256D_CRYPTO_VARIANT", saved_env != NULL ? saved_copy : NULL);
        }
#endif
        printf("%s: passed\n", sha256d_impl_name(impl));
    }
    check_cross_impl_ranges(header, alt_header, has_neon, has_crypto);
    return EXIT_SUCCESS;
}
