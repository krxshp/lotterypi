#include "sha256d.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
        uint64_t expected_done = impl == SHA256D_IMPL_NEON ? 4 : lane + 1;
        require(done == expected_done && nonce == genesis_nonce &&
                memcmp(hash, expected, sizeof(hash)) == 0, impl, "genesis with stride and every lane");
    }

    done = sha256d_scan(midstate, tail, genesis_nonce - 6, 7, 1, target, impl, &nonce, hash);
    require(done == 7 && nonce == genesis_nonce && memcmp(hash, expected, sizeof(hash)) == 0,
            impl, "genesis after a complete vector batch");

    --target[31];
    memset(hash, 0xa5, sizeof(hash));
    done = sha256d_scan(midstate, tail, genesis_nonce, 1, 1, target, impl, &nonce, hash);
    require(done == 1 && nonce == UINT32_MAX && hash[0] == 0xa5, impl, "just below target");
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

        for (int impl = SHA256D_IMPL_NEON; impl <= SHA256D_IMPL_ARMV8_CRYPTO; ++impl) {
            if ((impl == SHA256D_IMPL_NEON && !has_neon) ||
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

int main(void)
{
    int has_neon = 0, has_crypto = 0;
#if defined(__linux__) && defined(__aarch64__)
    unsigned long hwcap = getauxval(AT_HWCAP);
    has_neon = (hwcap & HWCAP_ASIMD) != 0;
    has_crypto = (hwcap & HWCAP_SHA2) != 0;
#endif
    int best = has_crypto ? SHA256D_IMPL_ARMV8_CRYPTO :
               has_neon ? SHA256D_IMPL_NEON : SHA256D_IMPL_SCALAR;
    require(sha256d_best_impl() == best, best, "runtime implementation selection");

    uint8_t header[80], alt_header[80], expected[32], actual[32];
    decode_hex(genesis_header, header, sizeof(header));
    decode_hex(genesis_digest, expected, sizeof(expected));
    for (unsigned i = 0; i < sizeof(alt_header); ++i)
        alt_header[i] = (uint8_t)(i * 37 + 0x5a);
    sha256d_hash(header, sizeof(header), actual);
    require(memcmp(actual, expected, sizeof(actual)) == 0, best, "default genesis hash");

    for (int impl = SHA256D_IMPL_SCALAR; impl <= SHA256D_IMPL_ARMV8_CRYPTO; ++impl) {
        if ((impl == SHA256D_IMPL_NEON && !has_neon) ||
            (impl == SHA256D_IMPL_ARMV8_CRYPTO && !has_crypto)) {
            puts(impl == SHA256D_IMPL_NEON ? "NEON: skipped (ASIMD unavailable)" :
                                             "crypto: skipped (SHA2 unavailable)");
            check_hash(impl, header, sizeof(header), genesis_digest);
            continue;
        }
        check_hashes(impl, header);
        check_scans(impl, header, expected);
        check_scan_vectors_for_header(impl, header);
        check_scan_vectors_for_header(impl, alt_header);
        check_consecutive_nonce_scans(impl, header, 1);
        check_consecutive_nonce_scans(impl, alt_header, 0);
        printf("%s: passed\n", sha256d_impl_name(impl));
    }
    check_cross_impl_ranges(header, alt_header, has_neon, has_crypto);
    return EXIT_SUCCESS;
}
