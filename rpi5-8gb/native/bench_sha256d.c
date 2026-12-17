#define _POSIX_C_SOURCE 200809L

#include "sha256d.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#endif
#if defined(__linux__) && defined(__aarch64__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

static int contains_icase(const char *haystack, const char *needle)
{
    size_t nlen = strlen(needle);
    if (nlen == 0)
        return 1;
    for (const char *p = haystack; *p != '\0'; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            ++i;
        if (i == nlen)
            return 1;
    }
    return 0;
}

#if defined(__linux__)
static int file_contains_icase(const char *path, const char *needle)
{
    FILE *file = fopen(path, "r");
    if (file == NULL)
        return 0;
    int found = 0;
    char line[256];
    while (fgets(line, sizeof(line), file) != NULL) {
        if (contains_icase(line, needle)) {
            found = 1;
            break;
        }
    }
    fclose(file);
    return found;
}

static int is_raspberry_pi(void)
{
    return file_contains_icase("/proc/device-tree/model", "raspberry pi") ||
           file_contains_icase("/sys/firmware/devicetree/base/model", "raspberry pi") ||
           file_contains_icase("/proc/cpuinfo", "raspberry pi");
}
#endif

static int cpuinfo_mentions_qemu(void)
{
    FILE *file = fopen("/proc/cpuinfo", "r");
    if (file == NULL)
        return 0;

    int qemu = 0;
    char line[256];
    while (fgets(line, sizeof(line), file) != NULL) {
        if (contains_icase(line, "qemu")) {
            qemu = 1;
            break;
        }
#if defined(__aarch64__)
        /* Linux user-mode emulation can expose the host's /proc/cpuinfo. */
        if (strncmp(line, "vendor_id", 9) == 0) {
            qemu = 1;
            break;
        }
#endif
    }
    fclose(file);
    return qemu;
}

static const char *run_environment(void)
{
    const char *override = getenv("SHA256D_QEMU");
    const char *prefix = getenv("QEMU_LD_PREFIX");
    const char *qcpu = getenv("QEMU_CPU");
    if ((override != NULL && strcmp(override, "1") == 0) ||
        (prefix != NULL && *prefix != '\0') ||
        (qcpu != NULL && *qcpu != '\0') ||
        cpuinfo_mentions_qemu())
        return "qemu-aarch64";
#if defined(_WIN32)
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
    return "windows-x86";
#else
    return "windows";
#endif
#elif defined(__linux__)
    if (is_raspberry_pi())
        return "raspberry-pi";
#if defined(__x86_64__) || defined(__i386__)
    return "linux-x86";
#elif defined(__aarch64__)
    return "linux-aarch64";
#else
    return "linux";
#endif
#elif defined(__aarch64__)
    return "native-aarch64";
#else
    return "native-host";
#endif
}

static double monotonic_seconds(void)
{
#if defined(_WIN32)
    LARGE_INTEGER freq, counter;
    if (!QueryPerformanceFrequency(&freq) || !QueryPerformanceCounter(&counter) ||
        freq.QuadPart <= 0)
        return -1.0;
    return (double)counter.QuadPart / (double)freq.QuadPart;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1.0;
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
#endif
}

static double bench_rate(int impl, int threads, uint32_t count, const uint32_t midstate[8],
                         const uint8_t tail[16], const char *label)
{
    uint8_t target[32] = {0}, hash[32];
    uint32_t nonce;
    double start = monotonic_seconds();
    if (start < 0.0) {
        fprintf(stderr, "monotonic clock unavailable\n");
        return -1.0;
    }
    uint64_t done = sha256d_scan_threaded(midstate, tail, 0, count, target, impl,
                                          threads, &nonce, hash);
    double end = monotonic_seconds();
    if (end < 0.0) {
        fprintf(stderr, "monotonic clock unavailable\n");
        return -1.0;
    }
    double elapsed = end - start;
    if (done != count || nonce != UINT32_MAX || elapsed <= 0) {
        fprintf(stderr, "%s (%d threads): invalid benchmark run\n", label, threads);
        return -1.0;
    }
    double rate = (double)done / elapsed;
    printf("%25s  %d %s  %10.0f H/s  (%6.3f MH/s, %" PRIu64 " hashes in %.3f s)\n",
           label, threads, threads == 1 ? "thread " : "threads",
           rate, rate * 1e-6, done, elapsed);
    return rate;
}

static int bench(int impl, int threads, uint32_t count, const uint32_t midstate[8],
                 const uint8_t tail[16])
{
    return bench_rate(impl, threads, count, midstate, tail, sha256d_impl_name(impl)) > 0.0;
}

int main(int argc, char **argv)
{
    uint32_t count = 262144;
    int show_variants = 0;
    int crypto_only = 0;
    int bad_args = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--variants") == 0) {
            show_variants = 1;
        } else if (strcmp(argv[i], "--crypto-only") == 0) {
            crypto_only = 1;
        } else if (argv[i][0] >= '0' && argv[i][0] <= '9') {
            char *end;
            errno = 0;
            unsigned long long value = strtoull(argv[i], &end, 10);
            if (errno == 0 && *end == '\0' && value >= 4 && value <= UINT32_MAX)
                count = (uint32_t)value;
            else
                bad_args = 1;
        } else {
            bad_args = 1;
        }
    }
    if (bad_args) {
        fprintf(stderr, "usage: bench_sha256d [--variants] [--crypto-only] [nonce-count (4..4294967295)]\n");
        return EXIT_FAILURE;
    }

    uint8_t header[80] = {1}, tail[16];
    uint32_t midstate[8];
    sha256d_midstate_from_header(header, midstate, tail);

    const char *env = run_environment();
    const char *note = "";
    if (strcmp(env, "qemu-aarch64") == 0)
        note = " [emulated, not real Pi 5 numbers]";
    else if (strcmp(env, "raspberry-pi") != 0)
        note = " [non-Pi host rates]";

    int best = sha256d_best_impl();
    const char *active_var = sha256d_crypto_variant_name();
    if (active_var != NULL) {
        printf("SHA-256d midstate nonce scan (%s)%s, default backend: %s (variant: %s)\n",
               env, note, sha256d_impl_name(best), active_var);
    } else {
        printf("SHA-256d midstate nonce scan (%s)%s, default backend: %s\n",
               env, note, sha256d_impl_name(best));
    }

    for (int impl = SHA256D_IMPL_SCALAR; impl <= SHA256D_IMPL_NEON_HYBRID; ++impl) {
        if (crypto_only && impl != SHA256D_IMPL_ARMV8_CRYPTO)
            continue;
        if (!sha256d_impl_available(impl)) {
            printf("%18s: unavailable\n", sha256d_impl_name(impl));
            continue;
        }
        if (!bench(impl, 1, count, midstate, tail) || !bench(impl, 4, count, midstate, tail))
            return EXIT_FAILURE;
    }

#if !defined(_WIN32)
    if (show_variants && sha256d_impl_available(SHA256D_IMPL_ARMV8_CRYPTO)) {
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
        const size_t nvars = sizeof(variants) / sizeof(*variants);
        double rate1[64] = {0}, rate4[64] = {0};

        const char *saved_env = getenv("SHA256D_CRYPTO_VARIANT");
        char saved_copy[64] = {0};
        if (saved_env != NULL)
            snprintf(saved_copy, sizeof(saved_copy), "%s", saved_env);

        unsetenv("SHA256D_CRYPTO_VARIANT");
        const char *autotuned = sha256d_crypto_variant_name();
        if (autotuned == NULL)
            autotuned = "unknown";

        printf("\nAuto-tuner selected crypto variant: %s\n", autotuned);
        printf("\nARMv8 SHA2 crypto variants (%s)%s:\n", env, note);
        size_t best1 = 0, best4 = 0;
        for (size_t i = 0; i < nvars; ++i) {
            char label[32];
            snprintf(label, sizeof(label), "crypto[%s]", variants[i]);
            setenv("SHA256D_CRYPTO_VARIANT", variants[i], 1);
            rate1[i] = bench_rate(SHA256D_IMPL_ARMV8_CRYPTO, 1, count, midstate, tail, label);
            rate4[i] = bench_rate(SHA256D_IMPL_ARMV8_CRYPTO, 4, count, midstate, tail, label);
            if (rate1[i] <= 0.0 || rate4[i] <= 0.0)
                return EXIT_FAILURE;
            if (rate1[i] > rate1[best1])
                best1 = i;
            if (rate4[i] > rate4[best4])
                best4 = i;
        }
        if (saved_env != NULL)
            setenv("SHA256D_CRYPTO_VARIANT", saved_copy, 1);
        else
            unsetenv("SHA256D_CRYPTO_VARIANT");

        printf("\nSummary vs baseline%s:\n", note);
        printf("%-20s %10s %10s %10s %10s  %s\n",
               "Variant", "1T MH/s", "1T vs base", "4T MH/s", "4T vs base", "Note");
        for (size_t i = 0; i < nvars; ++i) {
            const char *tag = (strcmp(variants[i], autotuned) == 0) ? "auto-tuned" : "";
            printf("%-20s %10.3f %9.2fx %10.3f %9.2fx  %s\n",
                   variants[i],
                   rate1[i] * 1e-6, rate1[i] / rate1[0],
                   rate4[i] * 1e-6, rate4[i] / rate4[0],
                   tag);
        }
        printf("\nAuto-tuner picked:    %s\n", autotuned);
        printf("Fastest variant (1T): %s (%.3f MH/s, %.2fx vs baseline)\n",
               variants[best1], rate1[best1] * 1e-6, rate1[best1] / rate1[0]);
        printf("Fastest variant (4T): %s (%.3f MH/s, %.2fx vs baseline)\n",
               variants[best4], rate4[best4] * 1e-6, rate4[best4] / rate4[0]);
    }
#else
    (void)show_variants;
#endif
    return EXIT_SUCCESS;
}
