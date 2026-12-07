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

static int impl_available(int impl)
{
    if (impl == SHA256D_IMPL_SCALAR)
        return 1;
#if defined(__linux__) && defined(__aarch64__)
    unsigned long hwcap = getauxval(AT_HWCAP);
    if (impl == SHA256D_IMPL_NEON)
        return (hwcap & HWCAP_ASIMD) != 0;
    if (impl == SHA256D_IMPL_ARMV8_CRYPTO)
        return (hwcap & HWCAP_SHA2) != 0;
#endif
    return 0;
}

static int bench(int impl, int threads, uint32_t count, const uint32_t midstate[8],
                 const uint8_t tail[16])
{
    uint8_t target[32] = {0}, hash[32];
    uint32_t nonce;
    double start = monotonic_seconds();
    if (start < 0.0) {
        fprintf(stderr, "monotonic clock unavailable\n");
        return 0;
    }
    uint64_t done = sha256d_scan_threaded(midstate, tail, 0, count, target, impl,
                                          threads, &nonce, hash);
    double end = monotonic_seconds();
    if (end < 0.0) {
        fprintf(stderr, "monotonic clock unavailable\n");
        return 0;
    }
    double elapsed = end - start;
    if (done != count || nonce != UINT32_MAX || elapsed <= 0) {
        fprintf(stderr, "%s (%d threads): invalid benchmark run\n", sha256d_impl_name(impl), threads);
        return 0;
    }
    printf("%6s  %d %s  %10.0f H/s  (%" PRIu64 " hashes in %.3f s)\n",
           sha256d_impl_name(impl), threads, threads == 1 ? "thread " : "threads",
           (double)done / elapsed, done, elapsed);
    return 1;
}

int main(int argc, char **argv)
{
    uint32_t count = 262144;
    if (argc == 2 && argv[1][0] >= '0' && argv[1][0] <= '9') {
        char *end;
        errno = 0;
        unsigned long long value = strtoull(argv[1], &end, 10);
        if (errno == 0 && *end == '\0' && value >= 4 && value <= UINT32_MAX)
            count = (uint32_t)value;
        else
            argc = 0;
    } else if (argc != 1) {
        argc = 0;
    }
    if (argc == 0) {
        fprintf(stderr, "usage: bench_sha256d [nonce-count (4..4294967295)]\n");
        return EXIT_FAILURE;
    }

    uint8_t header[80] = {1}, tail[16];
    uint32_t midstate[8];
    sha256d_midstate_from_header(header, midstate, tail);

    const char *env = run_environment();
    const char *note = "";
    if (strcmp(env, "qemu-aarch64") == 0)
        note = " [emulated; not Raspberry Pi 4 rates]";
    else if (strcmp(env, "raspberry-pi") != 0)
        note = " [not Raspberry Pi 4 rates]";

    int best = sha256d_best_impl();
    printf("SHA-256d midstate nonce scan (%s)%s, default backend: %s\n",
           env, note, sha256d_impl_name(best));

    for (int impl = SHA256D_IMPL_SCALAR; impl <= SHA256D_IMPL_ARMV8_CRYPTO; ++impl) {
        if (!impl_available(impl)) {
            printf("%6s: unavailable\n", sha256d_impl_name(impl));
            continue;
        }
        if (!bench(impl, 1, count, midstate, tail) || !bench(impl, 4, count, midstate, tail))
            return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
