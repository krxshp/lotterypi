#define _POSIX_C_SOURCE 200809L

#include "sha256d.h"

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

static int cpuinfo_mentions_qemu(void)
{
    FILE *file = fopen("/proc/cpuinfo", "r");
    if (file == NULL)
        return 0;

    int qemu = 0;
    char line[256];
    while (fgets(line, sizeof(line), file) != NULL) {
        if (strstr(line, "QEMU") != NULL || strstr(line, "qemu") != NULL) {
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
    if ((override != NULL && strcmp(override, "1") == 0) ||
        (prefix != NULL && *prefix != '\0') || cpuinfo_mentions_qemu())
        return "qemu";
#if defined(__aarch64__)
    return "native aarch64";
#else
    return "native host";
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
    printf("SHA-256d midstate nonce scan (%s)\n", run_environment());

    int best = sha256d_best_impl();
    for (int impl = SHA256D_IMPL_SCALAR; impl <= SHA256D_IMPL_ARMV8_CRYPTO; ++impl) {
        if (impl > best) {
            printf("%s: unavailable\n", sha256d_impl_name(impl));
            continue;
        }
        if (!bench(impl, 1, count, midstate, tail) || !bench(impl, 4, count, midstate, tail))
            return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
