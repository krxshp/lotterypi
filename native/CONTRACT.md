# Lottery Pi native hasher contract

Keep native/sha256d.h as the public ABI. Do not rename exported functions or change their prototypes.

## Implementations

- SHA256D_IMPL_SCALAR (0): portable C11 reference. Must match hashlib.sha256(sha256(data)).digest() for any length.
- SHA256D_IMPL_NEON (1): four-way AArch64 NEON nonce scanner with a scalar tail. Correctness identical to scalar.
- SHA256D_IMPL_ARMV8_CRYPTO (2): optional SHA-256 via ARMv8 Crypto extensions (SHA256H / SHA256H2 / SHA256SU0 / SHA256SU1) for chips that actually implement SHA2 (for example Raspberry Pi 5 / Cortex-A76). Compile with -march=armv8-a+crypto. Runtime-detect with getauxval(AT_HWCAP) and HWCAP_SHA2; on Raspberry Pi 4 (BCM2711) and under qemu without crypto, the bit is clear and sha256d_best_impl() must not return 2.
- SHA256D_IMPL_NEON_HYBRID (3): 13-way dual-issue NEON+scalar hybrid for Cortex-A72 (Raspberry Pi 4). Each group scans eight NEON lanes and five scalar lanes. Remaining nonces use the four-way NEON scanner and scalar tail. This is the default runtime path when ASIMD is present and SHA2 is absent. Correctness identical to scalar.

sha256d_best_impl() returns 2 if crypto is present, else 3 if NEON is present, else 0.

## Midstate and target

Bitcoin header is 80 bytes. Midstate is the SHA-256 chaining value after the first 64-byte chunk. The remaining 16 bytes (tail) include the nonce in the last 4 bytes, little-endian.

Target comparison matches lottery_miner/bitcoin.py hash_meets_target: target_be is share_target.to_bytes(32, "big"); compare hash[31-i] vs target_be[i].

## Genesis self-test

80-byte genesis header (hex):

0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c

SHA-256d digest (raw, not display-reversed):

6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000

Display block hash (byte-reversed):

000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f

Nonce is 2083236893 (0x1dac2b7c). sha256d_scan with that midstate, a target that only this nonce meets (or the genesis target), stride 1, must find this nonce and digest. All three implementations must agree with each other and with the scalar reference on this vector and on a short set of SHA-256d messages (empty, "abc", 80-byte random, 100-byte message).

## Build

Makefile in native/:

- CC ?= aarch64-linux-gnu-gcc
- CFLAGS include -O3 -std=c11 -Wall -Wextra -fPIC
- Crypto/NEON objects compiled with the right -march
- Targets: libsha256d.so, test_sha256d, bench_sha256d
- `make test` runs test_sha256d (under qemu-aarch64 if the binary is aarch64 and the host is not)
- `make bench` runs a hashrate benchmark (midstate nonce loop, 1 thread and 4 threads) and prints H/s per implementation. When the run is under qemu, the binary should say so (detect qemu via /proc or an env such as QEMU_LD_PREFIX / environment you also document). On a real Pi it should say "Raspberry Pi" or "native aarch64".

The native build uses C11, AArch64 assembly, and pthreads for the threaded scan. It has no third-party SHA library dependency. Run `python3 native/gen_aarch64_asm.py` to regenerate the checked-in assembly. Keep the public header ctypes-friendly, including the `uint32_t[8]` midstate and `uint8_t[16]` tail.

## Out of scope for the hasher tree

Do not edit lottery_miner/*.py, README.md, systemd units, or NeoPixel/OLED code. Only files under native/ (and native/.gitignore if useful).
