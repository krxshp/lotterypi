# Raspberry Pi 5 SHA-256d Optimization Log

Target hardware: Raspberry Pi 5 (8 GB, Cortex-A76, 4 cores, AArch64, ARMv8 SHA2 crypto extensions, Debian 13 arm64 / GCC).

Real Pi 5 baseline measured on Dec 11 (`f60ae07` / `f389560`, 2.40 GHz stock):
- 1 thread (`crypto`): **16.361 MH/s** (~146.7 cycles/hash)
- 4 threads (`crypto`): **65.475 MH/s** (4.00x scaling)

> Note: All benchmark figures below recorded on the Windows build host were measured under QEMU system emulation (`qemu-system-aarch64 -M virt -cpu cortex-a76 -smp 4`, TCG software emulation) and are **emulated, not real Pi 5 numbers**. They serve as rough relative signals only; hardware speedups must be measured on the Pi 5 using `rpi5-8gb/scripts/bench-pi5.sh`.

---

## Iteration 1 (starting from `f389560`)

### Cortex-A76 Pipeline Analysis
On Cortex-A76, `SHA256H` / `SHA256H2` execute exclusively on vector pipeline `V0` with 4-cycle latency and 1/cycle throughput, while `SHA256SU0` / `SHA256SU1` execute on `V0` with 2-cycle latency and 1/cycle throughput. Vector `ADD` / `MOV` can execute on `V0` or `V1`, `UMOV` executes on `V1` (2-cycle latency), and the three integer ALU pipes (`I0`, `I1`, `M0`) remain mostly idle during SHA2 execution.

In the baseline `sha256d_nonces2_crypto`:
1. Every 2 nonces incurred a cross-TU call from `sha256d.c` into `sha256d_crypto.c`, callee-saved register spill/restore (`d8..d13`), atomic `stop`/`abort_flag` polling, and full reload of midstate, state3, and padding vectors.
2. Constant padding words in Pass 1 (`W[4..15]`) and Pass 2 (`W[8..15]`) still ran `vaddq` against `K` and 4 constant `SHA256SU0` instructions per nonce whose outputs are known constants (`{0x80000000,0,0,0}`, `{0,0,0,0}`, `{0,0,SIGMA0(640),w31_base}` in Pass 1; `{0x80000000,0,0,0}` in Pass 2).
3. Two-way interleaving leaves 2-cycle `V0` bubbles between quads in rounds 48..63 where no `SHA256SU0`/`SU1` instructions separate consecutive `SHA256H`/`SHA256H2` calls.
4. Pass 2 still executed `W[60..63]` schedule (`SHA256SU0` + `SHA256SU1`), `SHA256H(56..59)`, and `SHA256H2(60..63)` on `V0` even though Bitcoin target rejection only requires `state[7] = H7 + h_64 = H7 + e_61`.

### Changes Implemented
1. **Batched leaf chunk runners in `rpi5-8gb/native/sha256d_crypto.c`**:
   - Added leaf chunk loops (`chunk_2way`, `chunk_3way`, `chunk_4way`, `chunk_2way_early`, `chunk_3way_early`, `chunk_4way_early`) scanning up to 1024 nonces per chunk before polling `stop_flag`/`abort_flag`, eliminating per-pair call overhead, callee-saved spills, and per-pair atomic loads.
   - Preserved `sha256d_nonces2_crypto` verbatim as the selectable `baseline` variant.
   - Packed `(w18, w19)` into a single 64-bit lane insert (`vsetq_lane_u64`) and used pre-built base vectors for `abcd4`, `efgh4`, and `w16_19` (3 lane inserts per nonce, zero stack store-forwarding stalls).
2. **Constant-folded padding schedules and round constants**:
   - Pre-summed `W + K` constant vectors for Pass 1 rounds 4, 8, 12 and Pass 2 rounds 8, 12 (5 fewer vector adds per nonce).
   - Eliminated 4 constant `SHA256SU0` instructions per nonce (3 in Pass 1 rounds 4..15, 1 in Pass 2 rounds 8..11).
3. **Pass 2 early exit (`*-early` variants, 99.0 `V0` ops/nonce)**:
   - Standard `2way`/`3way`/`4way` variants explicitly skip `SHA256H(60..63)` and vector `efgh + init2_efgh` add on the hot path (103.0 `V0` ops/nonce).
   - Deep early-exit `2way-early`/`3way-early`/`4way-early` variants additionally skip Pass 2 `W[60..63]` schedule (`SHA256SU0` + `SHA256SU1`), `SHA256H(56..59)`, and `SHA256H2(60..63)` (saving 5 `V0` crypto ops/nonce, reaching **99.0 `V0` ops/nonce**). Using `h_60 = e_57 = d_56 + t1_56` from `SHA256H2(56..59)`, `d_60 = a_57 = (h_60 - d_56) + Sum0(a_56) + Maj(a_56, b_56, c_56)` and `state[7] = d_60 + h_60 + Sum1(e_60) + Ch(e_60, f_60, g_60) + W[60] + K[60] + H7` are evaluated on the idle integer ALU pipes. Any candidate passing `bswap32(state[7]) <= target_top` falls back to a `noinline` full single-nonce crypto evaluator for exact 256-bit target comparison.
4. **Runtime variant selection (ABI unchanged)**:
   - Kept `rpi5-8gb/native/sha256d.h` completely unchanged.
   - Added `SHA256D_CRYPTO_VARIANT` (`baseline`, `2way`, `3way`, `4way`, `2way-early`, `3way-early`, `4way-early`, or `auto`/unset -> `3way-early`).
   - Selected `3way-early` as the default: 99.0 `V0` ops/nonce, 0 stack stores and only 3 stack reloads in the 681-instruction inner loop (6.3 loads/nonce), ~1.67 cycles/nonce tail bubble overhead, and 18/32 live vector registers (low GCC spill risk on Pi 5).
5. **Threading, memory layout, and compiler flags**:
   - Cache-line aligned (`_Alignas(64)`) atomic fields in `struct scan_work` and `struct scan_thread` in `rpi5-8gb/native/sha256d.c` to prevent false sharing across cores.
   - Stack-allocated `struct scan_thread` for up to 8 worker threads (zero heap allocations in the 4-core hot scan path).
   - Added `-fno-plt -fomit-frame-pointer` for AArch64 C objects in `rpi5-8gb/native/Makefile` while preserving strict per-TU `-march`/`-mcpu` isolation for safe `HWCAP_SHA2` fallback.
6. **Tests and Pi 5 benchmark tooling**:
   - Added a 32-trial randomized differential test in `rpi5-8gb/native/test_sha256d.c` and ran the full native crypto test suite across all 7 selectable crypto variants.
   - Added `--variants` comparison mode with speedup summary table to `rpi5-8gb/native/bench_sha256d.c`.
   - Added `rpi5-8gb/scripts/bench-pi5.sh`.

### Disassembly Summary (`zig cc -target aarch64-linux-gnu -O3 -mcpu=cortex_a76+crypto`)

| Kernel | Inner-loop insns/nonce | `V0` SHA2 ops/nonce | Loads/nonce | Stack stores in inner loop | Stack reloads in inner loop |
| --- | ---: | ---: | ---: | ---: | ---: |
| `baseline` (`sha256d_nonces2_crypto`, excl. caller/poll) | 207.5 | 105.5 | 9.0 | 3 (prologue) | 0 |
| `2way` (`chunk_2way`) | 197.5 | 103.0 | 6.5 | 0 | 0 |
| `3way` (`chunk_3way`) | 194.3 | 103.0 | 5.3 | 0 | 0 |
| `4way` (`chunk_4way`) | 194.5 | 103.0 | 5.8 | 0 | 7 |
| `2way-early` (`chunk_2way_early`) | 232.5 | 99.0 | 7.0 | 0 | 1 |
| `3way-early` (`chunk_3way_early`, default) | 227.0 | 99.0 | 6.3 | 0 | 3 |
| `4way-early` (`chunk_4way_early`) | 231.2 | 99.0 | 8.8 | 2 (GPR) | 19 |

### Correctness Verification
- **AArch64 QEMU (`cortex-a76`, SHA2 enabled)**: `scalar`, `NEON`, `NEON+scalar`, and `crypto` (all 7 variants: `baseline`, `2way`, `3way`, `4way`, `2way-early`, `3way-early`, `4way-early`, plus default) all passed (genesis, block 125552, consecutive nonces, wraparound, odd tails, multi-hit + concurrent abort, 32-trial randomized differential vs scalar).
- **AArch64 QEMU (`HWCAP_SHA2` masked via `--wrap=getauxval`)**: `crypto` cleanly skipped (`SHA2 unavailable`), runtime dispatch selected `NEON+scalar`, and `scalar`, `NEON`, `NEON+scalar` all passed.
- **AArch64 `aarch64-linux-gnu` shared library (`libsha256d.so`)**: built cleanly with `-Wall -Wextra` and zero warnings.
- **Windows native scalar + Python suite**: `test_sha256d.exe` (`scalar: passed`) and `python -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display` passed (`48/48`, 0 skips).
- **Script syntax check**: `bash -n rpi5-8gb/scripts/bench-pi5.sh` passed.

### Emulated Relative Signals (QEMU TCG — emulated, not real Pi 5 numbers)
Measured with `bench_sha256d --variants 1048576` under `qemu-system-aarch64 -M virt -cpu cortex-a76 -smp 4` (1,048,576 nonces per run). Because QEMU TCG emulates each `SHA256*` instruction via a C helper and does not model Cortex-A76 out-of-order issue or 4-cycle `SHA256H` latency, these figures are **emulated, not real Pi 5 numbers**:

| Variant | 1T (emulated MH/s) | 1T vs baseline (emulated) | 4T (emulated MH/s) | 4T vs baseline (emulated) |
| --- | ---: | ---: | ---: | ---: |
| `baseline` | 1.389 | 1.00x | 4.209 | 1.00x |
| `2way` | 1.253 | 0.90x | 4.372 | 1.04x |
| `3way` | 1.193 | 0.86x | 3.910 | 0.93x |
| `4way` | 1.259 | 0.91x | 4.472 | 1.06x |
| `2way-early` | 1.407 | 1.01x | 4.708 | 1.12x |
| `3way-early` (default) | 1.431 (1.468 in main pass) | 1.03x (1.06x) | 4.209 (4.922 in main pass) | 1.00x (1.17x) |
| `4way-early` | 1.397 | 1.01x | 4.277 | 1.02x |

### Ideas Tried That Did Not Help (or Were Rejected)
1. **Cross-TU `-flto` across `sha256d.o` and `sha256d_crypto.o`**: Rejected because `sha256d.o` must remain baseline `-march=armv8-a -mgeneral-regs-only` for safe `HWCAP_SHA2` fallback; moving the chunk loop inside `sha256d_crypto.c` achieves full hot-loop inlining with zero risk of ISA leakage.
2. **Hoisting round constants outside the inner loop without a pointer barrier**: Initially caused LLVM LICM to copy 256+ bytes of read-only round constants onto a 656-byte stack frame and reload them via 23–39 `[sp, #...]` loads per group (plus 5–7 vector spills in 4-way). Keeping separate `kp1`/`kp2` pointers with an empty asm barrier inside the loop eliminated all vector spills across 2-way, 3-way, and 4-way and cut stack reloads to 0–3 in 2-way/3-way.
3. **4-way deep early-exit as default**: While `4way-early` eliminates all `V0` tail bubbles theoretically, its 24 live state vectors plus scalar early-exit intermediates caused 2 GPR spills and 19 stack reloads even under Clang, creating higher spill risk under GCC on the Pi 5. Kept selectable as `4way-early` for hardware measurement, while defaulting to spill-free `3way-early`.

### How to Test and Benchmark on the Pi 5
```sh
cd rpi5-8gb
make -C native CC=gcc all test
python3 -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display
sudo bash scripts/bench-pi5.sh 16000000
```
