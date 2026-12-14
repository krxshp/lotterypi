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

---

## Iteration 2 (starting from `02a59ea`)

### Disassembly Audit of Iteration 1 (`chunk_3way_early`) & Cortex-A76 Analysis
Inspecting the compiled assembly of Iteration 1's `chunk_3way_early` revealed four concrete Cortex-A76 bottlenecks:
1. **SLP auto-vectorization and ROB starvation at loop end**: The compiler auto-vectorized the 3-lane scalar Pass 2 round-60 early exit (`pass2_w60_k60_h7`, `pass2_d60_base`, `pass2_state7_from_efgh60`) into ~80 `zip1`/`zip2`/`ext`/`fmov`/`ushr`/`bsl`/`cmhi` instructions, creating a **122-instruction gap with zero `SHA256*` instructions** before the loop back-edge. On Cortex-A76 (128-entry ROB, 4-wide decode), a 122-instruction non-crypto tail takes ~31 cycles to decode and starves `V0` between groups.
2. **Sub-optimal `SHA256H`/`H2` and `SHA256SU0`/`SU1` interleaving**: Ordering `h0, h1, h2, h2_0, h2_1, h2_2` starts `h2_0` at `t=3` (4-cycle latency -> ready `t=7`), stalling the next quad's `h0` at `t=6` by 1 cycle per quad in schedule-free rounds (Pass 1 rounds 48..63, Pass 2 rounds 44..55). Likewise, back-to-back per-lane `sha256su0 -> sha256su1` incurred 2-cycle `SHA256SU0` dependency stalls.
3. **Avoidable `V0` crypto ops still present**: Pass 2 `W[28..31]` still executed `SHA256SU0(pad2_w3, w0)` on `V0` even though `pad2_w3 = {0, 0, 0, 256}` makes lanes 0..2 constants (`{0, 0, SIGMA0(256)}`) and only lane 3 (`256 + sigma0(W[16])`) depends on `W[16]`. Additionally, Pass 2 `W[56..59]` (`su0` + `su1`) and `SHA256H2(56..59)` (3 `V0` ops/nonce) can be offloaded to idle integer pipes.
4. **Compiler sensitivity**: Intrinsics scheduling varies significantly between Clang and GCC 14 on Debian 13 arm64 (Pi 5).

### Changes Implemented
1. **Hand-scheduled, software-pipelined AArch64 assembly kernels (`rpi5-8gb/native/gen_crypto_aarch64_asm.py` -> `rpi5-8gb/native/sha256d_crypto_aarch64.S`)**:
   - Compiled with `-mcpu=cortex-a76+crypto` in `rpi5-8gb/native/Makefile` while preserving baseline `-march=armv8-a -mgeneral-regs-only` on `sha256d.o` for safe `HWCAP_SHA2` fallback.
   - Reordered every quad to `h0, h2_0, h1, h2_1, h2, h2_2` (5-cycle separation > 4-cycle `SHA256H/H2` latency -> **zero tail bubbles** even without schedule ops) and every schedule step to `su0_0, su0_1, su0_2, su1_0, su1_1, su1_2` (3-cycle separation > 2-cycle `SHA256SU0` latency -> **zero schedule bubbles**).
   - Scheduled vector `ADD` (`w + k`) and `MOV` (`saved abcd`) onto `V1`/rename 2+ cycles ahead of `SHA256H/H2` using alternating `wkA`/`wkB` scratch registers; kept all 18 lane state vectors, 5 scratch vectors, and 9 constant vectors in `v0..v31` with **zero vector spills** and **zero GPR spills**.
   - Packed all round constants and pre-summed padding vectors into one 64-byte-aligned `.Lcrypto_k` table loaded via `ldp q, q`.
   - Replaced Pass 2 `W[28..31]` `SHA256SU0(pad2_w3, w0)` with scalar `256 + sigma0(W[16])` + lane-3 `INS` executed 15+ cycles before `SHA256SU1`, saving **1 `V0` op/nonce**.
   - Interleaved `w18`/`w19` nonce preparation inside Pass 1 rounds 4..7 (shrinking the max non-`V0` instruction gap from 122 to 30 instructions).
   - Software-pipelined the pure-GPR early-exit check of group `g - 1` evenly across the GPR-free Pass 1 (`rounds 16..63`) and Pass 2 (`rounds 16..55`) rounds of group `g` (split cleanly on the lane 1/lane 2 boundary so only the 3-bit `mask` register is live across Pass 2 early rounds), with a final epilogue check for group `groups - 1`.
2. **Two new selectable assembly variants (`SHA256D_CRYPTO_VARIANT`, ABI unchanged)**:
   - **`3way-asm`** (new default, **98.0 `V0` ops/nonce**): Pass 2 round-60 early exit in software-pipelined pure GPRs; 233.3 insns/nonce (**2.38 IPC** at `V0` saturation, **23% `M0`** pipe utilization — large headroom against frontend or shifter bottlenecks on Cortex-A76).
   - **`3way-asm-r55`** (selectable, **95.0 `V0` ops/nonce**): Stops `V0` after Pass 2 round 55 (additionally skips `W[56..59]` `su0`/`su1` and `SHA256H2(56..59)`), evaluating `W[56..60]` and partial rounds 56..60 in pure GPRs; 317.0 insns/nonce (**3.34 IPC**, **62% `M0`** utilization — lowest `V0` floor for real Pi 5 hardware comparison).
   - Preserved `baseline` and all Iteration 1 C variants (`2way`..`4way-early`) verbatim for side-by-side Pi 5 benchmarking.
3. **Chunk size & testing**:
   - Increased `SHA256D_CRYPTO_CHUNK_NONCES` from `1024` to `4096` (1,365 groups of 3 = 4,095 nonces per poll, ~0.17 ms on Pi 5) to further amortize chunk entry/epilogue and atomic stop polling.
   - Added chunk-boundary hit tests (`SHA256D_CRYPTO_CHUNK_NONCES - 4 .. +2`) to `rpi5-8gb/native/test_sha256d.c` and extended both `test_sha256d.c` and `bench_sha256d.c` to cover all 9 selectable variants.

### Static Pipeline Comparison (Cortex-A76 `V0` / `M0` / Decode)

| Kernel | Inner-loop insns/nonce | `V0` SHA2 ops/nonce | `M0` ops/nonce (% of `V0`) | IPC at `V0` rate | Max non-`V0` gap | Vector spills |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline` (`sha256d_nonces2_crypto`) | 207.5 | 105.5 | — | — | — | 3 (prologue) |
| `3way-early` (Iter 1 C intrinsics) | 227.0 | 99.0 | — | 2.29 | 122 (SLP tail) | 0 (3 reloads) |
| `3way-asm` (Iter 2 default) | 233.3 | **98.0** | 23.0 (23%) | 2.38 | **30** | **0** |
| `3way-asm-r55` (Iter 2 selectable) | 317.0 | **95.0** | 59.0 (62%) | 3.34 | **30** | **0** |

### Correctness Verification
- **AArch64 QEMU (`cortex-a76`, SHA2 enabled)**: `scalar`, `NEON`, `NEON+scalar`, and `crypto` (default `3way-asm` plus all 9 selectable variants: `baseline`, `2way`, `3way`, `4way`, `2way-early`, `3way-early`, `4way-early`, `3way-asm`, `3way-asm-r55`) all passed (genesis, block 125552, chunk boundaries, consecutive nonces, wraparound, odd tails, multi-hit + concurrent abort, 32-trial randomized differential vs scalar).
- **AArch64 QEMU (`HWCAP_SHA2` masked via `--wrap=getauxval`)**: `crypto` cleanly skipped (`SHA2 unavailable`), runtime dispatch selected `NEON+scalar`, and `scalar`, `NEON`, `NEON+scalar` all passed.
- **AArch64 `aarch64-linux-gnu` shared library (`libsha256d.so`)**: compiled and linked cleanly with `-Wall -Wextra` and zero warnings.
- **Windows native scalar + Python suite**: `test_sha256d.exe` (`scalar: passed`) and `python -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display` passed (`48/48`, 0 skips).
- **Script syntax check**: `bash -n rpi5-8gb/scripts/bench-pi5.sh` passed.

### Emulated Relative Signals (QEMU TCG — emulated, not real Pi 5 numbers)
Measured with `bench_sha256d --variants 1048576` under `qemu-system-aarch64 -M virt -cpu cortex-a76 -smp 4` (1,048,576 nonces per run). Because QEMU TCG emulates each `SHA256*` instruction via a C helper in-order without modeling Cortex-A76 out-of-order issue or 4-cycle `SHA256H` latency, these figures are **emulated, not real Pi 5 numbers**:

| Variant | 1T (emulated MH/s) | 1T vs baseline (emulated) | 4T (emulated MH/s) | 4T vs baseline (emulated) |
| --- | ---: | ---: | ---: | ---: |
| `baseline` | 1.369 | 1.00x | 4.813 | 1.00x |
| `2way` | 1.335 | 0.98x | 4.187 | 0.87x |
| `3way` | 1.313 | 0.96x | 4.821 | 1.00x |
| `4way` | 1.315 | 0.96x | 4.684 | 0.97x |
| `2way-early` | 1.400 | 1.02x | 5.161 | 1.07x |
| `3way-early` (Iter 1 default) | 1.417 | 1.03x | 4.864 | 1.01x |
| `4way-early` | 1.363 | 1.00x | 4.722 | 0.98x |
| `3way-asm` (Iter 2 default) | **1.441** (1.475 main pass) | **1.05x** (1.08x) | 4.840 (5.149 main pass) | 1.01x (1.07x) |
| `3way-asm-r55` | 1.394 | 1.02x | 4.800 | 1.00x |

### Ideas Evaluated and Deferred / Rejected in Iteration 2
1. **Offloading Pass 1 rounds 4..7 to scalar (`95 -> 93 V0 ops/nonce`)**: Rejected because adding ~75 integer ops (~22 `M0` ops) per nonce on top of `3way-asm-r55` pushes total instruction density to ~390 insns / 93 cycles (~4.2 IPC), exceeding Cortex-A76's 4-wide decode limit.
2. **4-way hand-scheduled assembly**: Rejected because 3-way with `h0, h2_0, h1, h2_1, h2, h2_2` and `su0_0..2, su1_0..2` already achieves zero `V0` latency bubbles across all rounds while keeping all 9 constant vectors live in registers (32/32 NEON regs), whereas 4-way consumes 24 state registers and forces constant reloads every group.
3. **`3way-asm-r55` as default over `3way-asm`**: Deferred until measured on real Pi 5 silicon via `scripts/bench-pi5.sh`. While `3way-asm-r55` lowers the `V0` floor from 98 to 95 cycles/nonce, its 3.34 IPC and 62% `M0` utilization carry higher sensitivity to frontend/uop-dispatch effects than `3way-asm` (2.38 IPC, 23% `M0`, fastest in QEMU TCG). Both are included and benchmarked side by side.

---

## Iteration 3 (starting from `a040ba0`)

### Cortex-A76 Microarchitectural Analysis
Re-checking the Cortex-A76 Software Optimization Guide and auditing Iteration 2's `3way-asm` and `3way-asm-r55` inner loops revealed three further opportunities:
1. **Integer rotate/logical throughput on Cortex-A76**: Unlike Cortex-A72, Cortex-A76 executes flag-free immediate-shifted logical ops (`EOR wD, wN, wM, ROR #imm` / `LSR #imm`) and single-register `ROR` (`EXTR` with `Rn == Rm`) at **1-cycle latency and 3/cycle throughput across all three integer pipes (`I0`, `I1`, `M0`)**, leaving integer ALUs ~82% idle during `3way-asm`.
2. **Cheaper `V0` offloading via software-pipelined Pass 1 schedule (`W[18..35]`)**: In `3way-asm-r55`, offloading Pass 2 `W[56..59]` + `SHA256H2(56..59)` saved 3 `V0` ops/nonce at a cost of ~84 extra instructions/nonce (~28 insns per saved `V0` op). By contrast, Pass 1's sparse schedule words `W[20..35]` depend **only on `nonce` (known 280+ cycles in advance)** and cost only ~16–18 instructions per saved `V0` op — while also eliminating all 9 Pass 1 `INS` (`mov v.s[0], w` / `mov v.d[1], x`) cross-domain transfers per group (each 5-cycle latency, 2 uops on `M + V`) and freeing two NEON constant registers (`v28`, `v30`) to hold `k_p1_wk4` and `k_p1_wk8` permanently.
3. **Loop-boundary & Pass 1 -> Pass 2 non-`V0` gaps**: In `3way-asm` and `3way-asm-r55`, the wrap-around gap between the final `sha256h2` of group `g` and the first `sha256h` of group `g + 1` was 47–48 instructions (~12 decode cycles). Software-pipelining Pass 1 `abcd4`, `efgh4`, and `W[16..35]` of group `g + 1` into a single-buffered L1D stack frame (reused safely once group `g` finishes reading `P1_BUF` at Pass 1 round 19), interleaving Pass 2 round-60 state stores into the final 3 `sha256h2` ops, interleaving Pass 1 lane-0 feed-forward into Pass 1 rounds 60..63, and spreading Pass 2 `W[28..31]` `fmov` + scalar `su0` across Quads 1–2 cuts the worst-case non-`V0` gap across the entire loop from **47–48 down to 15 instructions** (< 4 decode cycles).

### Changes Implemented
1. **Two new software-pipelined Pass 1 schedule-offloaded assembly kernels (`rpi5-8gb/native/gen_crypto_aarch64_asm.py` -> `rpi5-8gb/native/sha256d_crypto_aarch64.S`)**:
   - **`3way-asm-s31`** (`sha256d_c3_s31_r60_chunk_aarch64`, **95.0 `V0` ops/nonce**, **284.3 insns/nonce**, **2.99 IPC** at `V0` saturation, `max_non_v0_gap = 15`): Software-pipelines Pass 1 `a4, e4, W[18..31]` for group `g + 1` in pure GPRs (`w8..w17, w27, w28, w30`, zero spills), eliminating all 3 Pass 1 `SHA256SU1` ops/nonce and all 9 Pass 1 `INS` ops/group. Achieves the same 95.0 `V0` floor as `3way-asm-r55` with 33 fewer instructions/nonce and large decode headroom.
   - **`3way-asm-s35`** (`sha256d_c3_s35_r60_chunk_aarch64`, new default, **93.0 `V0` ops/nonce**, **318.3 insns/nonce**, **3.42 IPC** at `V0` saturation, `max_non_v0_gap = 15`): Additionally pipelines Pass 1 `W[32..35]` in pure GPRs (zero stack spills), eliminating Pass 1 `W[32..35]` `SHA256SU0` + `SHA256SU1` to reach **93.0 `V0` ops/nonce** (~5.4% lower `V0` floor than `3way-asm`, ~2.2% lower than `3way-asm-r55`, with ~15% decode headroom below Cortex-A76's 4-wide decode ceiling and ~46% of 8-uop dispatch capacity).
   - Preserved `baseline`, all Iteration 1 C variants, and both Iteration 2 assembly kernels (`3way-asm`, `3way-asm-r55`) verbatim for side-by-side Pi 5 benchmarking.
2. **Internal prep & setup cleanup (ABI `sha256d.h` unchanged)**:
   - Added internal `w32_base` to `struct sha256d_crypto_prep` (`rpi5-8gb/native/sha256d_internal.h`, `rpi5-8gb/native/sha256d_crypto.c`).
   - Skipped populating the 784-byte Pi 4 NEON/hybrid table (`sha256d_pi4_tables.inc`) in `init_midstate_ctx` (`rpi5-8gb/native/sha256d.c`) when running the `crypto` or `scalar` backend.
   - Extended `SHA256D_CRYPTO_VARIANT`, `test_sha256d.c`, and `bench_sha256d.c` (with aligned 20-char variant column) to test and benchmark all 11 selectable crypto variants.

### Static Pipeline Comparison (Cortex-A76 `V0` / Decode / Max Non-`V0` Gap)

| Kernel | Inner-loop insns/nonce | `V0` SHA2 ops/nonce | IPC at `V0` rate | Max non-`V0` gap (incl. wrap) | Pass 1 `INS` / group | Vector spills |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline` (`sha256d_nonces2_crypto`) | 207.5 | 105.5 | — | — | — | 3 (prologue) |
| `3way-early` (Iter 1 C intrinsics) | 227.0 | 99.0 | 2.29 | 122 | — | 0 (3 reloads) |
| `3way-asm` (Iter 2 default) | 233.3 | 98.0 | 2.38 | 47 | 9 | 0 |
| `3way-asm-r55` (Iter 2 deep) | 317.0 | 95.0 | 3.34 | 48 | 9 | 0 |
| `3way-asm-s31` (Iter 3 selectable) | 284.3 | **95.0** | **2.99** | **15** | **0** | **0** |
| `3way-asm-s35` (Iter 3 default) | 318.3 | **93.0** | **3.42** | **15** | **0** | **0** |

### Correctness Verification
- **AArch64 QEMU (`cortex-a76`, SHA2 enabled)**: `scalar`, `NEON`, `NEON+scalar`, and `crypto` (default `3way-asm-s35` plus all 11 selectable variants: `baseline`, `2way`, `3way`, `4way`, `2way-early`, `3way-early`, `4way-early`, `3way-asm`, `3way-asm-r55`, `3way-asm-s31`, `3way-asm-s35`) all passed (genesis, block 125552, chunk boundaries, consecutive nonces, wraparound, odd tails, multi-hit + concurrent abort, 32-trial randomized differential vs scalar).
- **AArch64 QEMU (`HWCAP_SHA2` masked via `--wrap=getauxval`)**: `crypto` cleanly skipped (`SHA2 unavailable`), runtime dispatch selected `NEON+scalar`, and `scalar`, `NEON`, `NEON+scalar` all passed.
- **AArch64 `aarch64-linux-gnu` shared library (`libsha256d.so`)**: compiled and linked cleanly with `-Wall -Wextra` and zero warnings.
- **Windows native scalar + Python suite**: `test_sha256d.exe` (`scalar: passed`) and `python -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display` with Windows native library passed (`48/48`, 0 skips).
- **Script syntax check**: `bash -n rpi5-8gb/scripts/bench-pi5.sh` passed.

### Emulated Relative Signals (QEMU TCG — emulated, not real Pi 5 numbers)
Measured with `bench_sha256d --variants 1048576` under `qemu-system-aarch64 -M virt -cpu cortex-a76 -smp 4` (1,048,576 nonces per run). Because QEMU TCG emulates each `SHA256*` instruction via a C helper in-order without modeling Cortex-A76 out-of-order issue, dual ASIMD pipes, or 4-cycle `SHA256H` latency, these figures are **emulated, not real Pi 5 numbers**:

| Variant | 1T (emulated MH/s) | 1T vs baseline (emulated) | 4T (emulated MH/s) | 4T vs baseline (emulated) |
| --- | ---: | ---: | ---: | ---: |
| `baseline` | 1.383 | 1.00x | 4.138 | 1.00x |
| `2way` | 1.259 | 0.91x | 4.169 | 1.01x |
| `3way` | 1.339 | 0.97x | 4.671 | 1.13x |
| `4way` | 1.351 | 0.98x | 4.718 | 1.14x |
| `2way-early` | 1.446 | 1.05x | 4.908 | 1.19x |
| `3way-early` | 1.453 | 1.05x | 4.406 | 1.06x |
| `4way-early` | 1.268 | 0.92x | 4.000 | 0.97x |
| `3way-asm` (Iter 2 default) | 1.456 | 1.05x | 4.912 | 1.19x |
| `3way-asm-r55` | 1.435 | 1.04x | 5.040 | 1.22x |
| `3way-asm-s31` | **1.483** | **1.07x** | 5.060 | 1.22x |
| `3way-asm-s35` (Iter 3 default) | 1.450 (1.570 main pass) | 1.05x (1.14x main pass) | **5.072** (5.140 main pass) | **1.23x** (1.24x main pass) |

### Ideas Evaluated and Deferred / Rejected in Iteration 3
1. **Offloading Pass 2 `W[16..19]` (`SU0`/`SU1`) to scalar**: Rejected because Pass 2's inputs (`W[0..7]`) are not produced until Pass 1 completes, leaving only 12–15 `V0` cycles before Pass 2 `W[20..23]` `SU1` consumes `W[16..19]`; computing 3 lanes of `W[16..19]` in scalar inside that window creates a ~5.6–6.6 IPC local burst that would stall Cortex-A76's 4-wide decode.
2. **Offloading Pass 1 `W[36..39]` (`3way-asm-s39`, 91 `V0` ops/nonce)**: Rejected because adding 4 full schedule words (~39 insns/nonce) pushes inner-loop density to ~357 insns / 91 cycles (**3.93 IPC**), right on Cortex-A76's 4.0 Mops/cycle decode ceiling where real fetch/branch effects would likely make it slower than `3way-asm-s35` (93 `V0` ops/nonce at 3.42 IPC).
3. **Concurrent full scalar SHA-256d nonce interleaved across 6–8 crypto groups**: Rejected in favor of Pass 1 schedule offloading because a full scalar SHA-256d nonce requires ~2,800 instructions per extra nonce (~28 insns per equivalent `V0` cycle saved, plus ~30 KiB code footprint), whereas software-pipelined Pass 1 `W[18..35]` offloading achieves the exact same ~93 cycles/nonce `V0` floor at only ~16–18 insns per saved `V0` op in a 3.7 KiB L1i loop.
4. **4-lane NEON `V1` schedule offloading**: Rejected because `V1` already runs ~64–70 vector `ADD`/`MOV` ops/nonce, all 32 NEON registers are live in 3-way crypto, and NEON lacks a single-instruction 32-bit rotate.
