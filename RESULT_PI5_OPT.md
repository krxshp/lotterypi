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

---

## Iteration 4 (starting from `720afee`)

### Cortex-A76 Microarchitectural Audit of Iteration 3 (`3way-asm-s35`)
Auditing Iteration 3's generated `3way-asm-s31` and `3way-asm-s35` inner loops against Cortex-A76's LSU, 128-entry ROB, and 4-wide decode frontend exposed four concrete bottlenecks plus a path below 93 `V0` ops/nonce:
1. **Cross-width store-to-load forwarding hazards**: At the end of Iteration 3's loop, 128-bit/64-bit vector stores (`stp q0, q1`, `str q4`, `stp d5, d3`) wrote `R60_BUF`, and **18 instructions later** (still inside Cortex-A76's 128-entry ROB and store queue) `r60_check` issued mismatched-width 32-bit/64-bit scalar loads (`ldp w8, w9`, `ldr w10, [sp, #60]`, `ldr w11, [sp, #40]`), triggering store-to-load forwarding stalls/replays. Similarly, `P1_BUF` lane 2 `W[32..35]` was written via two 64-bit `stp w, w` ~95 instructions before the next iteration's 128-bit `ldr q14`.
2. **Loop-boundary store burst**: Nine consecutive vector stores (`stp q, q`, `str q`, `stp d, d` x 3 = 12 store-pipe cycles) sat back-to-back at the loop wrap immediately before five `ldp q, q` loads.
3. **Uneven local IPC spikes**: Uniform `V0`-count interleaving ignored local crypto instruction density, placing scalar chunks across schedule-free Pass 1 rounds 48..63 + feed-forward and spiking 30-cycle sliding-window IPC to **4.27–4.57** (above Cortex-A76's 4-wide decode ceiling) while schedule quads (1.58 crypto insns/`V0`) sat underfilled.
4. **Cheap scalar `SHA256SU0`-only offloading (`W[36..39]` and `W[40..43]`)**: During `p1_prep`, `W[20..24]` and `W[24..28]` are already live in GPRs. Computing `su0(W[20..23], W[24..27])` (for `W[36..39]`) and `su0(W[24..27], W[28..31])` (for `W[40..43]`) in pure GPRs requires **zero extra loads, zero register spills, and only 18 instructions per saved `V0` op** (saving 1 `V0` op/nonce each -> **92.0** and **91.0 `V0` ops/nonce**).

### Changes Implemented
1. **Hazard-free unified scheduling, hoisted stores, and decode-weighted interleaving in `rpi5-8gb/native/gen_crypto_aarch64_asm.py` -> `rpi5-8gb/native/sha256d_crypto_aarch64.S`**:
   - Reworked `p2_early` scalar `W[28..31]` `su0` to touch only `w27` and `w30`, and structured `p1_prep` into `w27`/`w30`-clean atomic chunks so `p1_prep` + `r60_check` interleave cleanly across the unified `p1_rest + p2_early + p2_head` region.
   - Scheduled all 3 `p1_prep` lanes first and `r60_check` second so `P1_BUF` drains **169–293 instructions** before `p1_read` and `R60_BUF` drains **596–797 instructions** (`s31`/`s35`/`s36`) or **88 instructions** (`s40`) before `r60_check`, verified automatically by a static intra-loop and wrap-around hazard checker in the generator.
   - Hoisted lane 0 (`str q4`, `stp d5, d3`) and lane 1 (`str q10`, `stp d11, d9`) `R60_BUF` stores into Pass 2 rounds 44..55 once `r60_check` finishes reading each lane, cutting the loop-boundary burst from 9 stores (12 store cycles) to 2 `stp q, q` (4 store cycles) and shrinking `max_non_v0_gap` from **15 down to 11** across all four pipelined kernels.
   - Added smoothed 6-`V0`-slot **decode-capacity-weighted interleaving**, dropping peak 30-`V0`-cycle sliding-window IPC across every pipelined kernel (`s31`: 3.80 -> 3.27, `s35`: 4.27 -> 3.87, `s36`: 4.57 -> 4.13, `s40`: 4.80 -> 4.40).
   - Trimmed 9 redundant instructions/group from `p1_prep` via a loop-invariant centered `P1_BUF` pointer `x29` (eliminating 3x `add x29`), hoisting `add w1, w1, w24` once before lane 0 (eliminating 3x `add`), and keeping `w5 = w32_base` in register by spilling `x5` (`groups_done`) in the frame (eliminating 3x `ldr w30`).
2. **Two new selectable `V0`-lowered assembly variants (`SHA256D_CRYPTO_VARIANT`, ABI `sha256d.h` unchanged)**:
   - **`3way-asm-s36`** (`sha256d_c3_s36_r60_chunk_aarch64`, new default, **92.0 `V0` ops/nonce**, 333.3 insns/nonce, **3.62 IPC@V0**, `max_gap=11`, `r60_gap=797`, `p1_gap=239`, 4.0 KiB loop): pipelines Pass 1 `W[18..35]` + `su0(W[20..23], W[24..27])` in pure GPRs, eliminating Pass 1 `W[36..39]` `SHA256SU0` with ~9.5% decode headroom below 4.0 IPC and zero store-forwarding hazards.
   - **`3way-asm-s40`** (`sha256d_c3_s40_r60_chunk_aarch64`, selectable, **91.0 `V0` ops/nonce**, 351.3 insns/nonce, **3.86 IPC@V0**, `max_gap=11`, `r60_gap=88`, `p1_gap=169`): additionally offloads Pass 1 `su0(W[24..27], W[28..31])` for `W[40..43]`, exposing the full `98 -> 95 -> 93 -> 92 -> 91 V0 ops/nonce` frontier for real Pi 5 silicon benchmarking via `scripts/bench-pi5.sh`.
   - Upgraded `3way-asm-s31` and `3way-asm-s35` with the same hazard-free unified schedule, hoisted stores, and trimmed `p1_prep`, while preserving `baseline`, all C variants, `3way-asm`, and `3way-asm-r55` verbatim.
   - Extended `test_sha256d.c` and `bench_sha256d.c` to cover all 13 selectable crypto variants.

### Static Pipeline Comparison (Cortex-A76 `V0` / Decode / Hazards)

| Kernel | Insns/nonce | `V0` ops/nonce | IPC@`V0` | Max 30-`V0` IPC | Max non-`V0` gap | `R60` / `P1` store->load gap | Spills |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| `baseline` (`sha256d_nonces2_crypto`) | 207.5 | 105.5 | — | — | — | — | 3 (prologue) |
| `3way-early` (Iter 1 C intrinsics) | 227.0 | 99.0 | 2.29 | — | 122 | — | 0 (3 reloads) |
| `3way-asm` (Iter 2) | 233.3 | 98.0 | 2.38 | — | 47 | — | 0 |
| `3way-asm-r55` (Iter 2) | 317.0 | 95.0 | 3.34 | — | 48 | — | 0 |
| `3way-asm-s31` (Iter 4 upgraded) | 282.3 | 95.0 | 2.97 | **3.27** | **11** | **596 / 293** | 0 |
| `3way-asm-s35` (Iter 4 upgraded) | 315.3 | 93.0 | 3.39 | **3.87** | **11** | **730 / 256** | 0 |
| `3way-asm-s36` (Iter 4 default) | 333.3 | **92.0** | **3.62** | **4.13** | **11** | **797 / 239** | 0 |
| `3way-asm-s40` (Iter 4 selectable) | 351.3 | **91.0** | **3.86** | **4.40** | **11** | **88 / 169** | 0 |

### Correctness Verification
- **AArch64 QEMU (`cortex-a76`, SHA2 enabled)**: `scalar`, `NEON`, `NEON+scalar`, and `crypto` (default `3way-asm-s36` plus all 13 selectable variants: `baseline`, `2way`, `3way`, `4way`, `2way-early`, `3way-early`, `4way-early`, `3way-asm`, `3way-asm-r55`, `3way-asm-s31`, `3way-asm-s35`, `3way-asm-s36`, `3way-asm-s40`) all passed (genesis, block 125552, chunk boundaries, consecutive nonces, wraparound, odd tails, multi-hit + concurrent abort, 32-trial randomized differential vs scalar).
- **AArch64 QEMU (`HWCAP_SHA2` masked via `--wrap=getauxval`)**: `crypto` cleanly skipped (`SHA2 unavailable`), runtime dispatch selected `NEON+scalar`, and `scalar`, `NEON`, `NEON+scalar` all passed.
- **AArch64 `aarch64-linux-gnu` shared library (`libsha256d.so`)**: compiled and linked cleanly with `-Wall -Wextra` and zero warnings.
- **Windows native scalar + Python suite**: `test_sha256d.exe` (`scalar: passed`) and `python -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display` with Windows native library passed (`48/48`, 0 skips).
- **Script syntax check**: `bash -n rpi5-8gb/scripts/bench-pi5.sh` passed.

### Emulated Relative Signals (QEMU TCG — emulated, not real Pi 5 numbers)
Measured with `bench_sha256d --variants 1048576` under `qemu-system-aarch64 -M virt -cpu cortex-a76 -smp 4` (1,048,576 nonces per run). Because QEMU TCG executes instructions serially without modeling Cortex-A76 out-of-order issue, dual ASIMD pipes, 4-cycle `SHA256H` latency, or LSU store-forwarding stalls, these figures are **emulated, not real Pi 5 numbers**:

| Variant | 1T (emulated MH/s) | 1T vs baseline (emulated) | 4T (emulated MH/s) | 4T vs baseline (emulated) |
| --- | ---: | ---: | ---: | ---: |
| `baseline` | 1.233 | 1.00x | 4.247 | 1.00x |
| `2way` | 1.411 | 1.14x | 4.817 | 1.13x |
| `3way` | 1.386 | 1.12x | 4.828 | 1.14x |
| `4way` | 1.329 | 1.08x | 4.664 | 1.10x |
| `2way-early` | 1.409 | 1.14x | 4.946 | 1.16x |
| `3way-early` | 1.435 | 1.16x | 4.793 | 1.13x |
| `4way-early` | 1.375 | 1.11x | 4.803 | 1.13x |
| `3way-asm` | 1.410 | 1.14x | 4.991 | 1.18x |
| `3way-asm-r55` | 1.397 | 1.13x | 4.825 | 1.14x |
| `3way-asm-s31` | 1.386 | 1.12x | 4.964 | 1.17x |
| `3way-asm-s35` | 1.393 | 1.13x | 4.871 | 1.15x |
| `3way-asm-s36` (Iter 4 default) | 1.370 (1.438 main pass) | 1.11x (1.17x main pass) | 4.698 (**5.017** main pass) | 1.11x (**1.18x** main pass) |
| `3way-asm-s40` | 1.249 | 1.01x | 4.707 | 1.11x |

### Ideas Evaluated and Rejected in Iteration 4
1. **Offloading a third `SHA256SU0` (`su0_44` -> 90 `V0` ops/nonce)**: Rejected because adding another 18 instructions/nonce pushes inner-loop density to ~369 insns / 90 cycles (**4.10 IPC**), exceeding Cortex-A76's 4.0 instructions/cycle decode ceiling.
2. **Pre-adding `K[16..19]` into `P1_BUF` in scalar**: Rejected because raw `W[18]`/`W[19]` remain live in GPRs for `W[20..35]`, so adding `K[18..19]` in scalar costs more instructions than a single `V1` `add vWKA.4s, vW0.4s, vKA.4s`.
3. **Combining `s31` + `r55` (92 `V0` ops/nonce)**: Rejected because `r55` costs ~28 instructions per saved `V0` op (~366 insns / 92 cycles = 3.98 IPC), whereas `3way-asm-s36` achieves the same 92 `V0` ops/nonce floor at only 333.3 insns/nonce (**3.62 IPC**).
4. **Offloading Pass 2 `W[20..23]` `SHA256SU0` to scalar**: Rejected because it lies on the tight Pass 1 -> Pass 2 critical path (12 cycles) and requires extracting/reinserting 4 lanes across the vector/GPR boundary.

---

## Campaign 2 — Round 1 (starting from `e7efc53`)

### Motivation & Root-Cause Findings
1. **Unmeasured hardware ranking across the Cortex-A76 Pareto frontier**: Static `V0` op counting alone cannot guarantee which kernel wins on real Raspberry Pi 5 silicon under Debian 13 GCC (`3way-asm` at 98 `V0` ops / 2.38 IPC vs `s31`/`s35`/`s36`/`s40` at 95–91 `V0` ops / 2.97–3.86 IPC vs `r55` vs C intrinsics `2way-early`/`3way-early`/`4way-early`), and QEMU TCG does not model Cortex-A76 out-of-order pipes.
2. **Real Pi 5 `BatchSizer` stall in `rpi5-8gb/lottery_miner/workers.py`**: `BatchSizer` initialized batches at `262,144` nonces, capped `max_batch_size` at `64,000,000`, and ignored any measurement with `elapsed < 0.005` s. On a real Pi 5 hashing at 65.5–80+ MH/s, `262,144` nonces finishes in **3.3–4.0 ms (< 5 ms)**, causing `BatchSizer.observe()` to silently drop every observation and stay permanently stuck at `262,144` nonces (~250–300 full C/pthread spawn-pin-join + Python callback round-trips per second instead of 0.5/s).
3. **Cache-line alignment and chunk amortization**: `struct sha256d_crypto_prep` (128 B) and `struct sha256d_midstate_ctx` were 16-byte aligned rather than 64-byte cache-line aligned, hot assembly loops used `.p2align 4` instead of `.p2align 6`, and `SHA256D_CRYPTO_CHUNK_NONCES = 4096` polled atomics and ran software-pipeline epilogues every ~0.2 ms per core.

### Changes Implemented
1. **Deterministic-safe runtime crypto auto-tuner (`rpi5-8gb/native/sha256d.c`, `rpi5-8gb/native/sha256d.h`)**:
   - Added one-time, thread-safe (`pthread_once`) calibrated startup auto-tuning across the 9 top ARMv8 SHA2 candidates (`3way-asm`, `3way-asm-r55`, `3way-asm-s31`, `3way-asm-s35`, `3way-asm-s36`, `3way-asm-s40`, `2way-early`, `3way-early`, `4way-early`) using pure 64-bit integer `CLOCK_MONOTONIC` nanoseconds (respecting `-mgeneral-regs-only` on `sha256d.o`).
   - Runs a Bitcoin genesis self-test on every candidate before acceptance (multi-group stride-1 exact hit, 1-ULP top-word false-positive rejection, and stride-3 odd-tail exact hit); disqualified kernels are skipped, with `3way-asm-s36` and `baseline` as fallbacks.
   - Warms up the CPU frequency governor, calibrates `trial_nonces` (~8 ms/pass, multiple of 12, clamped to `[8196, 262140]`), runs symmetric forward + reverse passes (~145 ms total) pinned briefly to CPU 0 (restoring affinity afterward), takes the best-of-2 elapsed time per candidate, and caches the winner in-process.
   - `SHA256D_CRYPTO_VARIANT` always overrides auto-tune immediately (without running the microbenchmark when an explicit variant is requested); `auto`/`autotune`/`default`/unset selects the cached auto-tuned kernel; `SHA256D_AUTOTUNE_VERBOSE=1` prints per-candidate rates to `stderr`.
   - Added backwards-compatible query symbol `sha256d_crypto_variant_name()` to `sha256d.h` (all existing prototypes untouched) and wired optional reporting into `lottery_miner/native_hash.py`, `lottery_miner/pool_miner.py`, and `lottery_miner/workers.py`.
2. **Fixed Pi 5 `BatchSizer` stall (`rpi5-8gb/lottery_miner/workers.py`, `rpi5-8gb/tools/test_native_hash.py`)**:
   - Raised `initial_batch_size` from `262,144` to `1,048,576` (~15 ms on Pi 5) and `max_batch_size` from `64,000,000` to `512,000,000` (so 2.0 s batches reach ~150M+ nonces at 75+ MH/s instead of clamping at 64M).
   - Lowered the reliable elapsed floor from `5 ms` to `0.5 ms` and added a 4x step-up path for sub-0.5 ms batches so fast CPUs can never stall.
   - Added unit tests covering Pi 5 75 MH/s calibration from a 262K batch, sub-0.5 ms step-up, and `NativeHasher.crypto_variant_name()`.
3. **Memory/loop alignment, chunk sizing, and service docs**:
   - Aligned `struct sha256d_crypto_prep` and `struct sha256d_midstate_ctx` to 64 bytes (`_Alignas(64)`).
   - Aligned all assembly crypto functions and hot inner loops in `gen_crypto_aarch64_asm.py` -> `sha256d_crypto_aarch64.S` to 64 bytes (`.p2align 6`).
   - Increased `SHA256D_CRYPTO_CHUNK_NONCES` from `4096` to `16384` (~0.8–0.9 ms per core on Pi 5, 4x less chunk epilogue / atomic poll overhead while preserving sub-millisecond abort latency).
   - Added documented optional comments for `SHA256D_CRYPTO_VARIANT`, `CPUSchedulingPolicy=batch`, and `performance` CPU governor in `rpi5-8gb/systemd/lottery-miner-pi5.service` without forcing risky settings.
4. **Upgraded Pi 5 benchmark & tests (`bench_sha256d.c`, `test_sha256d.c`, `scripts/bench-pi5.sh`)**:
   - `bench_sha256d --variants` now reports what the auto-tuner selected, marks it in the summary table vs `baseline`, and prints explicit `Auto-tuner picked`, `Fastest variant (1T)`, and `Fastest variant (4T)` lines.
   - `scripts/bench-pi5.sh` prints the active CPU governor and runs `SHA256D_AUTOTUNE_VERBOSE=1 bench_sha256d --variants`.
   - `test_sha256d.c` verifies auto-tune selection, in-process caching, explicit env-var overrides across all 13 variants, and `NULL` return when `HWCAP_SHA2` is masked.

### Correctness Verification
- **AArch64 QEMU (`cortex-a76`, SHA2 enabled)**: `PI5_TEST_STATUS crypto=0 fallback=0 bench=0` — `scalar`, `NEON`, `NEON+scalar`, and `crypto` (auto-tuned default plus all 13 explicit variants: `baseline`, `2way`, `3way`, `4way`, `2way-early`, `3way-early`, `4way-early`, `3way-asm`, `3way-asm-r55`, `3way-asm-s31`, `3way-asm-s35`, `3way-asm-s36`, `3way-asm-s40`) all passed genesis, block 125552, chunk boundaries (`16384`), wraparound, odd tails, threaded multi-hit + concurrent abort, and 32-trial randomized differential vs scalar.
- **AArch64 QEMU (`HWCAP_SHA2` masked via `--wrap=getauxval`)**: `crypto` cleanly skipped (`SHA2 unavailable`), `sha256d_crypto_variant_name()` returned `NULL`, runtime dispatch selected `NEON+scalar`, and `scalar`, `NEON`, `NEON+scalar` all passed.
- **AArch64 `aarch64-linux-gnu` shared library (`libsha256d.so`)**: built cleanly with `-Wall -Wextra` and zero warnings.
- **Windows native scalar + Python suite**: `test_sha256d.exe` (`scalar: passed`, zero warnings) and `python -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display` passed (`49/49`, 5 skips for unavailable local `.so`).
- **Script syntax check**: `bash -n rpi5-8gb/scripts/bench-pi5.sh` passed.

### Emulated Relative Signals (QEMU TCG — emulated, not real Pi 5 numbers)
Measured with `bench_sha256d --variants 1048576` under `qemu-system-aarch64 -M virt -cpu cortex-a76 -smp 4` (1,048,576 nonces per run). Because QEMU TCG executes instructions serially without modeling Cortex-A76 out-of-order issue, dual ASIMD pipes, or 4-cycle `SHA256H` latency, these figures are **emulated, not real Pi 5 numbers**:

| Variant | 1T (emulated MH/s) | 1T vs baseline (emulated) | 4T (emulated MH/s) | 4T vs baseline (emulated) | Note |
| --- | ---: | ---: | ---: | ---: | --- |
| `baseline` | 1.126 | 1.00x | 3.668 | 1.00x | |
| `2way` | 1.079 | 0.96x | 3.758 | 1.02x | |
| `3way` | 1.145 | 1.02x | 4.274 | 1.17x | |
| `4way` | 1.264 | 1.12x | 4.235 | 1.15x | |
| `2way-early` | 1.328 | 1.18x | 4.465 | 1.22x | |
| `3way-early` | 1.306 | 1.16x | 4.401 | 1.20x | |
| `4way-early` | 1.269 | 1.13x | 4.369 | 1.19x | |
| `3way-asm` | **1.429** | **1.27x** | **4.849** | **1.32x** | auto-tuned |
| `3way-asm-r55` | 1.366 | 1.21x | 4.627 | 1.26x | |
| `3way-asm-s31` | 1.356 | 1.20x | 4.439 | 1.21x | |
| `3way-asm-s35` | 1.404 | 1.25x | 4.522 | 1.23x | |
| `3way-asm-s36` | 1.364 | 1.21x | 3.982 | 1.09x | |
| `3way-asm-s40` | 1.015 | 0.90x | 3.369 | 0.92x | |

### Honest Risk Notes
- **Emulated vs real hardware**: In QEMU TCG, `3way-asm` measured fastest (and the auto-tuner accurately picked `3way-asm` in the 1M benchmark run), whereas on real Cortex-A76 silicon with dual LSU pipes and 4-wide out-of-order issue, the `s31`/`s35`/`s36`/`s40` kernels have a lower `V0` cycle floor (91–95 vs 98 cycles/nonce). Real Pi 5 measurement via `sudo bash scripts/bench-pi5.sh` is required to confirm which kernel wins on silicon.
- **Auto-tuner noise under transient load**: If the Pi 5 is heavily loaded by another process during the ~145 ms startup probe, best-of-2 8 ms passes could still mis-rank two kernels that are within ~1–2% of each other. Users who want a fixed choice after running `scripts/bench-pi5.sh` can pin `SHA256D_CRYPTO_VARIANT=<variant>` in the systemd unit.
- **1-thread probe vs 4-thread steady state**: The auto-tuner benchmarks on 1 pinned core to avoid thread-spawn noise; because all kernels fit inside private 64 KiB L1I/L1D caches and Pi 5 scales linearly (4.00x) across 4 cores, 1T ranking is expected to match 4T ranking, though 4-core thermal/frequency throttling could narrow margins slightly.

---

## Campaign 2 — Round 2 (starting from `df9cbae`)

### Cortex-A76 Pipeline Findings
Auditing the Iteration 4 / Round 1 assembly loops against the Arm Cortex-A76 Software Optimization Guide revealed three untapped microarchitectural opportunities:
1. **Idle `V1` shift/permute capacity alongside saturated `V0` crypto pipe**: On Cortex-A76, all four SHA-256 instructions (`SHA256H`, `SHA256H2`, `SHA256SU0`, `SHA256SU1`) issue exclusively on `V0` (1/cycle), while ASIMD immediate shifts (`USHR`, `SLI`) execute exclusively on `V1` (2-cycle latency, 1/cycle) and `EXT`/`EOR`/`ADD` dual-issue on `V0`/`V1`. Every 3-way schedule quad executes 12 `V0` ops and only 6 non-crypto vector ops (`3x mov` + `3x add`), leaving 6 `V1` cycles idle per schedule quad (~32 spare `V1` cycles/nonce). By reloading the three Pass 2 early-padding constants (`v27`, `v29`, `v31`) once per group before Pass 2 (`ldr q27` + `ldp q29, q31`, 0.67 loads/nonce), those three vector registers become free scratch registers across Pass 1 rounds 16..47 and Pass 2 rounds 12..59. Offloading individual lanes of `SHA256SU0` onto `V1` (`ext`, `ushr #7/#18/#3`, `sli #25/#14`, `eor`, `eor` precomputed during the preceding quad + in-place `add` in the target quad, then issuing that lane's `SHA256SU1` first so the remaining two `V0` `SHA256SU0` ops keep a 3-cycle gap to `SHA256SU1`) saves **1 `V0` op for only +8 instructions** (2.25x more decode-efficient than scalar GPR `su0` at +18 instructions + 2 stores + 1 load, with zero GPR or store-forwarding overhead).
2. **Schedule-free `LDP Q, Q` 7-cycle load latency stalls**: On Cortex-A76, Q-form `LDP q, q` has 7-cycle latency (vs 5 cycles for single `LDR q`). In schedule-free quads (`Pass 1 Q4..15`, `Q52..63`, `Pass 2 Q44..55`), issuing `ldp qKA, qKB` right before lane 2's `sha256h` leaves only ~2 cycles before the next quad's `add vWKA, vW, vKA` consumes `KA`. Because `KA` is dead throughout every `KB` quad and vice versa, splitting those schedule-free loads into early `ldr qKA` / `ldr qKB` at the start of the preceding quad hides 100% of load latency even in-order.
3. **Pass 1 -> Pass 2 transition bubble and redundant `MOV`s**: The previous kernels emitted 11 consecutive non-`V0` vector ops between Pass 1 Quad 60..63 and Pass 2 Quad 0..3, and copied `V_INIT2_ABCD` into `vSAVED` 3 times per group even though `q25` (`V_INIT2_ABCD`) can be passed directly as the read-only `Qn` operand of `SHA256H2`. Early-loading `K0/K4` before Pass 1 lane 1 finishes, removing all 3 Pass 2 Quad 0 `mov vSAVED` ops, and interleaving lane 1/2 feed-forward with Pass 2 Quad 0 removes the Pass 1 -> Pass 2 `V0` gap.

### Changes Implemented
1. **Four new `V1`-offloaded AArch64 assembly kernels (`rpi5-8gb/native/gen_crypto_aarch64_asm.py` -> `rpi5-8gb/native/sha256d_crypto_aarch64.S`)**:
   - **`3way-asm-v2`** (`sha256d_c3_v2_r60_chunk_aarch64`, **96.0 `V0` ops/nonce**, 249.0 insns/nonce, **2.59 IPC@`V0`**, `V1=87.0/n`, `r60_gap=156`): Zero-`P1_BUF` upgrade to `3way-asm` with 6 `V1-su0` lanes (-2.0 `V0`/n), early `K` loads, zero-gap Pass 1->2, hoisted `R60_BUF` saves, and hazard-free `r60_check` interleaving (eliminating `3way-asm`'s 18-insn store-forwarding hazard).
   - **`3way-asm-s31-v2`** (`sha256d_c3_s31_v2_r60_chunk_aarch64`, **93.0 `V0` ops/nonce**, 299.0 insns/nonce, **3.22 IPC@`V0`**, `V1=79.0/n`, `max_gap=10`, `r60_gap=629`, `p1_gap=307`): Matches `s35`'s 93.0 `V0` floor with 16.3 fewer instructions/nonce and 0.24 lower peak 30-`V0` sliding-window IPC (3.63 vs 3.87).
   - **`3way-asm-s35-v2`** (`sha256d_c3_s35_v2_r60_chunk_aarch64`, **91.0 `V0` ops/nonce**, 332.0 insns/nonce, **3.65 IPC@`V0`**, `V1=79.0/n`, `max_gap=10`, `r60_gap=772`, `p1_gap=274`, new static fallback): Matches `s40`'s 91.0 `V0` floor with 19.3 fewer instructions/nonce, 0.33 lower peak 30-`V0` IPC (4.07 vs 4.40), 772-insn `R60_BUF` wrap gap (vs `s40`'s 88), and 12 cycles/nonce of `V1` headroom.
   - **`3way-asm-s35-v3`** (`sha256d_c3_s35_v3_r60_chunk_aarch64`, **90.0 `V0` ops/nonce**, 340.0 insns/nonce, **3.78 IPC@`V0`**, `V1=88.0/n`, `max_gap=10`, `r60_gap=769`, `p1_gap=284`): Offloads 9 `V1-su0` lanes (4 in Pass 1 + 5 in Pass 2 = -3.0 `V0`/n) to break the 90-cycle `V0` barrier while still using 11.3 fewer instructions/nonce and lower IPC than `s40`.
   - All 13 prior variants (`baseline` through `3way-asm-s40`) preserved verbatim and selectable via `SHA256D_CRYPTO_VARIANT` (17 selectable variants total; ABI `sha256d.h` unchanged).
2. **2-stage tournament runtime auto-tuner (`rpi5-8gb/native/sha256d.c`)**:
   - Expanded the genesis-verified candidate set to all 13 top kernels (all 10 assembly kernels plus `2way-early`, `3way-early`, `4way-early`).
   - Upgraded single-stage probing to a 2-stage tournament within the same ~150 ms startup budget: Stage 1 screens all 13 candidates (~3 ms/pass, forward + reverse, best-of-2) to select the top 4 finalists, and Stage 2 runs a longer runoff (~8 ms/pass, forward + reverse, best-of-2) among the top 4 to cleanly separate close kernels on real Pi 5 silicon.
3. **Compiler loop alignment (`rpi5-8gb/native/Makefile`) & tooling (`test_sha256d.c`, `bench_sha256d.c`)**:
   - Added `-falign-functions=64` on AArch64 C objects and `-falign-loops=64` on `sha256d_crypto.o` (verified warning-free with both GCC-compatible flags and Zig/Clang).
   - Extended `test_sha256d.c` and `bench_sha256d.c` (widened label column to 24 chars) to cover all 17 selectable variants.

### Static Pipeline Comparison (Cortex-A76 `V0` / `V1` / Decode / Hazards)

| Kernel | Insns/nonce | `V0` ops/nonce | `V1` ops/nonce | IPC@`V0` | Max 30-`V0` IPC | Max non-`V0` gap | `R60` / `P1` gap |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `3way-asm` | 233.3 | 98.0 | ~62 | 2.38 | — | 47 | — |
| `3way-asm-v2` (new) | 249.0 | **96.0** | 87.0 | **2.59** | 4.27 | 35 | **156 / —** |
| `3way-asm-s31` | 282.3 | 95.0 | ~60 | 2.97 | 3.27 | 11 | 596 / 293 |
| `3way-asm-s35` | 315.3 | 93.0 | ~60 | 3.39 | 3.87 | 11 | 730 / 256 |
| `3way-asm-s31-v2` (new) | 299.0 | **93.0** | 79.0 | **3.22** | **3.63** | **10** | **629 / 307** |
| `3way-asm-s36` | 333.3 | 92.0 | ~60 | 3.62 | 4.13 | 11 | 797 / 239 |
| `3way-asm-s40` | 351.3 | 91.0 | ~60 | 3.86 | 4.40 | 11 | 88 / 169 |
| `3way-asm-s35-v2` (new fallback) | 332.0 | **91.0** | 79.0 | **3.65** | **4.07** | **10** | **772 / 274** |
| `3way-asm-s35-v3` (new) | 340.0 | **90.0** | 88.0 | **3.78** | **4.17** | **10** | **769 / 284** |

### Correctness Verification
- **AArch64 QEMU (`cortex-a76`, SHA2 enabled)**: `PI5_TEST_STATUS crypto=0 fallback=0 bench=0` — `scalar`, `NEON`, `NEON+scalar`, and `crypto` (auto-tuned default plus all 17 explicit variants: `baseline`, `2way`, `3way`, `4way`, `2way-early`, `3way-early`, `4way-early`, `3way-asm`, `3way-asm-r55`, `3way-asm-s31`, `3way-asm-s35`, `3way-asm-s36`, `3way-asm-s40`, `3way-asm-v2`, `3way-asm-s31-v2`, `3way-asm-s35-v2`, `3way-asm-s35-v3`) all passed genesis, block 125552, chunk boundaries, wraparound, odd tails, threaded multi-hit + concurrent abort, and 32-trial randomized differential vs scalar.
- **AArch64 QEMU (`HWCAP_SHA2` masked via `--wrap=getauxval`)**: `crypto` cleanly skipped (`SHA2 unavailable`), `sha256d_crypto_variant_name()` returned `NULL`, runtime dispatch selected `NEON+scalar`, and `scalar`, `NEON`, `NEON+scalar` all passed.
- **AArch64 `aarch64-linux-gnu` shared library (`libsha256d.so`)**: built cleanly with `-Wall -Wextra` and zero warnings (including `-falign-functions=64 -falign-loops=64` check).
- **Windows native scalar + Python suite**: native scalar `test_sha256d` (`scalar: passed`, zero warnings) and `python -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display` passed (`49/49`, 5 skips for unavailable local `.so`).
- **Script syntax check**: `bash -n rpi5-8gb/scripts/bench-pi5.sh` passed.

### Emulated Relative Signals (QEMU TCG — emulated, not real Pi 5 numbers)
Measured with `bench_sha256d --variants 1048576` under `qemu-system-aarch64 -M virt -cpu cortex-a76 -smp 4` (1,048,576 nonces per run). Because QEMU TCG executes instructions in software without modeling Cortex-A76 out-of-order issue, dual `V0`/`V1` pipes, or `SHA256*` latencies, these figures are **emulated, not real Pi 5 numbers**:

| Variant | 1T (emulated MH/s) | 1T vs baseline (emulated) | 4T (emulated MH/s) | 4T vs baseline (emulated) | Note |
| --- | ---: | ---: | ---: | ---: | --- |
| `baseline` | 1.270 | 1.00x | 4.247 | 1.00x | |
| `2way` | 1.304 | 1.03x | 3.979 | 0.94x | |
| `3way` | 1.083 | 0.85x | 3.690 | 0.87x | |
| `4way` | 0.992 | 0.78x | 3.564 | 0.84x | |
| `2way-early` | 1.141 | 0.90x | 3.923 | 0.92x | |
| `3way-early` | 1.032 | 0.81x | 3.594 | 0.85x | |
| `4way-early` | 0.980 | 0.77x | 3.476 | 0.82x | |
| `3way-asm` | 1.178 | 0.93x | 4.054 | 0.95x | |
| `3way-asm-r55` | 1.235 | 0.97x | 4.401 | 1.04x | |
| `3way-asm-s31` | 1.355 | 1.07x | 4.515 | 1.06x | |
| `3way-asm-s35` | 1.351 | 1.06x | 4.673 | 1.10x | |
| `3way-asm-s36` | 1.247 | 0.98x | 4.152 | 0.98x | |
| `3way-asm-s40` | 1.349 | 1.06x | 4.344 | 1.02x | |
| `3way-asm-v2` | 1.308 | 1.03x | 4.058 | 0.96x | |
| `3way-asm-s31-v2` | 1.329 | 1.05x | 4.401 | 1.04x | |
| `3way-asm-s35-v2` | 1.329 | 1.05x | 4.267 | 1.00x | |
| `3way-asm-s35-v3` | **1.395** | **1.10x** | **4.680** | **1.10x** | auto-tuned |

### Honest Risk Notes
- **QEMU TCG bias toward `V1-su0`**: In QEMU TCG, `SHA256SU0` calls a software helper whereas NEON `ushr`/`sli`/`eor` translate to host SIMD ops, so QEMU naturally favors `3way-asm-s35-v3` (which also matched the auto-tuner's selection in the 1M run). On real Cortex-A76 silicon, `V1` saturation in `s35-v3` (`88 V1` vs `90 V0`, and back-to-back `V1-su0` in Pass 2 Quads 32..43) could cause minor `V1`/issue-queue contention if `EXT`/`EOR`/`ADD` compete with `V0`; `3way-asm-s35-v2` (`91 V0`, `79 V1`), `3way-asm-s31-v2` (`93 V0`, `79 V1`, 3.22 IPC), and `3way-asm-v2` (`96 V0`, zero `P1_BUF`) cover every point along the real-silicon trade-off curve so the startup auto-tuner selects whichever actually runs fastest on Pi 5.
- **L1I footprint**: Adding 4 kernels increases `.text` size of `libsha256d.so` by ~16 KiB, but each individual hot loop remains ~3.0–4.1 KiB (well inside Cortex-A76's private 64 KiB L1I cache).
- **Real Pi 5 verification still required**: Hardware hashrate and winner confirmation must be measured on the Pi 5 with `sudo bash scripts/bench-pi5.sh 16000000`.

---

## Campaign 2 — Round 3 (starting from `75d6b40`)

### Cortex-A76 Latency & Dependency Audit
Auditing the Round 2 assembly loops instruction-by-instruction against Cortex-A76 execution latencies (4-cycle `SHA256H/H2`, 2-cycle vector `ADD`/`EOR`/`EXT`/`USHR`/`SLI`, 7-cycle `LDP q, q` vs 5-cycle `LDR q`) exposed four hidden `V0` latency bubbles and a path below 90 `V0` ops/nonce:
1. **Schedule-free `WKA` RAW bubbles (6–7 cycles/group)**: Across schedule-free quad transitions (Pass 1 `Q16->20` in `s35`, `Q48->52->56->60`, and Pass 2 `Q44->48->52->56`), reusing `WKA` for both lane 2 of quad `q` and lane 0 of quad `q+1` forced `add vWKA, vNW0, vNK` to wait until after `sha256h2(lane 2)` (`t=5`), delaying `vWKA` until `t=7` while quad `q+1`'s `sha256h(lane 0)` wanted to issue at `t=6`. Alternating `(WKA, WKB)` parity across schedule-free quads lets `add vWK1, vNW0, vNK` issue at `t=4` (into the already-dead alternate register), arriving at `t=6` with zero bubble.
2. **Pass 1 -> Pass 2 chained-`ADD` bubble (2 cycles/group)**: Computing `w0 = a + midstate_abcd` (2 cycles) followed by `WKA = w0 + K0` (2 cycles) chained 4 cycles after Pass 1 `Q60` `sha256h(lane 0)` (4 cycles -> `t=8`), leaving a 2-cycle `V0` gap after Pass 1 `Q60` `sha256h2(lane 2)` (`t=5`). Precomputing `midstate_abcd_k0[4] = midstate_abcd + K[0..3]` once in `struct sha256d_crypto_prep` lets `WKA = a0 + midstate_abcd_k0` issue in a single 2-cycle `ADD` at `t=4`, arriving at `t=6` with zero `V0` bubble.
3. **Schedule-quad `LDP q, q` & `WKA` preload timing + `V1-su0` bursts**: Issuing `ldp qKA, qKB` at `t=4` (7-cycle latency -> `t=11`) and `add vWKA, vNW0, vNK` right before the final `sha256su1` (`t=10/11` -> ready `t=12/13`) stalled the next quad's `sha256h(lane 0)`, while packing all 8 `emit_v1_sigma0` instructions into the 5-cycle schedule tail created `V1` issue bursts and delayed `vVSIG` into the next quad. Hoisting `ldp qKA, qKB` to `t=2` (right after `add vWKA, vW2, vK`, ready `t=9`), hoisting `add vWKA, vNW0, vNK` before `su1[1]` (`t=9` -> ready `t=11`), and spreading the 8 `emit_v1_sigma0` ops across cycles `0..9` removes all dependency stalls and flattens `V1` issue rate.
4. **Pass 2 `Q56..59` (`p2_tail`) `ADD` stalls**: Pre-loading `K56` into `v29` during `Q48..51` and precomputing all three `w2 + K56` vectors into `v31`, `v18`, `v29` during `Q52..55` eliminates all vector `ADD`s from `p2_tail`.

### Changes Implemented
1. **Four new zero-bubble Round 3 AArch64 assembly kernels (`rpi5-8gb/native/gen_crypto_aarch64_asm.py` -> `rpi5-8gb/native/sha256d_crypto_aarch64.S`, `sha256d_internal.h`, `sha256d_crypto.c`)**:
   - Added internal `midstate_abcd_k0[4]` at offset 128 in 64-byte-aligned `struct sha256d_crypto_prep` (public ABI `sha256d.h` unchanged).
   - **`3way-asm-v4`** (`sha256d_c3_v4_r60_chunk_aarch64`, **94.0 `V0` ops/nonce**, 265.7 insns/nonce, **2.83 IPC@`V0`**, `r60_gap=176`): Zero-`P1_BUF` + 12 spread `V1-su0` lanes + all zero-bubble scheduling fixes; strictly lower `V0`, IPC, and store traffic than `3way-asm-s31`.
   - **`3way-asm-s31-v4`** (`sha256d_c3_s31_v4_r60_chunk_aarch64`, **91.0 `V0` ops/nonce**, 315.7 insns/nonce, **3.47 IPC@`V0`**, `win30=3.80`, `r60_gap=674`, `p1_gap=330`, new static fallback): Matches `s35-v2` and `s40`'s 91.0 `V0` floor with 16–36 fewer instructions/nonce and peak 30-`V0` sliding-window IPC strictly below 4.0 across the entire loop.
   - **`3way-asm-s35-v3x`** (`sha256d_c3_s35_v3x_r60_chunk_aarch64`, **90.0 `V0` ops/nonce**, 340.7 insns/nonce, **3.79 IPC@`V0`**, `r60_gap=819`, `p1_gap=246`): Zero-bubble upgrade to `s35-v3` with 9 `V1-su0` lanes scheduled without any 3-in-a-row `V1` quads.
   - **`3way-asm-s35-v4`** (`sha256d_c3_s35_v4_r60_chunk_aarch64`, **89.0 `V0` ops/nonce**, 348.7 insns/nonce, **3.92 IPC@`V0`**, `r60_gap=812`, `p1_gap=279`): Breaks below 90 `V0` ops/nonce by combining `s35` with 12 spread `V1-su0` lanes while remaining below Cortex-A76's 4-wide decode ceiling.
   - All 17 prior variants (`baseline` through `3way-asm-s35-v3`) preserved verbatim and selectable via `SHA256D_CRYPTO_VARIANT` (21 selectable variants total).
2. **Upgraded 2-stage tournament auto-tuner, compiler flags, and status visibility (`sha256d.c`, `Makefile`, `pool_miner.py`, `test_sha256d.c`, `bench_sha256d.c`)**:
   - Expanded the genesis-verified auto-tuner candidate set to all 17 top kernels (14 assembly kernels + 3 C early-exit kernels), tuned Stage 1 to ~2.5 ms/pass (best-of-2) and upgraded Stage 2 finalist runoff to **best-of-3** (~6 ms/pass, forward + reverse + forward, ~160 ms total startup budget) for better resilience against OS timer/IRQ jitter.
   - Added `-fno-semantic-interposition` on AArch64 C objects in `rpi5-8gb/native/Makefile`.
   - Exposed `hasher_backend` (including the active auto-tuned crypto variant) in `PoolMiner._publish()` (`status.json`).
   - Extended `test_sha256d.c` and `bench_sha256d.c` to cover all 21 selectable variants.

### Static Pipeline Comparison (Cortex-A76 `V0` / Decode / Hazards)

| Kernel | Insns/nonce | `V0` ops/nonce | IPC@`V0` | Max 30-`V0` IPC | Max non-`V0` gap | `R60` / `P1` gap | Zero-bubble fixes |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| `3way-asm-v2` | 249.0 | 96.0 | 2.59 | 4.27 | 35 | 156 / — | Round 2 |
| `3way-asm-v4` (new) | 265.7 | **94.0** | **2.83** | 4.30 | 35 | **176 / —** | Yes |
| `3way-asm-s31-v2` | 299.0 | 93.0 | 3.22 | 3.63 | 10 | 629 / 307 | Round 2 |
| `3way-asm-s35-v2` | 332.0 | 91.0 | 3.65 | 4.07 | 10 | 772 / 274 | Round 2 |
| `3way-asm-s31-v4` (new fallback) | 315.7 | **91.0** | **3.47** | **3.80** | **10** | **674 / 330** | Yes |
| `3way-asm-s35-v3` | 340.0 | 90.0 | 3.78 | 4.17 | 10 | 769 / 284 | Round 2 |
| `3way-asm-s35-v3x` (new) | 340.7 | **90.0** | **3.79** | 4.17 | **10** | **819 / 246** | Yes (no 3-in-a-row `V1`) |
| `3way-asm-s35-v4` (new) | 348.7 | **89.0** | **3.92** | 4.30 | **10** | **812 / 279** | Yes |

### Correctness Verification
- **AArch64 QEMU (`cortex-a76 -smp 4`, SHA2 enabled)**: `PI5_TEST_STATUS crypto=0 fallback=0 bench=0` — `scalar`, `NEON`, `NEON+scalar`, and `crypto` (auto-tuned default plus all 21 explicit variants: `baseline`, `2way`, `3way`, `4way`, `2way-early`, `3way-early`, `4way-early`, `3way-asm`, `3way-asm-r55`, `3way-asm-s31`, `3way-asm-s35`, `3way-asm-s36`, `3way-asm-s40`, `3way-asm-v2`, `3way-asm-s31-v2`, `3way-asm-s35-v2`, `3way-asm-s35-v3`, `3way-asm-v4`, `3way-asm-s31-v4`, `3way-asm-s35-v3x`, `3way-asm-s35-v4`) all passed genesis, block 125552, chunk boundaries, wraparound, odd tails, threaded multi-hit + concurrent abort, and 32-trial randomized differential vs scalar.
- **AArch64 QEMU (`HWCAP_SHA2` masked via `--wrap=getauxval`)**: `crypto` cleanly skipped (`SHA2 unavailable`), `sha256d_crypto_variant_name()` returned `NULL`, runtime dispatch selected `NEON+scalar`, and `scalar`, `NEON`, `NEON+scalar` all passed.
- **AArch64 `aarch64-linux-gnu` shared library (`libsha256d.so`)**: built cleanly with `-Wall -Wextra` and zero warnings (including `-fno-semantic-interposition -falign-functions=64 -falign-loops=64` verification).
- **Windows native scalar + Python suite**: native scalar `test_sha256d.exe` (`scalar: passed`, zero warnings) and `python -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display` passed (`49/49`, 5 skips for unavailable local `.so`).
- **Script syntax check**: `bash -n rpi5-8gb/scripts/bench-pi5.sh` passed.

### Emulated Relative Signals (QEMU TCG — emulated, not real Pi 5 numbers)
Measured with `bench_sha256d --variants 1048576` under `qemu-system-aarch64 -M virt -cpu cortex-a76 -smp 4` (1,048,576 nonces per run). Because QEMU TCG translates instructions in software without modeling Cortex-A76 out-of-order issue, dual `V0`/`V1` pipes, or `SHA256*`/`LDP` latencies, these figures are **emulated, not real Pi 5 numbers**:

| Variant | 1T (emulated MH/s) | 1T vs baseline (emulated) | 4T (emulated MH/s) | 4T vs baseline (emulated) | Note |
| --- | ---: | ---: | ---: | ---: | --- |
| `baseline` | 1.316 | 1.00x | 4.225 | 1.00x | |
| `2way` | 1.201 | 0.91x | 3.923 | 0.93x | |
| `3way` | 1.080 | 0.82x | 3.789 | 0.90x | |
| `4way` | 1.085 | 0.82x | 3.869 | 0.92x | |
| `2way-early` | 0.872 | 0.66x | 2.543 | 0.60x | |
| `3way-early` | 0.747 | 0.57x | 2.681 | 0.63x | |
| `4way-early` | 0.800 | 0.61x | 2.628 | 0.62x | |
| `3way-asm` | 0.893 | 0.68x | 2.985 | 0.71x | |
| `3way-asm-r55` | 0.807 | 0.61x | 2.622 | 0.62x | |
| `3way-asm-s31` | 1.022 | 0.78x | 3.915 | 0.93x | |
| `3way-asm-s35` | 1.245 | 0.95x | 4.137 | 0.98x | |
| `3way-asm-s36` | 1.287 | 0.98x | 3.980 | 0.94x | |
| `3way-asm-s40` | 1.160 | 0.88x | 4.164 | 0.99x | |
| `3way-asm-v2` | 1.251 | 0.95x | 4.174 | 0.99x | |
| `3way-asm-s31-v2` | 1.235 | 0.94x | 4.159 | 0.98x | |
| `3way-asm-s35-v2` | 1.247 | 0.95x | 4.292 | 1.02x | |
| `3way-asm-s35-v3` | 1.340 | 1.02x | **4.590** | **1.09x** | |
| `3way-asm-v4` | 1.300 | 0.99x | 4.285 | 1.01x | |
| `3way-asm-s31-v4` | 1.265 | 0.96x | 4.234 | 1.00x | |
| `3way-asm-s35-v3x` | 1.353 | 1.03x | 4.348 | 1.03x | auto-tuned |
| `3way-asm-s35-v4` | **1.445** | **1.10x** | 4.544 | 1.08x | |

### Honest Risk Notes
- **QEMU TCG cannot validate cycle-level bubble elimination**: All four Round 3 latency fixes (`WKA`/`WKB` alternation, `midstate_abcd_k0`, hoisted `ldp`/`add`, and spread `V1-su0`) target real Cortex-A76 pipeline latencies that QEMU TCG does not model; real Pi 5 silicon benchmarking via `sudo bash scripts/bench-pi5.sh 16000000` is required to measure actual hardware gains and confirm the real winner.
- **Decode & `V1` saturation trade-off at 89–90 `V0` ops/nonce**: `3way-asm-s35-v4` (`89.0 V0/n`, `3.92 IPC@V0`) runs very close to Cortex-A76's 4-wide decode ceiling and includes 3-in-a-row `V1-su0` quads (12 `V1` ops in 11 `V0` cycles in the middle quad); if real silicon sees decode or `V1` issue-queue pressure there, `3way-asm-s35-v3x` (`90.0 V0/n`, no 3-in-a-row `V1`), `3way-asm-s31-v4` (`91.0 V0/n`, `3.47 IPC`, `win30=3.80`), or `3way-asm-v4` (`94.0 V0/n`, `2.83 IPC`, zero `P1_BUF`) are all probed by the startup auto-tuner and will automatically take over if faster.
- **Code size**: Adding 4 more kernels brings `sha256d_crypto_aarch64.S` to 14 assembly kernels (~56 KiB total `.text` across all variants), while each active inner loop remains ~3.2–4.2 KiB (well inside Cortex-A76's private 64 KiB L1I cache).


---

## Real Raspberry Pi 5 Hardware Measurement & Optimization (starting from `e843626`)

All figures in this section were measured directly on real Raspberry Pi 5 hardware (`Raspberry Pi 5 Model B Rev 1.1`, 8 GB, Cortex-A76 4 cores, Debian 13 arm64, Linux 6.18.34 aarch64, GCC 14.2.0, stock 2.40 GHz, `ondemand` governor).

### Hardware Baselines (Before Optimization)
- **Live installed miner (`v1.4.0`, Dec 11 build, `libsha256d.so` sha256 `f68411127683e6f2...`)**: **63.89 MH/s** live pool mining (4 threads, `public-pool.io`, 65.3°C).
- **Branch `e843626` (`scripts/bench-pi5.sh 16000000`, real Pi 5)**: Auto-tuner selected `3way-asm-s40` (**24.151 MH/s 1T / 96.467 MH/s 4T** main pass; 3×64M median **24.152 MH/s 1T / 96.505 MH/s 4T**, peak `96.577 MH/s`, vs `baseline` `16.348 / 65.204 MH/s`).

### Real-Silicon Cortex-A76 Microarchitectural Findings
Running `scripts/bench-pi5.sh` on real Pi 5 silicon and profiling the hot loops with Cortex-A76 PMU counters and targeted assembly microbenchmarks overturned several assumptions from static documentation and exposed the real hardware bottlenecks:
1. **`V1-su0` NEON shifts (`USHR`/`SLI`) contend with `V0` on Cortex-A76**: On real Pi 5 silicon, all `*-v2`/`*-v3`/`*-v4` kernels ran slower than pure scalar-offload kernels (`3way-asm-s35-v4` dropped to `22.057 MH/s` 1T vs `3way-asm-s40` at `24.150 MH/s`). Removing `V1-su0` shifts while keeping Round 3's zero-bubble scheduling (`midstate_abcd_k0`, alternating `WKA`/`WKB`, early single-`ldr` `K` loads, precomputed `Q56`) immediately jumped to `24.663 MH/s` 1T (`3way-asm-s36-r3`).
2. **3-way schedule-free quads leak `+0.50` cycles/quad vs 4-way exact `1.000` `V0` efficiency**: Microbenchmarking `mov + sha256h + sha256h2` confirmed 4-cycle `SHA256H`/`H2` latency and a 6-cycle chain. In 3-way, lanes repeat every 6 cycles with zero slack (`13.00` measured cycles per 12 `V0` ops), whereas 4-way repeats every 8 cycles and executes at exact `16.00 / 16` (`1.000` `V0` efficiency) even with 28 interleaved scalar ALU ops.
3. **`FMOV` + `INS` cross-domain transfers contend for `V0`**: Computing Pass 2 `W[28..31]` via `fmov w, s` + scalar `sigma0` + `mov v.s[3], w` added `+3.69` `V0` cycles per 3 lanes. Replacing it with stack-backed `str s -> ldr w -> sigma0 + 256 -> str w -> ldr q` eliminated the contention (`+0.001` cycle overhead).
4. **Integer shifted ALU ops run at 3/cycle (`I0` + `I1` + `M`)**: `ror #imm`, `eor ..., ror #imm`, `eor ..., lsr #imm`, and `lsr #imm` all sustain 3 instructions/cycle on Cortex-A76, providing ample scalar headroom for Pass 1 schedule offloading.
5. **FP/ASIMD store-data ops execute on `V0`/`V1` (`str q`, `stp d,d`, `stp q,q`)**: Bisection and store microbenchmarks revealed that vector stores add `+0.000` cycles when `V1` is idle (during `su0`/`su1` quads, `p2_tail`, or `p1_read` Q4..Q11), but steal `V0` cycles when placed in `V1`-saturated schedule-free quads (`Q44..Q55`). Moving all `R60_BUF` stores into idle `V1` windows (deferring `8x str q{a56,e60}` to the next iteration's `p1_read` Q4..Q11 with an epilogue flush) pushed `V0` efficiency to **99.5%**. Using `stp q,q` instead of `str q` still stole `V0` cycles and regressed `-0.09 MH/s` 1T.
6. **4-wide decode ceiling**: Cortex-A76 sustains `decode_cyc = (insns/nonce + 3.6) / 4.0`. Slimming the `target_top == 0` fast path (`4way-asm-s42-pp4`: 90.50 `V0` ops/nonce, 356.75 insns/nonce) aligns the `V0` floor (`90.50` cycles) and the 4-wide decode floor (`90.09` cycles), achieving `90.94` measured cycles/nonce (**99.5% `V0` efficiency** and **99.1% decode efficiency** simultaneously).

### Changes Implemented (Trials 1–5 Kept, Trials 6–9 Reverted)
All 21 prior variants (`baseline` through `3way-asm-s35-v4`) were preserved intact; 25 new selectable assembly variants were added (`46` total crypto variants, public ABI `sha256d.h` unchanged):
1. **Trial 1 — Zero-bubble pure scalar-offload 3-way kernels (`3way-asm-s31-r3`..`s44-r3`)**: Applied Round 3 zero-bubble scheduling without `V1-su0` shifts (`3way-asm-s36-r3`: `24.663 / 98.121 MH/s` 3×64M median). Added `--crypto-only` flag to `native/bench_sha256d.c`.
2. **Trial 2 — 4-way zero-bubble ping-pong `P1_BUF` kernels (`4way-asm-s31-pp`..`s44-pp`)**: Moved to 4-way interleaving with double-buffered ping-pong `P1_BUF`, Pass 1->2 `(a,e) <-> (w0,w1)` register-role swap, and stack-backed zero-`V0` Pass 2 `W[28..31]` scalar `su0` (`4way-asm-s40-pp`: `25.697 / 102.742 MH/s` 3×64M median).
3. **Trial 3 — Store-balanced fractional `su0_44` 4-way kernels (`4way-asm-s36-pp2`..`s44-pp2`)**: Kept `w17` live in `w23` (-2 `ldr`/nonce), spread Pass 1->2 adds, loaded `PAD_W1` via `ldr q`, and added fractional `su0_44` lane offload (`4way-asm-s42-pp2`: `25.816 / 103.211 MH/s` 3×64M median).
4. **Trial 4 — Zero-`V0`-contention store placement (`4way-asm-s36-pp3`..`s43-pp3`)**: Placed `4x stp d{w3,w1}` in Q40..43 `su0`, `4x str q{w2}` in Q40..43 `su1` + `p2_tail`, deferred `8x str q{a56,e60}` into next iteration's `p1_read` Q4..Q11 idle `V1` slots (with epilogue flush), and hoisted Pass 2 Q0..3 `add WKA4` into `su0[3]` (`4way-asm-s41-pp3`: `26.282 / 105.099 MH/s` 3×64M median).
5. **Trial 5 — Decode-slimmed `target_top == 0` fast-path kernels (`4way-asm-s40-pp4`..`s44-pp4`, new best & fallback)**: Saved 24 instructions/group (-6.00 insns/nonce) via `4x cbz w8` early exit (prologue zeroes iter-0 `R60_BUF` so iter-0 evaluates to `K60_H7 = 0xec9fcd13 != 0`), zero-`[x0]`-load `p1_prep` (`w24=w16`, `w23=w17`, `w4=SIGMA0_640`, `w26=w31_base`, in-place `w1` advance), and centered `x28`/`x29`. Non-zero `target_top` dispatches to the general `pp3` kernel in `sha256d_crypto.c`. Updated the 2-stage startup auto-tuner in `sha256d.c` to probe all 42 top candidates and set `SHA256D_CRYPTO_VAR_FALLBACK` to `4way-asm-s42-pp4` (`26.391 / 105.520 MH/s` 3×64M median, peak `105.539 MH/s`).
6. **Trials 6–9 (Reverted — 4 consecutive no-gain trials, stopping optimization)**:
   - Trial 6: `SHA256D_CRYPTO_CHUNK_NONCES = 65536` (`26.395` 1T / `104.871` 4T median vs `105.520`, no 4T gain; reverted to `16384`).
   - Trial 7: Replacing `8x str q` with `4x stp q,q` in `p1_read` Q4..Q11 regressed to `26.300` 1T (`stp q,q` steals `V0` slots; reverted).
   - Trial 8: Uop-weighted centered chunk interleaving regressed to `26.336` 1T (reverted).
   - Trial 9: `-flto=auto` in `Makefile` measured `26.386` 1T / `105.431` 4T median (within noise since the hot loop is hand-written `.S` assembly; reverted).

### Real Pi 5 Apples-to-Apples Progression (3×64M Nonces, 2.40 GHz, `throttled=0x0`, `EXT5V_V=5.075V`, `54.9–60.4°C`)

| Milestone / Variant | Insns/n | `V0` ops/n | 1T Median (MH/s) | 4T Median (MH/s) | 4T Peak (MH/s) | 4T vs `e843626` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `3way-asm-s40` (`e843626` best) | 351.3 | 91.0 | 24.152 | 96.505 | 96.577 | 1.000x |
| `3way-asm-s36-r3` (Trial 1) | 334.3 | 92.0 | 24.663 | 98.121 | 98.127 | 1.017x |
| `4way-asm-s40-pp` (Trial 2) | 354.5 | 91.0 | 25.697 | 102.742 | 102.759 | 1.065x |
| `4way-asm-s42-pp2` (Trial 3) | 362.8 | 90.5 | 25.816 | 103.211 | 103.230 | 1.069x |
| `4way-asm-s41-pp3` (Trial 4) | 358.2 | 90.8 | 26.282 | 105.099 | 105.104 | 1.089x |
| **`4way-asm-s42-pp4` (Trial 5, auto-tuned)** | **356.8** | **90.5** | **26.391** | **105.520** | **105.539** | **1.093x (+9.34%)** |

### Full Real Pi 5 `bench-pi5.sh 16000000` Comparison (Before `e843626` vs Final)
Measured with `sudo bash scripts/bench-pi5.sh 16000000` (2.40 GHz, `ondemand`, final run `59.8–60.4°C`, `throttled=0x0`, `EXT5V_V=5.036V`):

#### Backends (Main Pass, 16M Nonces)

| Backend | Before `e843626` 1T (MH/s) | Before `e843626` 4T (MH/s) | Final 1T (MH/s) | Final 4T (MH/s) |
| --- | ---: | ---: | ---: | ---: |
| `scalar` | 2.228 | 8.903 | 2.228 | 8.907 |
| `NEON` | 3.520 | 13.714 | 3.520 | 14.079 |
| `NEON+scalar` | 5.004 | 19.728 | 5.012 | 20.028 |
| **`crypto` (auto-tuned)** | **24.151** (`3way-asm-s40`) | **96.467** (`3way-asm-s40`) | **26.388** (`4way-asm-s42-pp4`) | **105.482** (`4way-asm-s42-pp4`) |

#### All 46 Selectable ARMv8 SHA2 Variants (16M Nonces, Real Pi 5)

| Variant | Final 1T (MH/s) | 1T vs `baseline` | Final 4T (MH/s) | 4T vs `baseline` | Note |
| --- | ---: | ---: | ---: | ---: | --- |
| `baseline` | 16.348 | 1.00x | 65.204 | 1.00x | |
| `2way` | 18.273 | 1.12x | 73.072 | 1.12x | |
| `3way` | 19.402 | 1.19x | 77.584 | 1.19x | |
| `4way` | 19.275 | 1.18x | 77.069 | 1.18x | |
| `2way-early` | 15.755 | 0.96x | 62.984 | 0.97x | |
| `3way-early` | 17.407 | 1.06x | 69.581 | 1.07x | |
| `4way-early` | 17.543 | 1.07x | 70.140 | 1.08x | |
| `3way-asm` | 21.947 | 1.34x | 87.804 | 1.35x | |
| `3way-asm-r55` | 22.229 | 1.36x | 88.820 | 1.36x | |
| `3way-asm-s31` | 23.533 | 1.44x | 93.957 | 1.44x | |
| `3way-asm-s35` | 23.829 | 1.46x | 95.834 | 1.47x | |
| `3way-asm-s36` | 24.101 | 1.47x | 96.352 | 1.48x | |
| `3way-asm-s40` | 24.150 | 1.48x | 96.558 | 1.48x | `e843626` auto-tuned |
| `3way-asm-v2` | 21.788 | 1.33x | 87.113 | 1.34x | |
| `3way-asm-s31-v2` | 23.133 | 1.42x | 92.534 | 1.42x | |
| `3way-asm-s35-v2` | 23.675 | 1.45x | 94.621 | 1.45x | |
| `3way-asm-s35-v3` | 23.001 | 1.41x | 91.819 | 1.41x | |
| `3way-asm-v4` | 21.019 | 1.29x | 84.016 | 1.29x | |
| `3way-asm-s31-v4` | 22.158 | 1.36x | 88.564 | 1.36x | |
| `3way-asm-s35-v3x` | 22.887 | 1.40x | 91.472 | 1.40x | |
| `3way-asm-s35-v4` | 22.057 | 1.35x | 88.215 | 1.35x | |
| `3way-asm-s31-r3` | 23.902 | 1.46x | 95.599 | 1.47x | Trial 1 |
| `3way-asm-s35-r3` | 24.276 | 1.48x | 97.087 | 1.49x | Trial 1 |
| `3way-asm-s36-r3` | 24.662 | 1.51x | 98.518 | 1.51x | Trial 1 best |
| `3way-asm-s40-r3` | 24.558 | 1.50x | 98.199 | 1.51x | Trial 1 |
| `3way-asm-s44-r3` | 23.595 | 1.44x | 94.349 | 1.45x | Trial 1 |
| `4way-asm-s31-pp` | 24.692 | 1.51x | 98.553 | 1.51x | Trial 2 |
| `4way-asm-s35-pp` | 25.210 | 1.54x | 100.402 | 1.54x | Trial 2 |
| `4way-asm-s36-pp` | 25.493 | 1.56x | 101.930 | 1.56x | Trial 2 |
| `4way-asm-s40-pp` | 25.697 | 1.57x | 102.753 | 1.58x | Trial 2 best |
| `4way-asm-s44-pp` | 25.261 | 1.55x | 101.031 | 1.55x | Trial 2 |
| `4way-asm-s36-pp2` | 25.489 | 1.56x | 101.939 | 1.56x | Trial 3 |
| `4way-asm-s40-pp2` | 25.751 | 1.58x | 102.963 | 1.58x | Trial 3 |
| `4way-asm-s41-pp2` | 25.762 | 1.58x | 102.871 | 1.58x | Trial 3 |
| `4way-asm-s42-pp2` | 25.812 | 1.58x | 103.237 | 1.58x | Trial 3 best |
| `4way-asm-s44-pp2` | 25.443 | 1.56x | 101.658 | 1.56x | Trial 3 |
| `4way-asm-s36-pp3` | 25.961 | 1.59x | 103.819 | 1.59x | Trial 4 |
| `4way-asm-s40-pp3` | 26.209 | 1.60x | 104.809 | 1.61x | Trial 4 |
| `4way-asm-s41-pp3` | 26.280 | 1.61x | 105.027 | 1.61x | Trial 4 best |
| `4way-asm-s42-pp3` | 26.191 | 1.60x | 104.692 | 1.61x | Trial 4 |
| `4way-asm-s43-pp3` | 25.838 | 1.58x | 103.319 | 1.58x | Trial 4 |
| `4way-asm-s40-pp4` | 26.175 | 1.60x | 104.667 | 1.61x | Trial 5 |
| `4way-asm-s41-pp4` | 26.310 | 1.61x | 105.083 | 1.61x | Trial 5 |
| **`4way-asm-s42-pp4`** | **26.386** | **1.61x** | **105.538** | **1.62x** | **auto-tuned (fastest 1T & 4T)** |
| `4way-asm-s43-pp4` | 26.279 | 1.61x | 105.066 | 1.61x | Trial 5 |
| `4way-asm-s44-pp4` | 25.994 | 1.59x | 103.952 | 1.59x | Trial 5 |

### Real Pi 5 Correctness & Live Deployment Verification
- **Native test suite (`native/test_sha256d`)**: Passed on Pi 5 across `scalar`, `NEON`, `NEON+scalar`, auto-tuned `crypto[auto -> 4way-asm-s42-pp4]`, and all 46 explicit crypto variants (`baseline` through `4way-asm-s44-pp4`).
- **Python unit suite (`python3 -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display`)**: Passed (`49/49 OK` in 28.56s on Pi 5).
- **Live deployment (`/home/lotterypi/lottery-miner-pi5`, `lottery-miner-pi5.service`)**:
  - Service status: `active` and `enabled` (preserving `status.json`, `collector.json`, pool/wallet config, and existing systemd drop-ins).
  - Active hasher: `native (crypto/4way-asm-s42-pp4, 4 threads)`, `libsha256d.so` sha256 `1dc2085ae555b6364cf3f2751b97f6bb44cfdecd7ae2d0a893c0d9873529ee92`.
  - Live mining (`status.json` via port 8765): **105.26 MH/s** rolling (`~102.4 MH/s` cumulative over first 80 s including startup; up **+64.7%** from prior installed live baseline of **63.89 MH/s**), `pool_connected=true`, `pool_authorized=true`, 4 shares accepted / 0 rejected / 0 stale, 2.40 GHz, CPU temperature `71.6–72.5°C` (`temp_throttled=false`). Note: `vcgencmd get_throttled` reported `0x50000` (historical under-voltage bit under sustained 4-core load, `EXT5V_V=4.78V`, current throttle bits `0x0`).
