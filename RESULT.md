# LotteryPi Raspberry Pi 4 Mining & SHA-256d Optimization Results

## Hardware & Environment

- **Board**: Raspberry Pi 4 Model B Rev 1.4 (BCM2711 Cortex-A72, C0 stepping, 4 cores, no ARMv8 SHA2 extensions)
- **OS**: Raspberry Pi OS Lite 64-bit (`aarch64`, Linux `6.18.34+rpt-rpi-v8`, Bluetooth/WiFi/audio disabled, `gpu_mem=16`)
- **Compiler**: Debian `gcc` (`-O3 -std=c11 -march=armv8-a+simd -mtune=cortex-a72`)
- **Miner path on Pi**: `/home/lotterypi/lottery-miner` (`lottery-miner.service`, enabled at boot)

---

## Measured SHA-256d Hashrates on Raspberry Pi 4

### 1. Stock 1800 MHz (`arm_boost=1`, `volt=0.9360 V`, `throttled=0x0`)

Measured with `make -C native CC=gcc bench BENCH_COUNT=8000000` and `python3 -m tools.bench_hash --count 8000000` (apples-to-apples software comparison at stock 1800 MHz):

| Backend / Benchmark | Before (`b06257a`) | After (`10e5f32` / `11b2e3f`) | Change |
| --- | ---: | ---: | ---: |
| Python `hashlib` (1 thread) | 146,042 H/s | 146,042 H/s | baseline |
| `scalar` (1 thread, `bench_sha256d`) | 1,449,825 H/s | 1,449,825 H/s | — |
| `scalar` (4 threads, `bench_sha256d`) | 5,736,106 H/s | 5,736,106 H/s | — |
| `NEON` (1 thread, `bench_sha256d`) | 1,754,085 H/s | **1,821,133 H/s** | +3.8% |
| `NEON` (4 threads, `bench_sha256d`) | 6,942,698 H/s | **7,207,505 H/s** | +3.8% |
| `NEON+scalar` (1 thread, `bench_sha256d`) | 2,133,712 H/s (843.6 cy/h) | **2,260,141 H/s (796.4 cy/h)** | +5.9% |
| `NEON+scalar` (4 threads, `bench_sha256d`) | 8,440,030 H/s | **8,938,135 H/s** | +5.9% |
| `NEON+scalar` (4 threads, `tools.bench_hash` ctypes) | ~8,430,000 H/s | **8,935,394 H/s** | +6.0% |
| Live `PoolMiner` sustained (before `system.py` fix) | — | 8,743,580 H/s (49.1 °C) | — |
| Live `PoolMiner` sustained (after `system.py` fix) | — | **8,891,451 H/s** (51.6 °C) | +1.7% live |

### 2. Stock-Safe 2000 MHz (`arm_freq=2000`, `over_voltage=5`, no `force_turbo`, `performance` governor)

Configured in `/boot/firmware/config.txt` (warranty-safe `over_voltage=5`, `volt=0.9950 V`, `throttled=0x0` active), verified bit-exact across back-to-back `make -C native CC=gcc test` and `python3 tools/run_harness.py` runs:

| Benchmark (`10,000,000` native / `8,000,000` ctypes) | Prior `h13_v7` (`e4f92ab`) 1T / 4T | Current `h13_ldp_k16` 1T / 4T | Change (4T) |
| --- | ---: | ---: | ---: |
| Python `hashlib` (`tools.bench_hash`) | 163,018 H/s / — | 152,178 H/s / — | — |
| `scalar` (`bench_sha256d`) | 1,611,055 / 6,379,283 H/s | 1,611,023 / 6,378,800 H/s | 0.0% |
| `NEON` (`bench_sha256d`) | 2,024,076 / 8,014,603 H/s | **2,026,888 / 8,029,041 H/s** | +0.18% |
| `NEON+scalar` (`bench_sha256d`) | 2,512,279 / 9,945,486 H/s | **2,544,183 / 10,072,263 H/s** | **+1.27% (+126.8 kH/s)** |
| `NEON+scalar` (`tools.bench_hash` ctypes) | 2,496,299 / 9,938,510 H/s | **2,527,873 / 10,059,069 H/s** | **+1.21% (+120.6 kH/s)** |
| **Live `PoolMiner` sustained (`public-pool.io`)** | — / 9,823,726 – 9,885,522 H/s | **— / 9,905,799 H/s** *(67.7 °C, `pool_connected: true`)* | **+0.2–0.8% live** |

Overall gain vs. the prior `b06257a` 6-way hybrid baseline (`8.44 MH/s` @ 1.8 GHz): **+19.3% combined** (`10.07 MH/s` native / `10.06 MH/s` ctypes at stock-safe 2.0 GHz). Overall gain vs. the earlier pure-NEON baseline (`6.94 MH/s`): **+45.1%**.

---

## Cortex-A72 Kernel Exploration & Candidate Comparison (2.0 GHz, Pi 4)

All candidates below were generated, assembled, and verified **bit-exact** across genesis, block 125552, all lane/stride/macro-batch boundaries, and randomized stress vectors on Raspberry Pi 4 (BCM2711 Cortex-A72, 2000 MHz, 48 KiB 3-way L1i, 3-wide decode, 2 simple integer ALUs + 1 M-pipe, 2 ASIMD pipes F0/F1). Benchmarks were run uncontested (`lottery-miner.service` stopped during measurement, restarted immediately after) using direct Linux `perf_event_open` hardware PMU counters (`cycles`, `instructions`, `L1I_REFILL`, `L1D_REFILL`, `BR_MIS_PRED`, `ASE_SPEC`, `DP_SPEC`, `LD_SPEC`, `ST_SPEC`).

| Candidate | Config (Lane Split & Schedule) | Lanes | Cycles/hash (1T) | 4T H/s (@2.0 GHz) | IPC | Code Size (KiB) | L1i MPKI |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `scalar` | 1S C reference (`sha256d.c`) | 1 | 1240.1 | 6,378,800 | 2.66 | — | 0.002 |
| `base_n4` | 4N zero-spill NEON (`sri`, baseline) | 4 | 986.9 | 8,004,933 | 1.21 | 19.10 | 0.011 |
| `r4_n4_ue_tree` | 4N NEON (`ushr+eor` parallel tree) | 4 | 1078.4 | 7,309,815 | 1.35 | 23.27 | 0.014 |
| `cand_n8_sim_sri` | 2x4 simultaneous NEON (stack W spills) | 8 | 1035.5 | 7,610,000 | 1.23 | 21.82 | 0.012 |
| `cand_h10_sim_sri` | 2x4 simultaneous NEON + 2S | 10 | 917.9 | 8,590,000 | 1.77 | 39.20 | 0.032 |
| `r2_n4_scW_sri` | 4N NEON + interleaved scalar W-schedule | 4 | 875.1 | 8,970,000 | 2.08 | 24.40 | 0.013 |
| `r2_h5_scW_p2` | 4N + scalar W-schedule + 1S (`pair2`) | 5 | 823.2 | 9,570,000 | 2.52 | 36.10 | 0.024 |
| `r4_h5_ue_all` | 4N + 1S (`1.0 S/p`, `ushr+eor`) | 5 | 996.1 | 7,901,057 | 1.79 | 35.37 | 0.023 |
| `cand_h6_1s_sri` | 4N + 2S (`2.0 S/p`, `sri`, `fast_lat`) | 6 | 821.8 | 9,530,000 | 2.23 | 39.40 | 0.028 |
| `r5_h6_turbo_fl` | 4N + 2S (`2.0 S/p`, `ldp+w28`, `fast_lat`) | 6 | 809.1 | 9,749,210 | 2.23 | 43.93 | 0.030 |
| `r4_h6_ue_all_p2` | 4N + 2S (`2.0 S/p`, `ushr+eor`, `pair2`) | 6 | 854.7 | 9,216,977 | 2.31 | 46.98 | 0.034 |
| `r2_h7_bal` | 4N + 3S (`3.0 S/p`, 4x`blk8`) | 7 | 813.7 | 9,671,770 | 2.46 | 43.06 | 0.026 |
| `r5_h7_turbo` | 4N + 3S (`3.0 S/p`, `ldp+w28`, `blk9`) | 7 | 818.8 | 9,603,694 | 2.40 | 46.80 | 0.032 |
| `r4_h11_ue_all_p2` | 8N + 3S (`1.5 S/p` cont., `ushr+eor`) | 11 | 1006.1 | 7,828,448 | 1.87 | 50.81 | 6.861 |
| `base_h13` | 8N + 5S (`2.5 S/p`, prior default `h13_v7`) | 13 | 794.9 | 9,928,087 | 2.41 | 44.60 | 0.027 |
| `r3_h13_trim_sp_ns` | 8N + 5S (`blk9`, trim + `spread_m` + `no_sri`) | 13 | 793.1 | 9,919,455 | 2.41 | 45.62 | 0.027 |
| `r4_h13_ue_blk` | 8N + 5S (`blk9`, `ushr+eor` in `.Lblk` only) | 13 | 814.1 | 9,684,720 | 2.40 | 45.98 | 0.027 |
| `r5_h13_turbo_b8p2` | 8N + 5S (`blk8`, `ldp+w28`, `pair2`) | 13 | 788.0 | 10,015,754 | 2.39 | 46.51 | 0.028 |
| `r6_h13_max_sp2` | 8N + 5S (`blk9`, `ldp+w28`, 23 `ldp q`, `seg=p2`) | 13 | 786.1 | 9,997,340 | 2.39 | 45.70 | 0.028 |
| `r7_h13_ilv_k16` | 8N + 5S (`blk9`, `ldp+w28`, 23 `ldp q`, `ldp` chk, `smart_mix`) | 13 | 785.6 | 10,038,775 | 2.39 | 45.68 | 0.027 |
| **`r7_h13_ilv_ns` (Winner)** | **8N + 5S (`blk9`, `ldp+w28`, 23 `ldp q`, `ldp` chk, `spread_m`, `no_sri`, `k=16`)** | **13** | **784.8** | **10,050,396** *(10,072,263 via `bench_sha256d`)* | **2.40** | **45.82** *(~41.8 active)* | **0.024** |
| `r2_h16_mb` | 12N + 4S (`1.33 S/p`, `mb8`) | 16 | 864.1 | 9,080,000 | 1.91 | 50.03 | 0.346 |
| `r2_h17_mb` | 12N + 5S (`1.67 S/p`, `mb8`) | 17 | 838.8 | 9,370,000 | 2.07 | 50.04 | 0.312 |
| `r3_h19_4blk8_p2` | 12N + 7S (phased `2S+2S+3S`, 4x`blk8`) | 19 | 822.6 | 9,587,397 | 2.29 | 45.39 | 0.026 |
| `r5_h19_cont_k16` | 12N + 7S (`2.33 S/p` cont., 53.4 KiB L1i conflict) | 19 | 874.3 | 9,005,888 | 2.12 | 53.39 | 5.396 |
| `r7_h19_bal_b10sp2` | 12N + 7S (`2.33 S/p` balanced 3-phase, `blk10`, `k=16`) | 19 | 788.8 | 10,007,287 | 2.35 | 48.18 | 0.031 |
| `r3_h20_4blk8_p2` | 12N + 8S (`2.67 S/p`, 4x`blk8`, L1i overflow) | 20 | 893.9 | 8,805,950 | 2.17 | 52.25 | 4.432 |
| `r3_h25_4blk8` | 16N + 9S (`2.25 S/p`, 4x`blk8`) | 25 | 835.3 | 9,439,911 | 2.23 | 45.43 | 0.026 |
| `r3_h27_4blk8_p2` | 16N + 11S (`2.75 S/p`, 4x`blk8`, L1i overflow) | 27 | 898.2 | 8,781,756 | 2.18 | 52.30 | 4.341 |

### Cortex-A72 Hardware PMU Utilization & Theoretical Cycles/Hash Floor

Measured directly via `perf_event_open` on core 0 (note: Cortex-A72 PMU events `0x23`/`0x24` `STALL_FRONTEND`/`STALL_BACKEND` read as zero on this kernel, so microarchitectural pipe saturation was characterized directly via `INST_SPEC`, `ASE_SPEC`, `DP_SPEC`, `LD_SPEC`, `ST_SPEC`, `L1I_REFILL`, `L1D_REFILL`, `BR_MIS_PRED`, and targeted instruction-level microbenchmarks):

| Kernel | cy/h | ins/h | IPC | Raw 3-Wide Floor (`ins/3`) | True A72 `uop/3` Floor\* | `%` of `uop/3` Floor | ASE/h | DP/h | LD/h | ST/h | L1iMpK |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `scalar` (1S) | 1240.1 | 3299.0 | 2.66 | 1099.7 | 1099.7 | 88.7% | 0.0 | 3051.0 | 172.0 | 72.0 | 0.002 |
| `base_n4` (4N) | 986.8 | 1197.8 | 1.21 | 399.3 | 589.1 | 59.7% *(F1/lat-bound)* | 1155.0 | 0.8 | 41.0 | 0.5 | 0.011 |
| `r2_n4_scW_sri` (4N+scW) | 872.2 | 1817.3 | 2.08 | 605.8 | 723.7 | 83.0% | 773.8 | 792.5 | 154.8 | 95.8 | 0.013 |
| `r2_h5_scW_p2` (4N+scW+1S) | 818.2 | 2075.8 | 2.54 | 691.9 | 786.2 | 96.1% | 619.0 | 1220.8 | 157.0 | 78.6 | 0.024 |
| `r5_h6_turbo_fl` (4N+2S) | 809.1 | 1804.7 | 2.23 | 601.6 | 728.0 | 90.0% | 769.7 | 978.2 | 55.3 | 1.2 | 0.028 |
| `r5_h7_turbo` (4N+3S) | 818.7 | 1963.1 | 2.40 | 654.4 | 762.8 | 93.2% | 643.1 | 1258.3 | 59.3 | 1.3 | 0.029 |
| `cand_h10_sim_sri` (8N_sim+2S) | 917.7 | 1619.8 | 1.77 | 539.9 | 691.8 | 75.4% *(L1d spill-bound)* | 910.8 | 591.5 | 93.9 | 22.2 | 0.032 |
| `base_h13` (8N+5S prior) | 794.9 | 1914.5 | 2.41 | 638.2 | 754.9 | 95.0% | 692.9 | 1131.3 | 87.1 | 1.7 | 0.028 |
| `r7_h19_bal_b10sp2` (12N+7S) | 788.7 | 1852.4 | 2.35 | 617.5 | 737.6 | 93.5% | 712.1 | 1083.0 | 53.8 | 2.2 | 0.027 |
| **`r7_h13_ilv_ns` (8N+5S winner)** | **784.8** | **1879.9** | **2.40** | **626.6** | **743.3** | **94.7%** | **692.7** | **1130.5** | **53.8** | **1.6** | **0.024** |

\*Microbenchmarking on Cortex-A72 shows `SRI.4s` occupies ~3 decode/dispatch micro-ops (+2 extra uops, 2.0 cy on F1) and `BSL.16b` occupies 2 micro-ops (+1 extra uop, 1.0 cy on F0), while `SHL.4s`/`USHR.4s` and aligned `ldp wA, wB` are 1 micro-op. Accounting for `156.9 SRI/h` (+313.8 uops/h) and `36.3 BSL/h` (+36.3 uops/h), `r7_h13_ilv_ns` retires **2,230.0 uops/hash** for a **743.3 cy/h** 3-wide micro-op dispatch floor (vs. `754.9 cy/h` for `base_h13`). Replacing single-word `ldr` loads with paired `ldp w25, w28` (via a permanently free `w28` and two packed 256 B constant tables at `[sp, #0..247]` and `[x30, #-256..-4]`), 23 paired `ldp q` loads, and packed `(target_top, hit_mask)` `ldp` checks cut memory loads by **38.2%** (`87.1 → 53.8 LD/h`), lowering the physical `uop/3` floor by **-11.6 cy/h** and realizing **-10.1 cy/h** on silicon (`94.7%` of the uop/3 ceiling; ASIMD F1 pipe at `63.0%`, 2-wide simple Int ALU at `72.0%`, load pipe at `7.1%`, `L1iMpK = 0.024`, `L1dMpK = 0.001`).

Key architectural findings from the sweep:
- **`SHL+SRI` vs. `SHL+USHR+EOR`**: Despite `SRI` costing 3 uops, replacing `SRI` with `USHR+EOR` increases total ASIMD instruction count (`+10 ops/round`) and critical-path depth, regressing `h13` by `+21.0 cy/h` even when isolated to `.Lblk` with identical `0.027 L1iMpK`.
- **48 KiB 3-way L1i cliff**: Any active hot-loop span exceeding ~47 KiB induces 4-way set conflicts modulo 16 KiB (`L1iMpK` jumps from `0.024–0.031` to `1.8–9.5`). Compacting 19-way `12N+7S` from `53.4 → 48.2 KiB` (`<46.6 KiB` hot loop) reduced `L1iMpK` 160x (`5.40 → 0.031`) and improved throughput from `874.3 → 788.8 cy/h` (`10.007 MH/s` 4T), still `4.0 cy/h` behind the winning 13-way `8N+5S` (`784.8 cy/h`).
- **Simultaneous 2x4 NEON (`8N_sim`)**: Spilling message schedule words to L1d added `+36 LD/h + 27 ST/h` and underperformed zero-spill 1-stream NEON (`1035.5` vs `986.9 cy/h`).
- **NEON + interleaved scalar W-schedule (`4N+scW`)**: Offloading `W[16..63]` expansion to integer GPRs lifted pure 4-way throughput by **+12.3%** (`986.9 → 875.1 cy/h`, `8.97 MH/s` 4T), and adding 1 scalar lane (`5-way`) reached the highest IPC (`2.54`, `818.2 cy/h`), but transfer overhead (`157 LD/h + 79 ST/h`) prevented beating zero-spill `8N+5S`.

---

## Key Optimizations Implemented

1. **13-way AArch64 dual-issue hybrid kernel (`native/sha256d_aarch64.S`, `native/gen_aarch64_asm.py`, `native/sha256d_internal.h`)**:
   - Processes **13 nonces per two NEON passes** (8 NEON lanes + 5 scalar lanes = **6.5 lanes/pass**), matching Cortex-A72's peak dual-issue balance.
   - Zero register spills (`v0..v7` state, `v8..v23` message schedule, `v24..v31` temporaries; `w0..w7` scalar state, `w8..w23` scalar schedule, `w24/w27` ping-pong `b ^ c` majority carry, and permanently free `w28` for paired constant loads).
   - Packs all scalar round and midstate constants into two `ldp`-reachable 256 B regions (`[sp, #0..247]` and `[x30, #-256..-4]`), eliminating all hot-loop `ctx` (`x28`) reads and replacing single `ldr` loads with 1-uop `ldp w25, w28` pairs across Pass 1, Pass 2, and `.Lblk` (`-38.2%` loads/hash).
   - Reorders `.Lvk_sha256d` (`EXTRAS` at offset `0..512`) and pairs `VCTX_FIELDS` so all 23 adjacent vector constant pairs use `ldp q`; packs `(target_top, hit_mask)` at `[sp, #248..252]` for 1-uop `ldp` checks; uses `eor #0x80000000`, M-pipe burst spreading, early `h += K`, and non-adjacent `SRI` vector mixing (`smart_mix_no_sri_pair`).
   - Shares a single `9 NEON + 24 scalar` full-round subroutine (called 3 times per pass) and batches **16 groups per macro-batch** (208 nonces) so the active code footprint stays at **~41.8 KiB per phase / 45.82 KiB total** (`L1iMpK = 0.024`) — strictly inside Cortex-A72's 48 KiB 3-way L1i cache.
   - Brings Cortex-A72 cost down to **784.8 cycles/hash** PMU (`786.1 cy/h` wall, **94.7%** of the 743.3 cy/h `uop/3` floor, **10.07 MH/s** 4T @ 2.0 GHz).
2. **4-way zero-spill AArch64 NEON kernel (`sha256d_n4_chunk_aarch64`)**:
   - Uses the same reordered `.Lvk_sha256d`/`VCTX_FIELDS` `ldp q` vector-pair loads in a 19.19 KiB software-pipelined AArch64 assembly kernel (`8.03 MH/s` at 2.0 GHz) and serves as the 4..12 tail path for the 13-way hybrid scanner.
3. **Cold-path struct offset assertions & exact hit verification (`native/sha256d_neon.c`)**:
   - `_Static_assert` checks enforce every `struct sha256d_midstate_ctx` byte offset used by the assembly kernels.
   - Candidate macro-batches passing the round-60 top-word filter are verified in strict ascending nonce order on the cold scalar path.
4. **Low-overhead Pi telemetry & batching (`lottery_miner/system.py`, `lottery_miner/config.py`)**:
   - Replaced per-second `vcgencmd measure_temp` subprocesses with direct `/sys/class/thermal/thermal_zone0/temp` reads and cached `vcgencmd get_throttled` checks (10 s TTL), plus 2.0 s target batch sizing (keeping `<3 ms` C-level abort latency on `clean_jobs`). Lifted live pool mining efficiency to **99.4% of raw C benchmark throughput**.

---

## Live Solo / Lottery Pool Mining Status

- **Pool**: `public-pool.io:21496` (real Bitcoin mainnet solo/lottery pool, 0% fee, full block reward directly to wallet)
- **Payout Address / Worker**: `bc1qymwqvxw47tuzwpn32sfa3r5ha9wmypfyt0h98y.lotterypi`
- **Stratum Negotiation**: `lottery_miner/stratum.py` sends `mining.suggest_difficulty` (`1.0`) after `mining.authorize` and tracks `mining.submit` message IDs explicitly so suggest-difficulty replies are never miscounted as shares. `public-pool.io` immediately lowers share difficulty from `100000` to `1.0`.
- **Live Service**: `lottery-miner.service` enabled and active on the Pi 4 (plus systemd drop-in `/etc/systemd/system/lottery-miner.service.d/governor.conf` to lock the `performance` CPU governor on boot). Local dashboard active at `http://192.168.2.124:8765/`.
- **Verified Live Telemetry** (`status.json` after 438.3 s continuous mining, 4.31 billion hashes):
  - `pool_connected: true`, `pool_authorized: true`, `pool_difficulty: 1.0`, `pool_error: ""`
  - **Accepted Share Verified End-to-End**: `pool_shares_accepted: 1`, `pool_shares_rejected: 0`, `pool_shares_stale: 0`, confirmed by `public-pool.io` API (`bestDifficulty: 1.1263`)
  - Sustained live hashrate: **9.82 – 9.89 MH/s** (`9,885,522 H/s` at 438 s) on 4 cores (`NEON+scalar` backend)
  - Steady-state CPU temp: **67.2 °C** (`vcgencmd`), `temp_throttled: false`, `throttled=0x0`
  - Live pool dashboard and stats: `https://web.public-pool.io/#/app/bc1qymwqvxw47tuzwpn32sfa3r5ha9wmypfyt0h98y`

---

## Verification & Tests

- **On Pi 4 (`aarch64`)**:
  - `make -C native CC=gcc test`: `scalar: passed`, `NEON: passed`, `NEON+scalar: passed` (verified at both 1800 MHz and 2000 MHz, covering genesis, block 125552, all 13-way lanes, macro-batch boundaries, random headers across tails 1..27, round-60 false positives up to 104-nonce batches, multi-hit, and concurrent abort).
  - `python3 tools/run_harness.py`: **48/48 Python unit tests passed** (0 skipped) + native C test suite passed.
- **On Windows x86 host**:
  - `python tools/run_harness.py`: **48 tests ran, OK** (43 passed, 5 Linux `.so` tests skipped) + MinGW scalar C tests passed.

---

## Commits Pushed to `origin/test-harness`

1. `10e5f32` — `Add 13-way AArch64 NEON+scalar and 4-way NEON assembly scan kernels`
2. `d2933eb` — `Configure public-pool.io solo mining with suggest_difficulty support`
3. `11b2e3f` — `Read Pi CPU temp from sysfs and cache throttle checks to reduce pool loop overhead`
