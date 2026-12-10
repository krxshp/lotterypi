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

Configured in `/boot/firmware/config.txt` (warranty-safe `over_voltage=5`, `volt=0.9950 V`, `throttled=0x0`), verified bit-exact across back-to-back `make -C native CC=gcc test` runs:

| Benchmark (`10,000,000` native / `8,000,000` ctypes) | 1 Thread | 4 Threads | Temp / Throttle |
| --- | ---: | ---: | --- |
| Python `hashlib` (`tools.bench_hash`) | 163,018 H/s | — | — |
| `scalar` (`bench_sha256d`) | 1,611,055 H/s | 6,379,283 H/s | 49.1 °C / `0x0` |
| `NEON` (`bench_sha256d`) | 2,024,076 H/s | 8,014,603 H/s | 49.1 °C / `0x0` |
| `NEON+scalar` (`bench_sha256d`) | **2,512,279 H/s** | **9,945,486 H/s** | 49.1 °C / `0x0` |
| `NEON+scalar` (`tools.bench_hash` ctypes) | **2,496,299 H/s** | **9,938,510 H/s** | 49.1 °C / `0x0` |
| **Live `PoolMiner` sustained (`public-pool.io`)** | — | **9,823,726 – 9,885,522 H/s** | 61.3 – 68.7 °C / `0x0` |

Overall gain vs. the prior `b06257a` 6-way hybrid baseline (`8.44 MH/s`): **+5.9% from pure AArch64 kernel work** (`8.94 MH/s` at 1.8 GHz) and **+17.8% combined** (`9.95 MH/s` native / `9.89 MH/s` sustained live pool mining at stock-safe 2.0 GHz). Overall gain vs. the earlier pure-NEON baseline (`6.94 MH/s`): **+43.3%**.

---

## Key Optimizations Implemented

1. **13-way AArch64 dual-issue hybrid kernel (`native/sha256d_aarch64.S`, `native/gen_aarch64_asm.py`)**:
   - Processes **13 nonces per two NEON passes** (8 NEON lanes + 5 scalar lanes = **6.5 lanes/pass**), matching Cortex-A72's empirical peak dual-issue ratio (vs. 6.0 lanes/pass in the previous C intrinsics kernel).
   - Zero register spills (`v0..v7` state, `v8..v23` message schedule, `v24..v31` temporaries; `w0..w7` scalar state, `w8..w23` scalar schedule, `w24/w27` ping-pong `b ^ c` majority carry).
   - Software-pipelines `W[r+1] + K[r+1]` into round `r` with shift/ALU interleaving (`smart_mix`) and uses `SRI` rotations for `Sigma0/Sigma1/Sum0/Sum1` to minimize 3-wide decode pressure.
   - Shares a single `9 NEON + 24 scalar` full-round subroutine (called 3 times per pass) and batches 8 groups per macro-batch (104 nonces) so the active code footprint stays at **39.9 KiB per phase / 44.6 KiB total** — strictly inside Cortex-A72's 48 KiB 3-way set-associative L1 instruction cache.
   - Brings Cortex-A72 cost down to **796.2 cycles/hash** (within ~2% of the microarchitectural roof).
2. **4-way zero-spill AArch64 NEON kernel (`sha256d_n4_chunk_aarch64`)**:
   - Replaces the C intrinsics 8-lane/4-lane hot loops with a 19.1 KiB software-pipelined AArch64 assembly kernel (`6.94 -> 7.21 MH/s` at 1.8 GHz, `8.01 MH/s` at 2.0 GHz) and serves as the 4..12 tail path for the 13-way hybrid scanner.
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
