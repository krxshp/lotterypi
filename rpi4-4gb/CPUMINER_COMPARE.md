# SHA-256d Benchmark Comparison: JayDDee `cpuminer-opt` v26.1 vs. LotteryPi Native Miner (Raspberry Pi 4)

## Test Hardware & Conditions

- **Board**: Raspberry Pi 4 Model B Rev 1.4 (BCM2711 Cortex-A72, 4 cores, NEON only — no ARMv8 SHA2/AES crypto extensions)
- **OS / Compiler**: Raspberry Pi OS Lite 64-bit (`aarch64`, Linux `6.18.34+rpt-rpi-v8`), Debian `gcc 14.2.0`
- **Clock / Voltage / Governor**: `2.0 GHz` (`vcgencmd measure_clock arm`: `2000.5 MHz`, `arm_freq=2000`, `over_voltage=5`, `volt=0.9950 V`, `performance` governor locked across all cores)
- **Throttling**: `vcgencmd get_throttled` remained `0x0` before, during, and after every benchmark run
- **Service State**: `lottery-miner.service` stopped during all benchmarks, then restarted and verified afterward
- **`cpuminer-opt` Build**: Official release [`v26.1`](https://github.com/JayDDee/cpuminer-opt/releases/tag/v26.1) compiled natively on the Pi with:
  ```bash
  ./autogen.sh
  CFLAGS="-O3 -march=native -Wall -flax-vector-conversions" ./configure --with-curl
  make -j 4
  ```
  (`arm-build.sh` is not present in `v26.1` and `build-armv8.sh` cross-compiles for `+crypto+sha2+aes` Cortex-A76; `-march=native` resolved to `-mcpu=cortex-a72+crc`, matching the native ARMv8 target in `armbuild-all.sh` and selecting `SHA256D_4WAY` / `scanhash_sha256d_4x32` with `SW features: armv8 NEON`.)

---

## Apples-to-Apples SHA-256d Results at 2.0 GHz

`cpuminer-opt` was run for `130 s` (> 2 minutes) each at `-t 1` and `-t 4` (`--benchmark -a sha256d --hash-meter --no-color --time-limit=130`), followed immediately by our `native/bench_sha256d` (`25,000,000` hashes) at the same `2000.5 MHz` clock.

| Miner / Backend | Version / Commit | 1T Hashrate | 4T Hashrate | 1T Cycles/Hash (@ 2.0 GHz) | 4T Core-Cycles/Hash (@ 2.0 GHz) | Steady Temp / Throttled | vs. `cpuminer-opt` (4T) |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| **JayDDee `cpuminer-opt`** (`sha256d`, 4-way NEON C intrinsics) | `v26.1` | 1,625,740 H/s *(1,623,460 H/s cum.)* | 6,459,660 H/s *(6,469,300 H/s run 1)* | 1,230.2 | 1,238.5 | 50.6 °C (1T) / 62.8–63.3 °C (4T) / `0x0` | 1.00× (baseline) |
| **LotteryPi `bench_sha256d` — `scalar`** (C) | `d7cf853` | 1,609,849 H/s | 6,379,283 H/s* | 1,242.4 | 1,254.1 | 53.0–58.9 °C / `0x0` | 0.99× (-1.2%) |
| **LotteryPi `bench_sha256d` — `NEON`** (4-way AArch64 asm) | `d7cf853` | 2,022,439 H/s | 8,009,052 H/s | 988.9 | 998.9 | 55.5–58.9 °C / `0x0` | **1.24× (+24.0%)** |
| **LotteryPi `bench_sha256d` — `NEON+scalar`** (13-way dual-issue AArch64 asm) | `d7cf853` | **2,511,600 H/s** | **9,937,431 H/s** | **796.3** | **805.0** | 58.9 °C (bench) / 65.7 °C (live 4T) / `0x0` | **1.54× (+53.8%)** |

*\*`scalar` 4T reference from the uncontested `2.0 GHz` `RESULT.md` baseline; `scalar` 1T (`1,609,849 H/s`), `NEON` 1T/4T (`2,022,439` / `8,009,052 H/s`), and `NEON+scalar` 1T/4T (`2,511,600` / `9,937,431 H/s`) were all measured directly in this session right after `cpuminer-opt` at `2000.5 MHz`.*

### Additional Notes

- **1T vs 4T scaling**: Both `cpuminer-opt` (`6,459,660 / 1,625,740 = 3.973×`, 99.3% efficiency) and our `NEON+scalar` kernel (`9,937,431 / 2,511,600 = 3.957×`, 98.9% efficiency) scale nearly linearly across all 4 Cortex-A72 cores with zero thermal throttling.
- **Why LotteryPi is 1.54× faster on Pi 4**:
  1. On ARMv8 CPUs without hardware `SHA2` instructions, `cpuminer-opt` falls back to `scanhash_sha256d_4x32` (`algo/sha/sha256d-4way.c`), a portable C-intrinsics 4-way NEON implementation that leaves Cortex-A72's scalar integer pipelines idle and incurs compiler register spills and full 64-round second-hash evaluation.
  2. Even our pure 4-way NEON AArch64 assembly kernel (`8.01 MH/s`) beats `cpuminer-opt` (`6.46 MH/s`) by **+24.0%** via zero-spill register allocation, `SRI`-based rotations, software-pipelined `W+K`, and round-60 early-exit filtering.
  3. Our default 13-way dual-issue `NEON+scalar` AArch64 assembly kernel (`9.94 MH/s`, `796.3 cy/h` 1T) feeds both Cortex-A72's NEON and scalar execution units simultaneously (8 NEON + 5 scalar lanes per two passes) while staying within the 48 KiB L1 instruction cache — beating `cpuminer-opt` `v26.1` by **+54.5% (1T) / +53.8% (4T)**.

---

## Post-Benchmark Live Miner Verification

`lottery-miner.service` was restarted immediately after the benchmarks and verified via `http://127.0.0.1:8765/status.json`:

- `running: true`, `worker_count: 4`, `hashes_per_second: 9,714,956 H/s` (ramping to steady ~9.8+ MH/s at 89.5 s uptime)
- `pool_host: "public-pool.io"`, `pool_connected: true`, `pool_authorized: true`, `pool_difficulty: 1.0`, `pool_error: ""`
- `frequency(48)=2000478464` (`2.000 GHz`), `temp=65.2 °C`, `temp_throttled: false`, `throttled=0x0`
