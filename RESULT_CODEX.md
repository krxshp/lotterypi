# Raspberry Pi 4 SHA-256d kernel results

## Measured throughput

The 13-way hybrid with `SHL` + `USRA` reached 10.58 MH/s at 2.0 GHz, a 6.5% increase. The one-thread cost fell by 6.1% to 748 cycles per hash.

| Clock | Candidate | Cycles/hash (1T) | H/s (4T) | IPC (1T / 4T) | Code size (bytes) |
| --- | --- | ---: | ---: | ---: | ---: |
| 2.0 GHz | `h13_v7_3c9_k8` | 796.4 | 9,934,099 | 2.405 / 2.404 | 46,968 |
| 2.0 GHz | **13-way `SHL` + `USRA`** | **748.0** | **10,577,728** | **2.561 / 2.561** | **46,968** |
| 1.8 GHz | `h13_v7_3c9_k8` | 796.7 | 8,926,538 | 2.404 / 2.404 | 46,968 |
| 1.8 GHz | **13-way `SHL` + `USRA`** | **748.0** | **9,511,452** | **2.561 / 2.560** | **46,968** |
| 1.8 GHz | `USRA` with vector list scheduling | 746.4 | 9,496,134 | 2.566 / 2.565 | 46,968 |

## NEON rotations

The four-lane message schedule and compression rounds now form each 32-bit right rotation with `SHL` followed by `USRA`. The left-shifted and right-shifted halves occupy disjoint bits, so addition assembles the same word as `SRI`. Cortex-A72 issues one `USRA` per cycle on F1. Its 128-bit `SRI` issues once every two cycles. The change applies to the two NEON passes of the 13-way hybrid and to the standalone four-lane path. [Arm Cortex-A72 Software Optimization Guide, §3.14](https://documentation-service.arm.com/static/5ed75eeeca06a95ce53f93c7#page=25)

Both rotation sequences retired about 1,915 instructions per hash. Paired scalar constant loads with `USRA` retired about 1,901 instructions per hash and took 754 cycles per hash on one thread. Splitting a scalar rotate out of a shifted `EOR` reached 2.61 IPC with more retired instructions and took 749–750 cycles per hash.

## Method

- Raspberry Pi 4 with 64-bit Raspberry Pi OS, GCC 14.2.0, and `-mtune=cortex-a72`. The performance governor held the CPU at the indicated clock during the runs.
- A temporary copy of `bench_sha256d` called the existing benchmark once per invocation for `SHA256D_IMPL_NEON_HYBRID`, using one or four threads. The one-thread case ran on core 3. The four-thread case could use all four cores. Each reported invocation scanned ten million nonces against the all-zero target.
- `perf stat -e cycles,instructions,L1-icache-load-misses` collected PMU counts. Cycles per hash divides one-thread PMU cycles by the nonce count. IPC divides retired instructions by PMU cycles. Code size is the ELF symbol size of `sha256d_h13_chunk_aarch64`, including its shared round block.
- The table uses medians where measurements were repeated. Competing benchmarks interrupted some sweeps. The reported four-thread samples used at least 98% of the nominal four-core cycle budget.
- Every timed candidate passed the native `test_sha256d` suite on the Pi. The scalar, NEON, and hybrid backends passed. The SHA2-extension backend was skipped because the Pi 4 lacks that extension.
