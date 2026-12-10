# Raspberry Pi 4 SHA-256d optimization rounds

## 2026-12-10

The starting live kernel was `7f15516`, the packed-load 13-way `SRI` kernel. The 13-way `SHL` + `USRA` kernel from `6197528` passed `test_sha256d`, became the default in `6ff2f55` on `test-harness`, and was deployed before the optimization sweep. The restarted miner reported a connected and authorized pool.

The prior lane-split and instruction-cache measurements guided the sweep. The new candidates varied instruction grouping, round scheduling, paired constant loads, batch size, the top-word check, and lane count. [Pi 4 results](RESULT.md), [SHL and USRA results](RESULT_CODEX.md), [packed-load and lane-split results](https://github.com/krxshp/lotterypi/blob/7f15516/RESULT.md), [cpuminer comparison](https://github.com/krxshp/lotterypi/blob/test-harness/CPUMINER_COMPARE.md).

Measurements used GCC 14.2.0 on the Cortex-A72 at 2.0 GHz with the performance governor. The benchmark held the Pi's benchmark lock and stopped the live service for each sweep. It scanned 10 million nonces per screening run and 16 million per confirmation run. One-thread runs were pinned to core 3. Four-thread runs used all four cores. Cycle and instruction counts came from `perf stat`. IPC is instructions divided by cycles. Samples below 98% of the CPU cycle budget or outside the clock and throttle checks were discarded. Each timed candidate passed the Pi's native `test_sha256d` suite. The Pi skipped the SHA2 path because it lacks that instruction extension.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Prior live 13-way packed `SRI` (`7f15516`) | 786.36 | 10,056,345 | 2.392 / 2.391 | Starting reference |
| 13-way `SHL` + `USRA` (`6197528`) | 747.58 | 10,577,791 | 2.562 / 2.561 | Kept in Step A |
| Packed loads + `USRA`, original rotate spacing | 750.36 | 10,544,588 | 2.506 / 2.506 | Rejected |
| Packed loads + `USRA`, alternate shift/ALU mix | 749.77 | 10,491,681 | 2.508 / 2.509 | Rejected |
| Packed loads + early `d` update in shared rounds | 753.43 | 10,500,974 | 2.502 / 2.501 | Rejected |
| Packed loads + early `d` update across rounds | 760.99 | 10,358,971 | 2.495 / 2.495 | Rejected |
| Base + early `d` update across rounds | 758.53 | 10,429,489 | 2.549 / 2.548 | Rejected |
| Packed loads + vector dependency scheduling | 751.55 | 10,538,519 | 2.502 / 2.505 | Rejected |
| Base + branch on NEON top-word match | 748.17 | 10,571,872 | 2.560 / 2.559 | Rejected |
| Packed loads + branch on NEON top-word match | 749.28 | 10,550,267 | 2.510 / 2.508 | Rejected |
| Packed loads + branch in both filter streams | — | — | — | Rejected by `test_sha256d` |
| Base + XOR/AND/XOR for NEON Choose | 774.37 | 10,171,738 | 2.497 / 2.496 | Rejected |
| Base + dependency scheduling in 48-instruction windows | 749.60 | 10,513,241 | 2.555 / 2.554 | Rejected |
| Packed loads + dependency scheduling in 48-instruction windows | 745.59 | 10,574,335 | 2.522 / 2.521 | Rejected |
| Base + dependency scheduling in 72-instruction windows, shared block only | 753.99 | 10,489,125 | 2.540 / 2.541 | Rejected |
| Packed loads + dependency scheduling in 72-instruction windows, shared block only | 753.00 | 10,505,302 | 2.498 / 2.497 | Rejected |
| Base + two NEON and two scalar instructions per group (`e727c40`) | 727.51 | 10,870,530 | 2.633 / 2.632 | Kept |
| Packed loads + two NEON and two scalar instructions per group (`92dfb23`) | 727.24 | 10,882,193 | 2.586 / 2.586 | Kept |
| Base 2:2 grouping, batch of four groups | 728.65 | 10,836,370 | 2.629 / 2.629 | Rejected |
| Base 2:2 grouping, batch of 16 groups | 727.73 | 10,850,474 | 2.632 / 2.631 | Rejected |
| Base 2:2 grouping, batch of 32 groups | 727.64 | 10,854,468 | 2.632 / 2.631 | Rejected |
| Base 2:2 grouping, trimmed nonce and state initialization | 730.48 | 10,838,112 | 2.621 / 2.623 | Rejected |
| Base + two NEON and one scalar instruction per group | 744.87 | 10,568,258 | 2.571 / 2.570 | Rejected |
| Base + 2:3 NEON/scalar grouping | 758.43 | 10,403,603 | 2.525 / 2.524 | Rejected |
| Base + 3:2 NEON/scalar grouping | 748.22 | 10,508,611 | 2.560 / 2.558 | Rejected |
| Base + 3:3 NEON/scalar grouping | 753.99 | 10,482,943 | 2.540 / 2.540 | Rejected |
| Base + 4:4 NEON/scalar grouping | 792.53 | 9,961,900 | 2.417 / 2.416 | Rejected |
| Base + 4:5 NEON/scalar grouping | 787.75 | 10,042,346 | 2.431 / 2.430 | Rejected |
| Base + 5:4 NEON/scalar grouping | 815.30 | 9,702,928 | 2.349 / 2.350 | Rejected |
| Packed loads + 2:3 NEON/scalar grouping | 751.70 | 10,489,110 | 2.502 / 2.501 | Rejected |
| Packed loads + 3:2 NEON/scalar grouping | 747.26 | 10,482,096 (discarded) | 2.517 / 2.515 (discarded) | Rejected |
| Packed loads + 3:3 NEON/scalar grouping | 747.02 | 10,551,110 | 2.518 / 2.518 | Rejected |
| Packed loads + 4:4 NEON/scalar grouping | 774.91 | 10,198,343 | 2.427 / 2.426 | Rejected |
| 12-way (8 NEON + 4 scalar) | 772.49 | 10,242,820 | 2.349 / 2.348 | Rejected |
| 12-way (8 NEON + 4 scalar) + early `d` update | 774.59 | 10,173,630 | 2.348 / 2.347 | Rejected |
| Base + 1:3 NEON/scalar grouping | 760.74 | 10,354,620 | 2.518 / 2.516 | Rejected |
| Base + 1:4 NEON/scalar grouping | 735.88 | 10,756,917 | 2.603 / 2.604 | Rejected |
| Packed loads + 1:3 NEON/scalar grouping | 753.71 | 10,483,799 | 2.495 / 2.494 | Rejected |
| Packed loads + 1:4 NEON/scalar grouping | 722.77 | 10,944,224 | 2.602 / 2.601 | Rejected |
| Base + 1:2 NEON/scalar grouping (`c2eab22`) | 715.84 | 11,035,066 | 2.676 / 2.675 | Kept, superseded by packed loads |
| **Packed loads + 1:2 NEON/scalar grouping (`352fd07`)** | **713.38** | **11,070,676** | **2.636 / 2.636** | **Kept** |

The final two rows use medians from three interleaved confirmations. The winning 13-way kernel cut cycles per hash by 4.6% and raised four-thread throughput by 4.7% from the Step A baseline. Grouping one NEON instruction with up to two scalar instructions increased IPC. Packed constants then reduced retired instructions per hash from about 1,915 to 1,880.

The exact release passed all 48 Python harness tests and the scalar, NEON, and hybrid native tests on the Pi. The tested library matched the benchmarked binary. Commit `0aa6eb1` promoted `352fd07` on `test-harness`. The restarted `lottery-miner.service` loaded that library, and `status.json` showed `pool_connected=true`, `pool_authorized=true`, and 10,468,128 H/s on four workers at 15.2 seconds of uptime.
