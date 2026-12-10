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

## 2026-12-10 follow-up

Step A was already complete. The deployed kernel matched the 352fd07 release on test-harness. The new sweep tested scalar and NEON instruction order, shared block length, and round-60 top-word filtering.

The Raspberry Pi 4 reported 3,938,004 kB of usable RAM. GCC 14.2.0 built the kernels. Measurements used the performance governor at 2.0 GHz, pinned the one-thread run to core 3, and let the four-thread run use all cores. The benchmark held the Pi's shared benchmark lock and stopped the miner for each timed sweep. Screening used 6 million nonces per run. Finalists used four interleaved runs of 16 million nonces per thread count. The table reports their medians. The hardware counters measured cycles and retired instructions. Samples below 98% of the nominal CPU cycle budget or with current throttling or an out-of-range clock were excluded. A candidate had to pass the native scalar, NEON, and hybrid test_sha256d suite before timing. The Pi 4 skipped the SHA2 extension tests.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Starting live kernel (352fd07) | 713.17 | 11,092,096 | 2.637 / 2.636 | Reference |
| Even scalar spacing, start phase, NEON first | 753.75 | 10,493,120 | 2.495 / 2.494 | Rejected |
| Even scalar spacing, start phase, scalar first | 752.93 | 10,502,658 | 2.498 / 2.497 | Rejected |
| Even scalar spacing, quarter phase, NEON first | 753.20 | 10,503,306 | 2.497 / 2.496 | Rejected |
| Even scalar spacing, quarter phase, scalar first | 753.37 | 10,493,444 | 2.496 / 2.495 | Rejected |
| Even scalar spacing, half phase, NEON first | 754.12 | 10,486,138 | 2.494 / 2.493 | Rejected |
| Even scalar spacing, half phase, scalar first | 750.47 | 10,485,405 | 2.506 / 2.505 | Rejected |
| Even scalar spacing, three-quarter phase, NEON first | 751.33 | 10,476,462 | 2.503 / 2.502 | Rejected |
| Even scalar spacing, three-quarter phase, scalar first | 751.23 | 10,526,341 | 2.504 / 2.503 | Rejected |
| Even scalar spacing, end phase, NEON first | 749.70 | 10,553,221 | 2.509 / 2.508 | Rejected |
| Even scalar spacing, end phase, scalar first | 750.93 | 10,536,440 | 2.505 / 2.504 | Rejected |
| NEON ALU first when mixing compression and message instructions | 712.71 | 11,095,709 | 2.639 / 2.638 | Rejected |
| Prefer NEON compression earlier in each round | 721.60 | 10,915,907 | 2.606 / 2.605 | Rejected |
| Prefer NEON message expansion earlier in each round | 719.15 | 10,993,151 | 2.615 / 2.614 | Rejected |
| NEON Choose with AND, BIC and ORR | 729.83 | 10,833,267 | 2.602 / 2.601 | Rejected |
| NEON Majority with AND and ORR | 735.69 | 10,782,245 | 2.605 / 2.610 | Rejected |
| Apply both NEON logic rewrites | 753.53 | 10,487,577 | 2.568 / 2.566 | Rejected |
| Scalar message expansion with independent sigma sums | 717.27 | 10,976,611 | 2.622 / 2.624 | Rejected |
| Scalar Majority with BIC | 713.66 | 11,087,027 | 2.635 / 2.634 | Rejected |
| Scalar Choose with XOR, AND and XOR | 713.59 | 11,081,300 | 2.636 / 2.634 | Rejected |
| Scalar sigma0 with an independent right shift | 714.14 | 11,080,458 | 2.651 / 2.649 | Rejected |
| Emit NEON compression before message expansion | 785.80 | 10,067,185 | 2.393 / 2.392 | Rejected |
| Alternate four compression and four message instructions | 740.49 | 10,676,341 | 2.540 / 2.538 | Rejected |
| Shared block of 7 NEON and 24 scalar rounds | 727.97 | 10,885,329 | 2.584 / 2.588 | Rejected |
| Shared block of 8 NEON and 24 scalar rounds | 717.17 | 11,000,218 | 2.622 / 2.621 | Rejected |
| Shared block of 10 NEON and 24 scalar rounds | 718.87 | 10,984,344 | 2.619 / 2.623 | Rejected |
| Shared block of 11 NEON and 24 scalar rounds | 724.94 | 10,924,233 | 2.599 / 2.601 | Rejected |
| Combine scalar Choose and Sigma1 before updating h | 715.80 | 11,046,330 | 2.627 / 2.626 | Rejected |
| Update scalar d in two steps | 722.18 | 10,938,849 | 2.663 / 2.662 | Rejected |
| Start scalar Majority before updating d | 715.09 | 10,995,264 | 2.630 / 2.628 | Rejected |
| Combine NEON Choose and Sigma1 before updating h | — | — | — | Rejected by test_sha256d |
| Compute the NEON Sigma1 sum before Majority | — | — | — | Rejected by test_sha256d |
| Scalar filter branch interleaved with NEON | — | — | — | Rejected by test_sha256d |
| Choose scalar pairs on equal progress | 712.29 | 11,106,672 | 2.640 / 2.639 | Rejected |
| Delay scalar pairs by half an instruction | 716.79 | 11,004,853 | 2.624 / 2.623 | Rejected |
| Delay scalar pairs by one instruction | 715.07 | 11,049,233 | 2.630 / 2.629 | Rejected |
| Delay scalar pairs by one and a half instructions | 713.05 | 11,095,437 | 2.638 / 2.636 | Rejected |
| Advance scalar pairs by half an instruction | 713.05 | 11,103,729 | 2.638 / 2.636 | Rejected |
| Advance scalar pairs by one instruction | 714.86 | 11,062,330 | 2.631 / 2.629 | Rejected |
| Start each mixed region with a scalar pair | 715.76 | 11,113,787 | 2.628 / 2.642 | Rejected |
| Delay scalar pairs by one instruction in the shared block | 715.82 | 11,032,199 | 2.627 / 2.625 | Rejected |
| Advance scalar pairs by one instruction in the shared block (009d507) | 710.05 | 11,139,405 | 2.648 / 2.648 | Kept, superseded |
| Use single scalar instructions in the shared block | 720.01 | 10,980,486 | 2.612 / 2.611 | Rejected |
| NEON ALU first in the hybrid kernel only | 712.67 | 11,101,720 | 2.639 / 2.638 | Rejected |
| NEON ALU first in the shared block only | 713.35 | 11,105,629 | 2.636 / 2.640 | Rejected |
| NEON ALU first outside the shared block | 713.73 | 11,083,884 | 2.635 / 2.634 | Rejected |
| NEON ALU first in the second hash outside the shared block | 716.17 | 11,043,321 | 2.626 / 2.625 | Rejected |
| Count top-word matches with conditional increment | 715.76 | 11,050,285 | 2.627 / 2.625 | Rejected |
| Conditional filter increment plus NEON ALU first | 713.14 | 11,094,155 | 2.637 / 2.635 | Rejected |
| Keep the scalar filter branch and its target together | 714.35 | 11,072,264 | 2.632 / 2.634 | Rejected |
| Contiguous scalar filter branch plus NEON ALU first | 713.98 | 11,083,900 | 2.633 / 2.633 | Rejected |
| Keep both filter branches contiguous | 714.40 | 11,083,430 | 2.631 / 2.631 | Rejected |
| Contiguous filter branches plus NEON ALU first | 714.77 | 11,060,573 | 2.630 / 2.629 | Rejected |
| **Choose scalar pairs on ties plus NEON ALU first (7c46525)** | 709.57 | 11,143,978 | 2.650 / 2.649 | **Kept** |
| Choose scalar pairs on ties plus conditional filter increment | 715.47 | 11,049,843 | 2.628 / 2.626 | Rejected |
| Choose scalar pairs on ties plus NEON ALU first and conditional filter increment | 712.17 | 11,049,185 | 2.640 / 2.638 | Rejected |
| Earlier scalar pairs in the shared block plus NEON ALU first | 710.19 | 11,137,466 | 2.648 / 2.647 | Rejected |
| Advance scalar pairs by half an instruction in the shared block | 713.57 | 11,079,014 | 2.636 / 2.634 | Rejected |
| Advance scalar pairs by one and a half instructions in the shared block | 716.10 | 11,046,878 | 2.626 / 2.625 | Rejected |
| Advance scalar pairs by two instructions in the shared block | 714.51 | 11,021,514 | 2.632 / 2.630 | Rejected |
| Earlier scalar pairs in the shared block plus conditional filter increment | 715.60 | 11,058,282 | 2.627 / 2.627 | Rejected |
| Earlier scalar pairs in the shared block plus contiguous scalar filter branch | 714.44 | 11,072,308 | 2.631 / 2.630 | Rejected |
| Earlier scalar pairs in the shared block plus both contiguous filter branches | 715.40 | 11,070,181 | 2.627 / 2.628 | Rejected |
| Earlier scalar pairs in the shared block plus scalar pairs on ties | 711.90 | 11,115,419 | 2.642 / 2.643 | Rejected |

The selected kernel reduced cycles per hash by 0.51% and raised four-thread throughput by 0.47% in the confirmation runs.
