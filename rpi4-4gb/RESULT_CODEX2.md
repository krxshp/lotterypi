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

## 2026-12-10 third round

The deployed `7c46525` kernel served as the reference. The Pi reported 3,938,004 kB of usable RAM and ran GCC 14.2.0 with the performance governor at 2.0 GHz. The sweep followed the earlier LotteryPi results, the cpuminer comparison, and the wider-kernel experiments. The wider experiments found substantial L1 instruction-cache pressure above the 48 KiB capacity and already covered several scalar and NEON lane ratios.

Each timed candidate passed `test_sha256d` on the Pi. Scans used six million nonces for screening and eight million for the final combination screen. The italicized rows show medians from five interleaved confirmation runs of 16 million nonces at each thread count. One-thread runs used core 3 and four-thread runs used all cores. The sweep acquired the shared benchmark lock, checked for benchmark processes and agy jobs, and paused the live service during timing. IPC uses retired instructions divided by PMU cycles. Samples outside 98–102% of the expected core cycle budget, outside 2 MHz of 2.0 GHz, or with active throttle flags were discarded.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| *Live 13-way kernel (`7c46525`)* | 709.66 | 11,146,349 | 2.650 / 2.649 | Confirmed reference |
| Start scalar message sigmas with rotate 18 or 19 | 710.22 | 11,136,844 | 2.648 / 2.647 | Rejected |
| Start scalar message sigmas with a logical shift | 710.12 | 11,129,748 | 2.648 / 2.647 | Rejected |
| Logical shift as first scalar XOR, initial variant | — | — | — | Rejected by `test_sha256d` |
| Logical shift as first scalar XOR, corrected | 709.95 | 11,132,537 | 2.649 / 2.647 | Rejected |
| Add the scalar message words before either sigma | 711.75 | 11,137,315 | 2.642 / 2.647 | Rejected |
| Add the scalar message words between the two sigmas | 709.79 | 11,104,926 | 2.650 / 2.648 | Rejected |
| Add the scalar message words after the first sigma | 710.43 | 11,124,573 | 2.647 / 2.647 | Rejected |
| Move the NEON constant load ahead of the second shift-accumulate | 712.45 | 11,094,952 | 2.640 / 2.637 | Rejected |
| Move the NEON message XOR ahead of the second shift-accumulate | 711.59 | 11,109,560 | 2.643 / 2.641 | Rejected |
| Load precomputed sums directly into the first-hash NEON state | 714.56 | 11,064,944 | 2.631 / 2.634 | Rejected |
| Load precomputed sums directly into the second-hash NEON state | 710.16 | 11,139,855 | 2.648 / 2.645 | Rejected |
| Load precomputed sums directly into both NEON states | 713.01 | 11,092,263 | 2.636 / 2.635 | Rejected |
| Start shared rounds 16 bytes into a cache line | 710.10 | 11,134,355 | 2.649 / 2.647 | Rejected |
| Start shared rounds 32 bytes into a cache line | 709.97 | 11,134,590 | 2.649 / 2.647 | Rejected |
| *Start shared rounds 48 bytes into a cache line* | 709.67 | 11,151,447 | 2.650 / 2.650 | Rejected after confirmation |
| Start hybrid pass 16 bytes into a cache line with zero padding | — | — | — | Rejected by `test_sha256d` |
| Start hybrid pass 32 bytes into a cache line with zero padding | — | — | — | Rejected by `test_sha256d` |
| Start hybrid pass 48 bytes into a cache line with zero padding | — | — | — | Rejected by `test_sha256d` |
| Start hybrid pass 16 bytes into a cache line with NOP padding | 710.29 | 11,143,565 | 2.648 / 2.647 | Rejected |
| Start hybrid pass 32 bytes into a cache line with NOP padding | 710.17 | 11,134,375 | 2.648 / 2.647 | Rejected |
| Start hybrid pass 48 bytes into a cache line with NOP padding | 711.78 | 11,139,424 | 2.642 / 2.647 | Rejected |
| Initialize scalar Majority carry in its final register | 710.34 | 11,135,821 | 2.648 / 2.646 | Rejected |
| Pair shared NEON constants starting at odd rounds | 714.10 | 11,080,074 | 2.632 / 2.631 | Rejected |
| Pair shared NEON constants and interleave the second add | 712.06 | 11,109,973 | 2.639 / 2.638 | Rejected |
| Pair shared NEON constants starting at even rounds | 711.74 | 11,112,259 | 2.641 / 2.640 | Rejected |
| Pair shared NEON constants with the next message prefix interleaved | 712.06 | 11,108,903 | 2.639 / 2.638 | Rejected |
| Pair shared NEON constants with the next add after the prefix | 714.00 | 11,082,256 | 2.632 / 2.630 | Rejected |
| NEON Choose with BIT | 713.04 | 11,080,845 | 2.638 / 2.636 | Rejected |
| NEON Choose with BIF | 712.86 | 11,094,827 | 2.638 / 2.637 | Rejected |
| NEON Choose with BIT and an earlier move | 711.34 | 11,088,711 | 2.644 / 2.646 | Rejected |
| NEON Choose with BIF and an earlier move | 711.34 | 11,115,135 | 2.644 / 2.643 | Rejected |
| NEON Choose with BSL and an earlier move | 712.55 | 11,101,412 | 2.639 / 2.638 | Rejected |
| Skip the scalar filter store on a miss | 711.69 | 11,116,437 | 2.642 / 2.640 | Rejected |
| Skip both filter stores on a miss | 711.28 | 11,123,663 | 2.643 / 2.642 | Rejected |
| Pair NEON constants for sparse rounds of the first hash | 712.30 | 11,028,148 | 2.639 / 2.638 | Rejected |
| *Pair NEON constants for padding rounds of the second hash* | 709.53 | 11,152,778 | 2.650 / 2.650 | Rejected after confirmation |
| Pair NEON constants for sparse rounds of both hashes | 711.54 | 11,114,040 | 2.641 / 2.640 | Rejected |
| Pair sparse NEON constants and include earlier rounds | 712.85 | 11,097,388 | 2.636 / 2.635 | Rejected |
| 8 groups per macro-batch | 710.07 | 11,140,739 | 2.649 / 2.648 | Rejected |
| 24 groups per macro-batch | 710.07 | 11,125,067 | 2.649 / 2.646 | Rejected |
| *32 groups per macro-batch* | 709.58 | 11,152,127 | 2.650 / 2.650 | Rejected after confirmation |
| 64 groups per macro-batch | 710.00 | 11,066,547 | 2.649 / 2.648 | Rejected |
| Prefer message expansion on NEON scheduling ties | 711.42 | 11,115,934 | 2.644 / 2.642 | Rejected |
| Prefer message expansion on NEON scheduling ties after a shift | 711.38 | 11,112,378 | 2.644 / 2.642 | Rejected |
| Prefer message expansion on NEON scheduling ties after an ALU operation | 710.13 | 11,138,623 | 2.648 / 2.647 | Rejected |
| Copy packed scalar constants into the stack frame | 710.12 | 11,140,423 | 2.648 / 2.647 | Rejected |
| Carry the next NEON sum and reuse a state register for Choose | 710.86 | 11,080,509 | 2.642 / 2.641 | Rejected |
| Pair second-hash padding constants and offset the shared block by 48 bytes | 710.33 | 11,137,126 | 2.647 / 2.649 | Rejected |
| *Pair second-hash padding constants, offset the shared block, and batch 32 groups* | 709.17 | 11,154,792 | 2.651 / 2.650 | **Kept, confirmed** |

The selected kernel loads three adjacent pairs of NEON round constants for the zero-padded words in the second hash. It also offsets the shared rounds by 48 bytes within a cache line and batches 32 groups of 13 nonces. It improved the median by 0.49 cycles/hash and 8,443 H/s. It beat the reference on cycles in four of five comparisons and on four-thread throughput in all five. The individual changes produced smaller or less consistent gains.

Four initial variants failed the native tests before timing. The scalar rotate rewrite duplicated one rotate, and the first pass-alignment variants placed zero bytes in an executable fall-through path. The corrected rotate and NOP-padding variants passed and are listed separately. The Pi skipped the native SHA2 extension test because the hardware lacks that extension.

## 2026-12-10 fourth round

The reference was the running 13-way kernel from `5c22c14`. Its native library matched the live binary. This round tested shared-round dependency scheduling, scalar constant setup, nonce and digest-buffer layout, and ways to combine the final top-word checks. The earlier wider-kernel experiments guided the decision to keep the 13-way layout within the Cortex-A72 instruction cache.

The Pi 4 reported 3,938,004 kB of usable RAM. GCC 14.2.0 built the candidates. The shared benchmark lock kept the miner paused and measurements ran with the performance governor at 2.0 GHz. Screening used six or eight million nonces, with one 16-million-nonce rerun. Finalists used five interleaved runs of 16 million nonces at each thread count. One-thread runs were pinned to core 3. Four-thread runs used all cores. Italicized rows report the confirmation medians. The table excludes individual samples outside 98–102% of the nominal core cycle budget, more than 2 MHz from 2.0 GHz, or with current throttle flags.

Every timed candidate passed the scalar, NEON, and hybrid cases in `test_sha256d`. The Pi 4 skipped the SHA2-extension case. Five initial nonce-pair builds exceeded the signed offset available to 32-bit `LDP` and `STP`. The first vector message-add rewrite duplicated an XOR and failed the native NEON test. The corrected rewrite passed and was slower.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| *Live 13-way kernel (5c22c14)* | 709.19 | 11,155,753 | 2.651 / 2.650 | Reference |
| Pack scalar nonce and stride in the original stack slots | - | - | - | Rejected at build |
| Track the scalar digest buffer by pointer | 710.79 | 11,135,147 | 2.645 / 2.645 | Rejected |
| Copy the packed scalar constants in vector pairs | 709.64 | 11,142,160 | 2.649 / 2.648 | Rejected |
| Combine scalar and NEON top-word comparisons with CCMP | 709.40 | 11,089,896 | 2.650 / 2.649 | Rejected |
| Accumulate NEON top-word matches with ADC | 710.70 | 11,081,669 | 2.645 / 2.644 | Rejected |
| Add paired scalar constants earlier in the shared block | 709.64 | 11,148,155 | 2.649 / 2.648 | Rejected |
| Original nonce pairs plus digest-buffer pointers | - | - | - | Rejected at build |
| Original nonce pairs plus packed constant setup | - | - | - | Rejected at build |
| Original nonce pairs plus CCMP | - | - | - | Rejected at build |
| Original nonce pairs plus earlier scalar constant add | - | - | - | Rejected at build |
| Add K to the next NEON state after each shared round | 709.97 | 11,143,139 | 2.648 / 2.647 | Rejected |
| Add K to the next NEON state immediately after its load | 716.44 | 11,000,359 | 2.624 / 2.623 | Rejected |
| Balance the vector message additions, initial version | - | - | - | Rejected by test_sha256d |
| Accumulate both top-word matches with ADC | 711.49 | 11,116,281 | 2.642 / 2.640 | Rejected |
| Combine top-word matches with CCMP and CINC | 710.43 | 11,133,371 | 2.646 / 2.645 | Rejected |
| Pack scalar nonce and stride in the context-addressable slots | 717.00 | 11,021,073 | 2.622 / 2.623 | Rejected |
| Context-addressable nonce pairs plus digest-buffer pointers | 716.71 | 11,051,938 | 2.622 / 2.624 | Rejected |
| Context-addressable nonce pairs plus packed constant setup | 716.56 | 10,989,371 | 2.623 / 2.623 | Rejected |
| Context-addressable nonce pairs plus CCMP | 716.42 | 11,040,119 | 2.623 / 2.622 | Rejected |
| Context-addressable nonce pairs plus earlier scalar constant add | 717.68 | 10,972,032 | 2.619 / 2.622 | Rejected |
| Load scalar nonce and stride as one 64-bit word | 710.12 | 11,139,879 | 2.648 / 2.646 | Rejected |
| Precompute part of NEON Choose in first-hash round 4 | 712.20 | 11,103,583 | 2.640 / 2.639 | Rejected |
| Digest-buffer pointers plus CCMP | 709.86 | 11,109,166 | 2.648 / 2.646 | Rejected |
| Packed constant setup plus digest-buffer pointers | 711.36 | 11,083,419 | 2.642 / 2.646 | Rejected |
| *Packed constant setup plus CCMP* | 708.99 | 11,158,472 | 2.651 / 2.651 | Rejected after confirmation |
| Shared NEON dependency scheduling with a range of two ready instructions | 710.27 | 11,097,355 | 2.647 / 2.645 | Rejected |
| *Shared NEON dependency scheduling with a range of four ready instructions* | 708.39 | 11,160,718 | 2.654 / 2.653 | Rejected after confirmation |
| Shared NEON dependency scheduling with a range of six ready instructions | 711.26 | 11,135,294 | 2.643 / 2.646 | Rejected |
| Shared NEON scheduling by critical-path depth, range four | 713.28 | 11,091,386 | 2.636 / 2.635 | Rejected |
| Shared NEON scheduling by critical-path depth, range eight | 713.92 | 11,075,548 | 2.634 / 2.632 | Rejected |
| Hybrid NEON dependency scheduling with a range of two ready instructions | 712.09 | 11,004,785 | 2.640 / 2.639 | Rejected |
| Hybrid NEON dependency scheduling with a range of four ready instructions | 719.25 | 10,995,563 | 2.614 / 2.613 | Rejected |
| Hybrid NEON scheduling by critical-path depth, range four | 712.85 | 11,107,584 | 2.638 / 2.640 | Rejected |
| Balance the vector message additions, corrected | 722.62 | 10,922,025 | 2.602 / 2.600 | Rejected |
| Combine top-word comparisons while preserving the two match bits | 710.41 | 11,089,989 | 2.646 / 2.644 | Rejected |
| Advance the scalar digest buffer with post-indexed loads and stores | 710.28 | 11,084,956 | 2.646 / 2.644 | Rejected |
| Post-indexed digest buffer plus context-addressable nonce pairs | 716.26 | 11,019,085 | 2.624 / 2.621 | Rejected |
| Start both scalar message rotations before either shifted XOR | 709.56 | 11,145,933 | 2.650 / 2.649 | Rejected |
| Parallel scalar rotates plus context-addressable nonce pairs | 716.72 | 11,031,930 | 2.623 / 2.621 | Rejected |
| Packed constant setup plus two-bit top-word filter | 710.37 | 11,111,954 | 2.646 / 2.645 | Rejected |
| Earlier scalar constant add plus packed constant setup | 710.76 | 11,147,199 | 2.645 / 2.648 | Rejected |
| Earlier scalar constant add plus digest-buffer pointers | 710.23 | 11,103,125 | 2.647 / 2.646 | Rejected |
| Earlier scalar constant add, digest-buffer pointers and packed constant setup | 710.30 | 11,106,908 | 2.646 / 2.645 | Rejected |
| Late NEON constant fold plus earlier scalar constant add | 710.07 | 11,106,021 | 2.648 / 2.647 | Rejected |
| Move scalar constant adds in the first half of the shared block | 709.71 | 11,139,157 | 2.649 / 2.648 | Rejected |
| Move scalar constant adds in the second half of the shared block | 709.55 | 11,158,559 | 2.650 / 2.650 | Rejected |
| Move one scalar constant add per four shared rounds | 709.67 | 11,139,247 | 2.649 / 2.648 | Rejected |
| Earlier scalar constant add plus shared-block offset of 16 bytes | 709.73 | 11,141,259 | 2.649 / 2.648 | Rejected |
| Earlier scalar constant add plus shared-block offset of 32 bytes | 709.69 | 11,053,601 | 2.649 / 2.648 | Rejected |
| Carry NEON K into the next state in first-hash tails | 711.17 | 11,121,374 | 2.644 / 2.643 | Rejected |
| Carry NEON K into the next state in second-hash tails | 709.66 | 11,114,860 | 2.649 / 2.648 | Rejected |
| Carry NEON K into the next state in both tails | 711.40 | 11,128,605 | 2.643 / 2.642 | Rejected |
| Carry NEON K into the next state in tails and shared rounds | 713.58 | 11,076,159 | 2.635 / 2.634 | Rejected |
| Carry NEON K in tails and shared rounds plus earlier scalar constant add | 713.60 | 11,083,586 | 2.635 / 2.634 | Rejected |
| Carry NEON K immediately after its load in the first-hash tail | 711.29 | 11,100,357 | 2.643 / 2.643 | Rejected |
| Shared NEON dependency scheduling with a range of three ready instructions | 708.80 | 11,134,330 | 2.652 / 2.651 | Rejected |
| *Shared NEON dependency scheduling with a range of five ready instructions* | 708.42 | 11,167,992 | 2.654 / 2.653 | Rejected after confirmation |
| Shared NEON scheduling with lighter dependency-spacing weight | 710.09 | 11,140,918 | 2.648 / 2.647 | Rejected |
| *Shared NEON scheduling with higher dependency-spacing weight* | 708.19 | 11,172,274 | 2.655 / 2.654 | **Kept** |
| Shared NEON scheduling with the highest dependency-spacing weight | 714.26 | 11,058,308 | 2.632 / 2.634 | Rejected |
| Shared NEON scheduling with depth weighting and range four | 711.60 | 11,049,488 | 2.642 / 2.642 | Rejected |
| Shared NEON scheduling with depth weighting and range three | 714.88 | 11,009,029 | 2.630 / 2.629 | Rejected |
| *Shared NEON scheduling plus earlier scalar constant add* | 708.59 | 11,155,348 | 2.653 / 2.653 | Rejected after confirmation |
| Shared NEON scheduling plus packed scalar constant setup | 708.70 | 11,130,497 | 2.653 / 2.651 | Rejected |

The selected kernel schedules NEON instructions within each of the nine shared rounds. It spaces dependent operations, alternates shifts with other instructions when possible, and selects among instructions within four positions of the earliest ready instruction in the original order. The generator retains the original register dependencies. Its emitted assembly matches the benchmarked candidate byte for byte.

The median fell from 709.19 to 708.19 cycles/hash, and four-thread throughput rose from 11,155,753 to 11,172,274 H/s. The selected schedule won all five paired one-thread runs and all four valid paired four-thread runs. One four-thread sample fell outside the cycle budget.

## 2026-12-10 fifth round

The live 13-way kernel from `7639319` served as the reference. Its library matched the Pi's installed binary. The Cortex-A72 ran with the performance governor at 2.0 GHz, and GCC 14.2.0 built the candidates. The sweep checked for benchmark processes and agy jobs, took the shared benchmark lock, and paused the miner during timing. The benchmark used core 3 for one thread and all four cores for four threads.

Each timed candidate cleared the native `test_sha256d` suite. The Pi 4 skipped the SHA2-extension case. Screening scanned six to sixteen million nonces per run. The italicized rows use the medians of interleaved 16-million-nonce confirmation runs. IPC is retired instructions divided by PMU cycles. Samples outside 98–102% of the expected CPU cycle budget, more than 2 MHz from 2.0 GHz, or with current throttle flags were excluded. The first pass over the phase-control variants overlapped compilation of a different candidate, so that pass was rerun in isolation. Later retries and confirmation ran with the benchmark at nice level −5.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| *Live 13-way kernel from 7639319* | 708.31 | 11,167,036 | 2.654 / 2.654 | Confirmed reference |
| Scalar dependency spacing over 1-round windows | 708.82 | 11,158,343 | 2.653 / 2.652 | Rejected |
| Scalar dependency spacing with a wider ready window over 1-round windows | 708.74 | 11,124,561 | 2.653 / 2.653 | Rejected |
| Scalar critical-path weighting over 1-round windows | 708.65 | 11,171,260 | 2.653 / 2.653 | Rejected |
| Scalar dependency spacing over 2-round windows | 708.73 | 11,167,910 | 2.653 / 2.653 | Rejected |
| Scalar dependency spacing with a wider ready window over 2-round windows | 708.72 | 11,163,584 | 2.653 / 2.652 | Rejected |
| Scalar critical-path weighting over 2-round windows | 709.40 | 11,160,214 | 2.650 / 2.652 | Rejected |
| Scalar dependency spacing over 4-round windows | 708.94 | 11,162,465 | 2.652 / 2.651 | Rejected |
| Scalar dependency spacing with a wider ready window over 4-round windows | 709.95 | 11,160,842 | 2.648 / 2.652 | Rejected |
| Scalar critical-path weighting over 4-round windows | 708.89 | 11,131,735 | 2.652 / 2.652 | Rejected |
| Scalar dependency spacing over 24-round windows | 708.78 | 11,151,630 | 2.653 / 2.651 | Rejected |
| Scalar dependency spacing with a wider ready window over 24-round windows | 708.64 | 11,159,954 | 2.653 / 2.653 | Rejected |
| Scalar critical-path weighting over 24-round windows | 709.28 | 11,167,492 | 2.651 / 2.653 | Rejected |
| NEON dependency spacing from the original mix over 2-round windows | 710.84 | 11,086,551 | 2.645 / 2.645 | Rejected |
| NEON dependency spacing after single-round scheduling over 2-round windows | 709.66 | 11,146,566 | 2.649 / 2.649 | Rejected |
| NEON critical-path weighting over 2-round windows | 708.29 | 11,168,757 | 2.654 / 2.654 | Rejected |
| NEON dependency spacing from the original mix over 3-round windows | 711.39 | 11,115,189 | 2.643 / 2.642 | Rejected |
| NEON dependency spacing after single-round scheduling over 3-round windows | 709.84 | 11,132,984 | 2.649 / 2.648 | Rejected |
| NEON critical-path weighting over 3-round windows | 709.24 | 11,098,355 | 2.651 / 2.650 | Rejected |
| NEON dependency spacing from the original mix over 9-round windows | 711.76 | 11,115,872 | 2.642 / 2.641 | Rejected |
| NEON dependency spacing after single-round scheduling over 9-round windows | 713.82 | 10,990,449 | 2.634 / 2.633 | Rejected |
| NEON critical-path weighting over 9-round windows | 712.77 | 11,101,074 | 2.638 / 2.637 | Rejected |
| Shared scalar groups of 1, 3, default phase | 725.85 | 10,882,773 | 2.590 / 2.590 | Rejected |
| Shared scalar groups of 1, 3, scalar half-slot earlier | 724.54 | 10,877,865 | 2.595 / 2.595 | Rejected |
| Shared scalar groups of 1, 3, scalar half-slot later | 725.75 | 10,896,532 | 2.591 / 2.591 | Rejected |
| Shared scalar groups of 3, 1, default phase | 727.24 | 10,880,672 | 2.585 / 2.585 | Rejected |
| Shared scalar groups of 3, 1, scalar half-slot earlier | 723.02 | 10,950,134 | 2.600 / 2.600 | Rejected |
| Shared scalar groups of 3, 1, scalar half-slot later | 724.25 | 10,921,104 | 2.596 / 2.596 | Rejected |
| Shared scalar groups of 2, 3, default phase | 718.68 | 10,992,105 | 2.616 / 2.616 | Rejected |
| Shared scalar groups of 2, 3, scalar half-slot earlier | 718.90 | 10,928,115 | 2.615 / 2.615 | Rejected |
| Shared scalar groups of 2, 3, scalar half-slot later | 721.53 | 10,971,819 | 2.606 / 2.606 | Rejected |
| Shared scalar groups of 2, 1, default phase | 728.16 | 10,885,753 | 2.582 / 2.586 | Rejected |
| Shared scalar groups of 2, 1, scalar half-slot earlier | 728.44 | 10,858,882 | 2.581 / 2.581 | Rejected |
| Shared scalar groups of 2, 1, scalar half-slot later | 726.49 | 10,803,241 | 2.588 / 2.588 | Rejected |
| Shared scalar groups of 2, 2, 2, 3, default phase | 714.67 | 11,049,828 | 2.631 / 2.631 | Rejected |
| Shared scalar groups of 2, 2, 2, 3, scalar half-slot earlier | 717.11 | 10,974,386 | 2.622 / 2.622 | Rejected |
| Shared scalar groups of 2, 2, 2, 3, scalar half-slot later | 714.02 | 11,081,571 | 2.633 / 2.634 | Rejected |
| Shared scalar groups of 2, 2, 2, 1, default phase | 716.09 | 11,037,194 | 2.626 / 2.625 | Rejected |
| Shared scalar groups of 2, 2, 2, 1, scalar half-slot earlier | 715.50 | 11,063,047 | 2.628 / 2.628 | Rejected |
| Shared scalar groups of 2, 2, 2, 1, scalar half-slot later | 718.81 | 11,001,882 | 2.616 / 2.615 | Rejected |
| Carry the phase test in NZCV through the shared call | 709.79 | 11,128,772 | 2.649 / 2.648 | Rejected |
| Return directly to each phase tail | 710.11 | 11,149,058 | 2.647 / 2.648 | Rejected |
| *Return to a dedicated branch for each phase tail* | 707.63 | 11,165,502 | 2.656 / 2.656 | Rejected after confirmation |
| Swap the scalar nonces with 64-bit loads and stores | 708.73 | 11,171,717 | 2.653 / 2.652 | Rejected |
| Separate phase returns plus swap the scalar nonces with 64-bit loads and stores | 709.77 | 11,094,853 | 2.648 / 2.648 | Rejected |
| Restore both context registers after offset calls | 709.98 | 11,126,571 | 2.648 / 2.648 | Rejected |
| Separate phase returns plus restore both context registers after offset calls | 709.07 | 11,166,046 | 2.650 / 2.650 | Rejected |
| Pack the scalar nonce swaps into an LDP and STP | 708.72 | 11,161,966 | 2.653 / 2.653 | Rejected |
| Separate phase returns plus pack the scalar nonce swaps into an ldp and stp | 709.72 | 11,146,783 | 2.648 / 2.648 | Rejected |
| Restore both context registers after all shared calls | 709.54 | 11,153,661 | 2.649 / 2.649 | Rejected |
| Separate phase returns plus restore both context registers after all shared calls | 709.11 | 11,160,947 | 2.650 / 2.650 | Rejected |
| Use the spare scalar register and load constants late | 708.75 | 11,153,518 | 2.653 / 2.653 | Rejected |
| Use the spare scalar register and load constants first | 708.73 | 11,149,861 | 2.653 / 2.653 | Rejected |
| Use the spare scalar register and load constants after the rotates | 708.66 | 11,159,647 | 2.653 / 2.653 | Rejected |
| Use the spare scalar register and load constants between XORs | 708.97 | 11,165,200 | 2.652 / 2.652 | Rejected |
| Balance the scalar message additions with an early constant load | 708.70 | 11,094,998 | 2.653 / 2.652 | Rejected |
| Balance the scalar message additions and add odd-round constants later | 709.31 | 11,061,229 | 2.651 / 2.652 | Rejected |
| Compute scalar Choose before the message expansion | 708.73 | 11,170,763 | 2.653 / 2.653 | Rejected |
| Compute scalar Choose early and balance the message additions | 708.65 | 11,169,152 | 2.653 / 2.653 | Rejected |
| NEON Choose using BIT throughout the shared block | 708.70 | 11,165,712 | 2.653 / 2.652 | Rejected |
| NEON Choose using BIT in even shared rounds | 708.79 | 11,164,070 | 2.653 / 2.653 | Rejected |
| NEON Choose using BIT in odd shared rounds | 709.02 | 11,169,181 | 2.652 / 2.653 | Rejected |
| NEON Choose using BIT with an earlier register copy | 709.82 | 11,140,258 | 2.649 / 2.648 | Rejected |
| NEON Choose using BIF throughout the shared block | 708.93 | 11,168,533 | 2.652 / 2.653 | Rejected |
| NEON Choose using BIF in even shared rounds | 708.69 | 11,162,563 | 2.653 / 2.653 | Rejected |
| NEON Choose using BIF in odd shared rounds | 708.71 | 11,146,669 | 2.653 / 2.653 | Rejected |
| NEON Choose using BIF with an earlier register copy | 709.82 | 11,149,661 | 2.649 / 2.649 | Rejected |
| Start shared scalar Sigma1 with rotate 11 | — | — | — / — | Rejected by build or native test |
| Start shared scalar Sigma0 with rotate 13 | — | — | — / — | Rejected by build or native test |
| Two-round NEON scheduling with a ready window of 7 | 708.31 | 11,171,287 | 2.654 / 2.654 | Rejected |
| Two-round NEON scheduling with a ready window of 8 | 708.30 | 11,134,369 | 2.655 / 2.654 | Rejected |
| Two-round NEON scheduling with a ready window of 9 | 708.26 | 11,154,450 | 2.655 / 2.653 | Rejected |
| Two-round NEON scheduling with a ready window of 11 | 708.20 | 11,174,523 | 2.655 / 2.655 | Rejected |
| *Two-round NEON scheduling with a ready window of 12* | 707.83 | 11,177,713 | 2.656 / 2.655 | Verified improvement, superseded |
| Two-round NEON scheduling with a ready window of 14 | 709.16 | 11,167,068 | 2.651 / 2.653 | Rejected |
| Two-round NEON scheduling with more dependency spacing | 711.91 | 11,117,890 | 2.641 / 2.640 | Rejected |
| Two-round NEON scheduling with more critical-path weighting | 711.05 | 11,133,796 | 2.644 / 2.645 | Rejected |
| Two-round NEON scheduling with less issue-pipe alternation | 710.16 | 11,144,063 | 2.648 / 2.647 | Rejected |
| Two-round NEON scheduling with more issue-pipe alternation | 711.30 | 11,126,804 | 2.643 / 2.643 | Rejected |
| *Two-round NEON scheduling with critical-path weighting and dependency spacing* | 707.44 | 11,172,424 | 2.657 / 2.657 | **Kept** |
| Schedule both NEON and scalar instructions over two-round windows | 709.76 | 11,148,580 | 2.649 / 2.649 | Rejected |
| Schedule two NEON rounds and all 24 scalar rounds at a time | 708.30 | 11,171,045 | 2.655 / 2.654 | Rejected |
| Two-round NEON scheduling with late scalar constant loads | 709.04 | 11,146,955 | 2.652 / 2.651 | Rejected |
| Two-round NEON scheduling with earlier scalar constant loads | 711.41 | 11,102,327 | 2.643 / 2.642 | Rejected |
| *Dedicated phase returns plus two-round NEON critical-path scheduling* | 708.78 | 11,163,344 | 2.652 / 2.651 | Rejected after confirmation |
| *Dedicated phase returns plus two-round NEON scheduling with a ready window of 7* | 708.14 | 11,170,832 | 2.655 / 2.654 | Rejected after confirmation |
| Start shared scalar Sigma1 with rotate 11, corrected | 708.30 | 11,169,896 | 2.654 / 2.653 | Rejected |
| Start shared scalar Sigma0 with rotate 13, corrected | 708.33 | 11,168,948 | 2.654 / 2.653 | Rejected |

The two initial scalar Sigma reorderings duplicated rotation counts and failed the native hybrid test. The corrected variants passed and are listed separately.

The kept kernel schedules the compression and message expansion instructions over two shared NEON rounds at a time. The generator preserves register dependencies and uses estimated instruction latencies to prioritize the critical path. The wider scheduling window was also a verified improvement and appears in commit 22ab3b8. The kept schedule had the lowest one-thread cycle cost among the confirmed candidates and improved four-thread throughput over the live reference.

Three interleaved 24-million-nonce trials confirmed the choice. The live reference measured 708.14 cycles/hash, 11,166,200 H/s at four threads, and 2.655 / 2.654 IPC. The kept kernel measured 707.47 cycles/hash, 11,173,756 H/s, and 2.657 / 2.657 IPC. It won all three paired one-thread trials and both valid paired four-thread trials. The third four-thread sample fell outside the CPU cycle budget. The phase-return combination with a window of seven measured 708.48 cycles/hash and 11,167,279 H/s in the longer trials.

## 2026-12-10 sixth round

The live 13-way kernel from df59705 served as the reference. Its rebuilt library matched the installed Pi binary. Linux reported 3,938,004 kB of usable RAM. The sweep tested NEON scheduling and alignment, first-hash constant loads, digest-buffer addressing, the top-word filter, scalar constant placement, and macro-batch and scan-chunk sizes.

GCC 14.2.0 built the candidates. The benchmark used the Pi's performance governor at 2.0 GHz, pinned one-thread runs to core 3, and used all cores for four-thread runs. Each timed sweep acquired the shared benchmark lock, checked for competing processes and agy jobs, and paused the miner until the sweep finished. Screening used six or eight million nonces per invocation, with retries at twelve or twenty-four million. The reference and four batch finalists use medians from five interleaved 16-million-nonce runs. IPC divides PMU instructions by cycles. Samples outside 98–102% of the nominal CPU cycle budget, more than 2 MHz from 2.0 GHz, or with any current throttle flags were excluded.

All 66 timed candidates passed the scalar, NEON, and hybrid cases in `test_sha256d`. The Pi 4 skipped the SHA2-extension case. Two initial early-verification variants dropped the scalar check for earlier lanes and failed the genesis test. The corrected versions passed and were slower.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Live 13-way kernel (df59705) | 707.46 | 11,180,113 | 2.657 / 2.657 | **Kept** |
| Pair first-hash padding constants in an unused message register | 709.98 | 11,058,782 | 2.648 / 2.646 | Rejected |
| Pair first-hash padding and context constants in a message register | 710.96 | 11,125,985 | 2.643 / 2.642 | Rejected |
| Pair first-hash padding constants in a scratch register | 709.98 | 11,074,564 | 2.648 / 2.646 | Rejected |
| Pair first-hash padding and context constants in a scratch register | 710.96 | 11,123,958 | 2.643 / 2.643 | Rejected |
| Index the scalar digest buffer in bytes | 708.91 | 11,166,015 | 2.652 / 2.651 | Rejected |
| Index the digest buffer in bytes and derive the scanned group count | 708.90 | 11,163,246 | 2.652 / 2.651 | Rejected |
| Pair first-hash constants and index the digest buffer in bytes | 710.97 | 11,131,928 | 2.643 / 2.642 | Rejected |
| Weight paired NEON loads more heavily in the interleaver | 711.87 | 11,116,543 | 2.641 / 2.640 | Rejected |
| Weight NEON bit selects more heavily in the interleaver | 717.06 | 11,036,977 | 2.622 / 2.621 | Rejected |
| Weight paired NEON loads and bit selects more heavily | 714.55 | 11,074,528 | 2.631 / 2.631 | Rejected |
| Weight NEON bit selects more heavily in the shared block | 712.04 | 11,114,255 | 2.641 / 2.639 | Rejected |
| Weight NEON shifts more heavily in the shared block | 710.99 | 11,047,716 | 2.645 / 2.644 | Rejected |
| Weight NEON non-shift instructions more heavily | 717.10 | 10,938,987 | 2.622 / 2.620 | Rejected |
| Weight paired NEON loads and change the scalar pairing phase | 714.22 | 10,982,350 | 2.633 / 2.631 | Rejected |
| Use a shared NEON ready window of 8 | 708.10 | 11,174,809 | 2.655 / 2.654 | Rejected |
| Use a shared NEON ready window of 9 | 708.16 | 11,115,720 | 2.655 / 2.653 | Rejected |
| Use a shared NEON ready window of 11 | 708.11 | 11,097,151 | 2.655 / 2.654 | Rejected |
| Use a longer NEON shift latency in the shared scheduler | 708.57 | 11,108,460 | 2.654 / 2.653 | Rejected |
| Use a longer NEON load latency in the shared scheduler | 708.14 | 11,171,658 | 2.655 / 2.654 | Rejected |
| Use longer NEON ALU and shift latencies in the shared scheduler | 709.86 | 11,146,085 | 2.649 / 2.648 | Rejected |
| Give dependency spacing and critical-path depth more weight | 710.21 | 11,138,322 | 2.647 / 2.648 | Rejected |
| Use longer NEON latencies and a wider ready window | 709.88 | 11,114,586 | 2.649 / 2.648 | Rejected |
| Place the shared block at offset 0 from a cache-line boundary | 708.10 | 11,174,066 | 2.655 / 2.654 | Rejected |
| Place the shared block at offset 16 from a cache-line boundary | 708.13 | 11,172,641 | 2.655 / 2.654 | Rejected |
| Place the shared block at offset 32 from a cache-line boundary | 708.10 | 11,183,396 | 2.655 / 2.654 | Rejected |
| Place the shared block at offset 64 from a cache-line boundary | 708.13 | 11,169,870 | 2.655 / 2.654 | Rejected |
| Place the shared block at offset 80 from a cache-line boundary | 708.12 | 11,157,004 | 2.655 / 2.654 | Rejected |
| Place the shared block at offset 96 from a cache-line boundary | 708.09 | 11,179,044 | 2.655 / 2.654 | Rejected |
| Place the shared block at offset 112 from a cache-line boundary | 708.12 | 11,173,190 | 2.655 / 2.654 | Rejected |
| Branch to full verification on a possible top-word match | 712.13 | 11,106,614 | 2.639 / 2.637 | Rejected |
| Early verification with a combined final top-word check, initial | â€” | â€” | â€” / â€” | Rejected by native test |
| Early verification with the final scalar top word checked first, initial | â€” | â€” | â€” / â€” | Rejected by native test |
| Early verification with comparison in the vector registers | 712.55 | 11,102,910 | 2.637 / 2.636 | Rejected |
| 16 groups per macro-batch | 708.07 | 11,165,512 | 2.656 / 2.654 | Rejected |
| 48 groups per macro-batch | 707.80 | 11,171,848 | 2.656 / 2.655 | Rejected |
| 64 groups per macro-batch | 707.78 | 11,165,326 | 2.656 / 2.655 | Rejected |
| 80 groups per macro-batch | 707.37 | 11,176,423 | 2.658 / 2.657 | Rejected after confirmation |
| 256 groups per hybrid scan chunk | 707.94 | 11,173,613 | 2.656 / 2.655 | Rejected |
| 384 groups per hybrid scan chunk | 707.88 | 11,177,245 | 2.656 / 2.655 | Rejected |
| 448 groups per hybrid scan chunk | 707.91 | 11,174,334 | 2.656 / 2.653 | Rejected |
| 576 groups per hybrid scan chunk | 708.02 | 11,179,900 | 2.656 / 2.655 | Rejected |
| Early verification with a combined final top-word check, corrected | 712.05 | 11,110,368 | 2.639 / 2.637 | Rejected |
| Early verification with the final scalar top word checked first, corrected | 712.16 | 11,111,125 | 2.639 / 2.638 | Rejected |
| Early verification with the shared block at offset 0 | 712.50 | 11,107,379 | 2.637 / 2.638 | Rejected |
| Early verification with the shared block at offset 16 | 712.11 | 11,113,769 | 2.639 / 2.638 | Rejected |
| Early verification with the shared block at offset 32 | 712.14 | 11,078,531 | 2.639 / 2.637 | Rejected |
| Early verification with the shared block at offset 64 | 712.12 | 11,112,189 | 2.639 / 2.637 | Rejected |
| Early verification with the shared block at offset 96 | 712.13 | 11,109,815 | 2.639 / 2.638 | Rejected |
| Accumulate possible top-word matches in condition flags | 709.66 | 11,075,641 | 2.647 / 2.646 | Rejected |
| Condition flags and shared block at offset 0 | 709.64 | 11,147,681 | 2.647 / 2.646 | Rejected |
| Condition flags and shared block at offset 16 | 709.62 | 11,147,450 | 2.647 / 2.646 | Rejected |
| Condition flags and shared block at offset 32 | 709.60 | 11,151,169 | 2.647 / 2.646 | Rejected |
| Condition flags and shared block at offset 96 | 709.63 | 11,077,161 | 2.647 / 2.646 | Rejected |
| 80-group macro-batches and 400-group scan chunks | 707.79 | 11,161,497 | 2.656 / 2.655 | Rejected |
| 80-group macro-batches and 480-group scan chunks | 707.34 | 11,180,064 | 2.658 / 2.657 | Rejected after confirmation |
| 48-group macro-batches and 480-group scan chunks | 707.77 | 11,128,882 | 2.656 / 2.655 | Rejected |
| 48-group macro-batches and 384-group scan chunks | 707.81 | 11,128,613 | 2.656 / 2.655 | Rejected |
| 64-group macro-batches and 384-group scan chunks | 707.71 | 11,151,175 | 2.657 / 2.656 | Rejected |
| 96 groups per macro-batch | 707.77 | 11,177,726 | 2.656 / 2.655 | Rejected |
| 128 groups per macro-batch | 707.35 | 11,161,880 | 2.658 / 2.656 | Rejected after confirmation |
| 256 groups per macro-batch | 707.35 | 11,176,640 | 2.658 / 2.657 | Rejected after confirmation |
| Fold the first scalar constant of each pair into the first-hash state | 708.79 | 11,178,230 | 2.653 / 2.655 | Rejected |
| Fold the carried scalar constants into the first-hash state | 707.86 | 11,173,856 | 2.656 / 2.655 | Rejected |
| Fold both scalar constants into the first-hash state | 707.89 | 11,105,422 | 2.656 / 2.655 | Rejected |
| Fold constants early in the scalar second-hash tail | 707.86 | 11,175,704 | 2.656 / 2.655 | Rejected |
| Fold constants early throughout the scalar tails | 708.19 | 11,162,020 | 2.655 / 2.654 | Rejected |
| Fold first-hash scalar constants before message expansion | 710.38 | 11,139,427 | 2.647 / 2.645 | Rejected |
| Fold scalar tail constants before message expansion | 712.39 | 11,031,512 | 2.639 / 2.638 | Rejected |

The 80-group macro-batch with 480-group scan chunks had the lowest confirmed one-thread cycle cost. The reference and candidate measured 707.37 and 707.23 cycles/hash in six interleaved 24-million-nonce trials. Their four-thread medians were 11,185,110 and 11,186,153 H/s. Seven additional 48-million-nonce four-thread trials yielded six valid measurements for each kernel, with medians of 11,175,738 and 11,173,852 H/s respectively. Each kernel measured 2.658 four-thread IPC in the longer throughput runs.

The four-thread results varied in direction across run lengths, so the live 13-way kernel was retained. The native test now derives the replay boundary from the configured macro-batch size and checks hits and top-word false positives on both sides of that boundary.

The packaged release passed all 48 Python tests and the scalar, NEON, and hybrid native tests on the Pi. Its rebuilt library matched the benchmark reference and the installed library byte for byte. A staged install passed systemd unit verification, and the live service reported a connected and authorized pool after the benchmarks.

## 2026-12-10 seventh round

The Pi 4 reported 3,938,004 kB of usable RAM. The rebuilt reference matched the installed 13-way library from `df59705` byte for byte. Step A was already complete on `origin/test-harness` through merge `6ff2f55`. Prior LotteryPi results, the cpuminer comparison, and the agy wider-kernel results informed this sweep.

GCC 14.2.0 built the candidates. The benchmarks checked for competing processes and agy jobs, held the shared Pi benchmark lock, and paused the live miner during timing. The performance governor held the nominal clock at 2.0 GHz. The one-thread test used core 3 and the four-thread test used all four cores. The screening scans used six or twelve million nonces. Italicized candidates use medians from five interleaved 16-million-nonce runs per thread count. IPC divides PMU instructions by cycles. Samples outside 98–102% of the nominal cycle budget, more than 2 MHz from 2.0 GHz, or with current throttle flags were excluded. The Pi reported historical throttle flags and cleared current flags during valid samples.

All 42 timed candidates passed the scalar, NEON, and hybrid cases in `test_sha256d`. The Pi skipped the SHA2-extension case. The 64-bit NEON variants used nine nonces per hybrid group and adjusted the expected scan boundary in the native tests. Four initial Choose rewrites failed the native test after overwriting an unrelated shift, and four initial nonce-step pair-load builds exceeded the AArch64 immediate range. The corrected variants passed before timing.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| *Live 13-way kernel (df59705)* | 707.48 | 11,181,551 | 2.657 / 2.657 | **Kept** |
| Start scalar Sigma1 before message expansion in shared rounds | 708.93 | 11,150,989 | 2.652 / 2.651 | Rejected |
| Overlap scalar Sigma1 with shared-round Choose | 710.74 | 11,120,330 | 2.646 / 2.644 | Rejected |
| Balance scalar message and Choose sums across shared rounds | 710.05 | 11,116,644 | 2.648 / 2.647 | Rejected |
| Carry scalar Choose during message expansion in shared rounds | 708.93 | 11,059,789 | 2.652 / 2.651 | Rejected |
| Start scalar Sigma1 early in even shared rounds | 708.95 | 11,164,615 | 2.652 / 2.651 | Rejected |
| Start scalar Sigma1 early in odd shared rounds | 709.36 | 11,179,940 | 2.651 / 2.654 | Rejected |
| Balance scalar message and Choose sums in even shared rounds | 710.02 | 11,145,425 | 2.648 / 2.647 | Rejected |
| *Balance scalar message and Choose sums in odd shared rounds* | 707.48 | 11,180,334 | 2.657 / 2.657 | Rejected after confirmation |
| Carry scalar Choose during message expansion in even shared rounds | 708.96 | 11,075,567 | 2.652 / 2.651 | Rejected |
| Carry scalar Choose during message expansion in odd shared rounds | 708.21 | 11,170,102 | 2.655 / 2.654 | Rejected |
| Use NEON SRI for the 6-bit Sigma1 rotation | 718.49 | 10,923,659 | 2.617 / 2.616 | Rejected |
| Use NEON SRI for the 11-bit Sigma1 rotation | 718.48 | 11,005,275 | 2.617 / 2.616 | Rejected |
| Use NEON SRI for the 25-bit Sigma1 rotation | 717.11 | 11,034,028 | 2.622 / 2.621 | Rejected |
| Use NEON SRI for the 2-bit Sigma0 rotation | 719.05 | 10,999,737 | 2.615 / 2.613 | Rejected |
| Use NEON SRI for the 13-bit Sigma0 rotation | 716.91 | 11,031,728 | 2.623 / 2.621 | Rejected |
| Use NEON SRI for the 22-bit Sigma0 rotation | 709.98 | 11,115,155 | 2.648 / 2.647 | Rejected |
| Overwrite the dead NEON state word in the first two eligible Choose operations of both hashes | 712.03 | 11,071,363 | 2.640 / 2.638 | Rejected |
| Overwrite the dead NEON state word for Choose in first-hash rounds 4 and 5 | 709.26 | 11,157,256 | 2.651 / 2.649 | Rejected |
| Overwrite the dead NEON state word for Choose in second-hash rounds 1 and 2 | 712.21 | 11,072,232 | 2.640 / 2.638 | Rejected |
| Overwrite the dead NEON state word for Choose in the first eligible round of each hash | 711.77 | 11,074,902 | 2.641 / 2.640 | Rejected |
| Joint scalar and NEON scheduling with a ready window of 6 | 720.76 | 10,975,613 | 2.609 / 2.608 | Rejected |
| Joint scalar and NEON scheduling with a ready window of 8 | 720.82 | 10,981,508 | 2.609 / 2.608 | Rejected |
| Joint scalar and NEON scheduling with a ready window of 12 | 720.75 | 10,975,266 | 2.609 / 2.609 | Rejected |
| Joint scheduling with critical-path priority and window 8 | 718.62 | 11,005,498 | 2.617 / 2.615 | Rejected |
| Joint scheduling with critical-path priority and window 12 | 720.97 | 10,977,027 | 2.608 / 2.609 | Rejected |
| Joint scheduling with critical-path priority and window 16 | 716.28 | 11,044,305 | 2.625 / 2.624 | Rejected |
| Joint scheduling with stronger port weighting and window 12 | 722.53 | 10,945,250 | 2.602 / 2.601 | Rejected |
| Joint scheduling with window 12 and zero weight on dependency spacing | 721.12 | 10,972,991 | 2.608 / 2.606 | Rejected |
| Joint scheduling with window 12 and zero weight on port usage and critical path | 721.46 | 10,960,934 | 2.606 / 2.605 | Rejected |
| Nine-way hybrid (four NEON lanes in two 64-bit passes and five scalar lanes) | 933.50 | 8,462,293 | 2.909 / 2.908 | Rejected |
| Nine-way 64-bit NEON hybrid with SRI rotations | 933.32 | 8,476,240 | 2.910 / 2.909 | Rejected |
| Carry next-round NEON h and reuse g for Choose, start message expansion early | 709.09 | 11,160,348 | 2.650 / 2.649 | Rejected |
| Carry next-round NEON h and reuse g for Choose, load the constant first | 710.73 | 11,131,010 | 2.644 / 2.643 | Rejected |
| Carry next-round NEON h and reuse g for Choose, overlap the constant load with shifts | 711.19 | 11,125,285 | 2.642 / 2.642 | Rejected |
| *Pair stores of scalar constants during kernel setup* | 707.47 | 11,183,528 | 2.657 / 2.657 | Rejected after confirmation |
| Count down through macro-batch digest slots | 709.65 | 11,132,762 | 2.649 / 2.648 | Rejected |
| Digest-slot countdown and paired scalar setup stores | 709.93 | 11,142,868 | 2.648 / 2.648 | Rejected |
| Load scalar nonce and step together and update with a shifted add | 714.28 | 11,074,169 | 2.632 / 2.631 | Rejected |
| Packed scalar nonce and step with paired record swaps | 714.81 | 11,080,408 | 2.630 / 2.631 | Rejected |
| Digest-slot countdown and packed scalar nonce records | 714.28 | 11,070,019 | 2.631 / 2.630 | Rejected |
| Digest-slot countdown, packed nonce records, and paired setup stores | 714.27 | 11,042,103 | 2.631 / 2.630 | Rejected |
| *Paired setup stores and balanced sums in odd shared scalar rounds* | 707.62 | 11,177,516 | 2.657 / 2.657 | Rejected after confirmation |

The reference measured 707.48 cycles/hash and 11,181,551 H/s. Pairing the setup stores measured 707.47 cycles/hash and 11,183,528 H/s. Balancing the odd scalar shared rounds measured 707.48 cycles/hash and 11,180,334 H/s. Combining both changes measured 707.62 cycles/hash and 11,177,516 H/s.

Five longer interleaved comparisons used 24 million nonces per run. The reference measured 707.39 cycles/hash and 11,183,492 H/s. Paired setup stores measured 707.47 cycles/hash and 11,188,274 H/s. The candidate reduced one-thread cycles in two of five pairs. Two candidate four-thread samples fell outside the cycle budget.

The incumbent 13-way kernel remained live. The nine-way kernel reached 2.91 IPC. Its two-lane SIMD passes increased cycle cost per hash by about 32% relative to the reference.

The packaged release passed all 48 Python harness tests, the scalar, NEON, and hybrid native tests, and systemd unit verification in a staged install. The rebuilt library matched the benchmark reference and the installed library byte for byte. After the benchmarks, status.json reported an authorized pool connection and 10,993,103 H/s on four workers.

## 2026-12-10 eighth round

The live 13-way kernel from `df59705` served as the reference. Its native library matched the installed Pi binary. Step A was already complete through merge `6ff2f55` on `test-harness`. The 4 GB Pi 4 reported 3,938,004 kB of usable RAM. The sweep followed the LotteryPi results, the cpuminer comparison, and the agy wider-kernel measurements.

GCC 14.2.0 built the candidates. The benchmarks checked for other benchmarks and agy jobs, took the shared benchmark lock, and paused the miner during timing. The CPU used the performance governor at 2.0 GHz. The benchmark pinned one thread to core 3 and let four threads use all cores. IPC divides PMU instructions by cycles. Samples outside 98–102% of the nominal core-cycle budget, more than 2 MHz from 2.0 GHz, or with current throttle flags were discarded.

All 59 builds passed the scalar, NEON, and hybrid cases in `test_sha256d`. The Pi skipped the SHA2-extension case. The sweep timed 53 distinct candidate libraries. Six candidates produced byte-identical libraries and share the results of those builds. Screening used eight million nonces and retried the scalar candidate with an invalid sample at twelve million. Italicized rows show medians from five interleaved 16-million-nonce runs per thread count.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| *Live 13-way kernel (`df59705`)* | 707.51 | 11,179,187 | 2.657 / 2.656 | Reference |
| Rename NEON compression scratch registers in the second round of each pair | 707.90 | 11,169,021 | 2.656 / 2.655 | Rejected |
| Reverse the NEON compression scratch-register order in the second round | 707.92 | 11,165,389 | 2.656 / 2.655 | Rejected |
| Rotate NEON compression scratch registers in the second round | 707.81 | 11,077,303 | 2.656 / 2.653 | Rejected |
| Swap the Choose and shift scratch registers in the second round | 707.87 | 11,138,112 | 2.656 / 2.655 | Rejected |
| Rename NEON compression scratch registers in the first round of each pair | 707.96 | 11,113,552 | 2.656 / 2.655 | Rejected |
| Swap NEON message-expansion scratch registers in the second round | 707.94 | 11,170,086 | 2.656 / 2.655 | Rejected |
| Rename both NEON scratch-register groups in the second round | 707.87 | 11,176,863 | 2.656 / 2.655 | Rejected |
| Pair schedules in first-hash inline rounds 32–63 | 708.31 | 11,163,738 | 2.654 / 2.653 | Rejected |
| Pair schedules in first-hash inline rounds 4–31 | 709.75 | 11,085,003 | 2.649 / 2.648 | Rejected |
| *Pair schedules from second-hash round 23 (`cc2f9d2`)* | 706.77 | 11,193,022 | 2.660 / 2.659 | **Kept** |
| Pair schedules in second-hash inline rounds 1–22 | 712.81 | 11,069,881 | 2.638 / 2.637 | Rejected |
| Schedule first-hash inline rounds 32–63 individually | 711.25 | 11,120,109 | 2.644 / 2.642 | Rejected |
| Schedule second-hash inline rounds 23–60 individually | 709.40 | 11,128,819 | 2.650 / 2.650 | Rejected |
| Balance scalar message-schedule adds in odd shared rounds | 707.86 | 11,112,014 | 2.656 / 2.655 | Rejected |
| Balance scalar message-schedule adds in even shared rounds | 710.46 | 11,134,773 | 2.646 / 2.645 | Rejected |
| Balance scalar message-schedule adds throughout the shared block | 710.52 | 11,139,253 | 2.646 / 2.645 | Rejected |
| Balance scalar message-schedule adds and move the paired load | 709.73 | 11,145,762 | 2.649 / 2.648 | Rejected |
| Advance the scalar pairing offset by one instruction | 711.72 | 11,108,645 | 2.642 / 2.641 | Rejected |
| Delay the scalar pairing offset by one instruction | 713.79 | 11,080,981 | 2.634 / 2.634 | Rejected |
| Advance the scalar pairing offset by two instructions | 711.57 | 11,122,622 | 2.642 / 2.641 | Rejected |
| Delay the scalar pairing offset by two instructions | 710.81 | 11,130,670 | 2.645 / 2.644 | Rejected |
| Advance scalar pairing in the shared block only | 710.00 | 11,063,436 | 2.648 / 2.647 | Rejected |
| Delay scalar pairing in the shared block only | 712.53 | 11,118,944 | 2.639 / 2.642 | Rejected |
| Use `USHR` + `SLI` for the 22-bit rotation in shared compression | 715.68 | 11,057,270 | 2.627 / 2.626 | Rejected |
| Use `USHR` + `SLI` for the 25-bit rotation in shared compression | 710.96 | 11,132,588 | 2.645 / 2.644 | Rejected |
| Use `USHR` + `SLI` for the 2-bit rotation in shared compression | 714.45 | 11,069,625 | 2.632 / 2.631 | Rejected |
| Load four shared scalar constants at a time and fold K early | 711.73 | 11,127,373 | 2.639 / 2.640 | Rejected |
| Load four shared scalar constants at a time and fold K during expansion | 711.22 | 11,113,218 | 2.641 / 2.639 | Rejected |
| Load four shared scalar constants at a time and fold K late | 711.53 | 11,133,607 | 2.640 / 2.642 | Rejected |
| Load four shared scalar constants at a time and vary when K is folded | 710.97 | 11,129,540 | 2.642 / 2.641 | Rejected |
| Load four scalar constants at a time, fold K early, and balance adds | 711.16 | 11,089,504 | 2.641 / 2.640 | Rejected |
| Load four scalar constants at a time, fold K during expansion, and balance adds | 711.02 | 11,088,436 | 2.642 / 2.641 | Rejected |
| Copy the static stack constants in vectors during setup | 707.85 | 11,175,259 | 2.656 / 2.655 | Rejected |
| Copy both scalar constant tables in vectors during setup | 707.83 | 11,174,424 | 2.656 / 2.655 | Rejected |
| Copy both scalar constant tables and pair the context loads | 708.21 | 11,172,391 | 2.655 / 2.655 | Rejected |
| Start initializing the second hash after the first digest pair | 711.34 | 11,111,311 | 2.643 / 2.642 | Rejected |
| Compute the first digest pair last during feedforward | 707.87 | 11,177,287 | 2.656 / 2.655 | Rejected |
| Change feedforward pair order and initialize second-hash state early | 712.20 | 11,123,643 | 2.640 / 2.642 | Rejected |
| Pair schedules from second-hash round 16 | 710.97 | 11,127,082 | 2.645 / 2.644 | Rejected |
| Pair schedules from second-hash round 18 | 710.95 | 11,127,395 | 2.645 / 2.643 | Rejected |
| *Pair schedules from second-hash round 20 (`1660864`)* | 707.00 | 11,191,855 | 2.659 / 2.658 | Kept, superseded |
| Pair schedules from second-hash round 22 | 709.70 | 11,147,523 | 2.649 / 2.650 | Rejected |
| Pair schedules from second-hash round 24 | 709.67 | 11,150,750 | 2.649 / 2.648 | Rejected |
| Pair schedules from second-hash round 25 | 707.16 | 11,121,329 | 2.659 / 2.658 | Rejected |
| Pair schedules from second-hash round 26 | 711.43 | 11,077,885 | 2.643 / 2.642 | Rejected |
| Pair schedules from second-hash round 30 | 711.75 | 11,109,051 | 2.642 / 2.641 | Rejected |
| Pair schedules from second-hash round 32 | 710.07 | 11,111,106 | 2.648 / 2.647 | Rejected |
| Pair schedules from second-hash round 41 | 710.01 | 11,134,052 | 2.648 / 2.647 | Rejected |
| Pair schedules from second-hash round 43 | 707.79 | 11,175,846 | 2.656 / 2.655 | Rejected |
| *Pair schedules from second-hash round 57 (`58a2a41`)* | 707.05 | 11,190,281 | 2.659 / 2.658 | Kept, superseded |
| Pair schedules from round 23 through round 31 | 707.54 | 11,164,750 | 2.657 / 2.656 | Rejected |
| Pair schedules from round 23 through round 42 | 708.36 | 11,163,846 | 2.654 / 2.653 | Rejected |
| Pair schedules from round 23 through round 47 | 709.22 | 11,152,466 | 2.651 / 2.650 | Rejected |
| End the schedule before round 41 | 707.54 | 11,164,750 | 2.657 / 2.656 | Same binary as ending before round 32 |
| End the schedule before round 57 | 709.22 | 11,152,466 | 2.651 / 2.650 | Same binary as ending before round 48 |
| Pair from round 23 with a ready window of 6 | 706.77 | 11,193,022 | 2.660 / 2.659 | Same binary as the kept schedule |
| Pair from round 23 with a ready window of 8 | 706.77 | 11,193,022 | 2.660 / 2.659 | Same binary as the kept schedule |
| Pair from round 23 with a ready window of 12 | 706.77 | 11,193,022 | 2.660 / 2.659 | Same binary as the kept schedule |
| Pair from round 23 with a ready window of 14 | 706.77 | 11,193,022 | 2.660 / 2.659 | Same binary as the kept schedule |

The two intermediate schedules each improved cycles/hash and four-thread throughput in all five paired 16-million-nonce comparisons with the reference. The selected kernel runs the dependency scheduler across pairs of inline NEON rounds in the second hash, starting at zero-based round 23. Both the reference and the selected 13-way function occupied 46,968 bytes.

At 24 million nonces, the reference measured 707.36 cycles/hash and 11,185,639 H/s. The selected kernel measured 706.63 cycles/hash and 11,195,562 H/s with 2.660 IPC at both thread counts. It won all five one-thread comparisons and all three four-thread comparisons with valid reference samples. Two reference four-thread samples fell outside the cycle budget.

In the 48-million-nonce throughput check, the median rose from 11,180,971 to 11,194,550 H/s. The selected kernel won all three pairs with valid measurements for both builds. Four reference samples and three candidate samples passed the cycle-budget check.

The packaged release passed all 48 Python harness tests, the scalar, NEON, and hybrid native tests, and systemd unit verification in a staged install. Its generated assembly and rebuilt library matched the timed candidate byte for byte.

## 2026-12-10 ninth round

Step A was already deployed through `6ff2f55` on `test-harness`. The rebuilt reference from `8908e86` matched the installed Pi library. Linux reported 3,938,004 kB of usable RAM. Earlier LotteryPi results, the cpuminer comparison, and the agy wider-kernel measurements guided this round toward the 13-way kernel.

GCC 14.2.0 built the candidates. The sweeps checked for other benchmarks and agy jobs, held the shared benchmark lock, and paused the live miner during timing. One-thread tests ran on core 3 and four-thread tests used all four cores. The performance governor held 2.0 GHz. IPC divides PMU instructions by cycles. Samples outside 98–102% of the nominal core-cycle budget, more than 2 MHz from 2.0 GHz, or with current throttle flags were discarded.

All 49 timed candidates passed `test_sha256d` for the scalar, NEON, and hybrid backends. The Pi skipped the SHA2-extension test. The first terminal pair-load variant exceeded the signed immediate range in the AArch64 assembler. The screening scans used eight or twelve million nonces. The italicized rows use medians from five interleaved comparisons with 24 million nonces per run at each thread count. Two register-placement refinements use medians from three interleaved 16-million-nonce comparisons. Missing four-thread screening measurements were retried at 24 million nonces.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| *Starting live 13-way kernel (`8908e86`)* | 706.94 | 11,195,852 | 2.659 / 2.660 | Reference |
| Pair first-hash constants for rounds 7–14 and 16–17 | 709.22 | 11,118,873 | 2.650 / 2.649 | Rejected |
| Pair first-hash constants for rounds 7–14 | 709.40 | 11,152,274 | 2.650 / 2.648 | Rejected |
| Pair first-hash constants for rounds 8–13 | 707.99 | 11,182,438 | 2.655 / 2.656 | Rejected |
| Pair first-hash constants for rounds 16–17 | 708.53 | 11,171,832 | 2.653 / 2.654 | Rejected |
| *Pair first-hash constants for rounds 25–28 (`89c29e3`)* | 705.71 | 11,212,555 | 2.664 / 2.663 | **Kept** |
| Pair second-hash constants for rounds 25–28 | 710.74 | 11,124,936 | 2.645 / 2.647 | Rejected |
| Pair constants for rounds 25–28 in both hashes | 707.73 | 11,185,129 | 2.656 / 2.655 | Rejected |
| Pair second-hash constants for rounds 58–59, initial build | — | — | — | Rejected at assembly |
| Pair second-hash constants for rounds 59–60 | 709.40 | 11,155,292 | 2.650 / 2.649 | Rejected |
| Shared scalar list schedule, 1-round groups, window 8, depth 1, spacing 1, offset 0 | 710.28 | 11,158,720 | 2.647 / 2.649 | Rejected |
| Shared scalar list schedule, 2-round groups, window 6, depth 1, spacing 1, offset 0 | 709.42 | 11,155,082 | 2.650 / 2.649 | Rejected |
| Shared scalar list schedule, 2-round groups, window 10, depth 1, spacing 1, offset 0 | 709.38 | 11,119,100 | 2.650 / 2.649 | Rejected |
| Shared scalar list schedule, 2-round groups, window 10, depth 0, spacing 2, offset 0 | 709.39 | 11,147,224 | 2.650 / 2.650 | Rejected |
| Shared scalar list schedule, 2-round groups, window 10, depth 2, spacing 1, offset 0 | 709.42 | 11,137,379 | 2.650 / 2.649 | Rejected |
| Shared scalar list schedule, 2-round groups, window 10, depth 1, spacing 1, offset 1 | 707.11 | 11,192,285 | 2.659 / 2.658 | Rejected |
| Shared scalar list schedule, 3-round groups, window 10, depth 1, spacing 1, offset 0 | 709.38 | 11,156,538 | 2.650 / 2.649 | Rejected |
| Shared scalar list schedule, 3-round groups, window 16, depth 1, spacing 1, offset 0 | 709.36 | 11,139,042 | 2.651 / 2.651 | Rejected |
| Shared scalar list schedule, 4-round groups, window 16, depth 1, spacing 1, offset 0 | 709.38 | 11,162,035 | 2.650 / 2.650 | Rejected |
| Shared scalar list schedule, 2-round groups, window 14, depth 3, spacing 2, offset 0 | 709.97 | 11,143,532 | 2.648 / 2.647 | Rejected |
| Shared scalar list schedule, 2-round groups, window 14, depth 1, spacing 0, offset 0 | 707.17 | 11,195,039 | 2.659 / 2.658 | Rejected |
| Pair sparse message constants in both hashes and early first-hash constants | 711.06 | 11,129,267 | 2.642 / 2.641 | Rejected |
| Pair expanded NEON constants in shared rounds, even starts | 708.39 | 11,165,814 | 2.652 / 2.651 | Rejected |
| Pair expanded NEON constants in shared rounds, odd starts | 710.95 | 11,137,666 | 2.642 / 2.643 | Rejected |
| Pair expanded NEON constants in inline first-hash rounds, even starts | 709.15 | 11,155,468 | 2.649 / 2.647 | Rejected |
| Pair expanded NEON constants in inline first-hash rounds, odd starts | 711.93 | 11,113,678 | 2.639 / 2.638 | Rejected |
| Pair expanded NEON constants in inline second-hash rounds, even starts | 707.23 | 11,176,224 | 2.658 / 2.657 | Rejected |
| Pair expanded NEON constants in inline second-hash rounds, odd starts | 709.52 | 11,126,599 | 2.650 / 2.649 | Rejected |
| Pair expanded NEON constants in shared and both inline regions, even starts | 709.75 | 11,145,684 | 2.644 / 2.643 | Rejected |
| Pair expanded NEON constants in shared and both inline regions, odd starts | 711.26 | 11,125,623 | 2.639 / 2.638 | Rejected |
| Pair expanded NEON constants in shared rounds, even starts, from round 36 | 711.61 | 11,121,330 | 2.641 / 2.640 | Rejected |
| Pair expanded NEON constants in shared rounds, odd starts, from round 36 | 708.12 | 11,175,817 | 2.654 / 2.653 | Rejected |
| Pair expanded NEON constants in shared rounds, even starts, with the first message addition before the fold | 710.57 | 11,124,885 | 2.644 / 2.643 | Rejected |
| Pair expanded NEON constants in shared rounds, odd starts, with the first message addition before the fold | 710.66 | 11,143,815 | 2.643 / 2.644 | Rejected |
| Pair expanded NEON constants in shared rounds, even starts, with two message instructions before Choose | 709.71 | 11,147,041 | 2.647 / 2.646 | Rejected |
| Pair expanded NEON constants in shared rounds, odd starts, with two message instructions before Choose | 710.24 | 11,141,119 | 2.645 / 2.644 | Rejected |
| Pair expanded NEON constants in both inline regions, even starts, with the first message addition before the fold | 710.22 | 11,139,386 | 2.644 / 2.643 | Rejected |
| Pair expanded NEON constants in both inline regions, odd starts, with two message instructions before Choose | 710.73 | 11,123,990 | 2.643 / 2.642 | Rejected |
| Pair first-hash constants for rounds 25–26 | 708.48 | 11,171,849 | 2.653 / 2.653 | Rejected |
| Pair first-hash constants for rounds 27–28 | 709.84 | 11,133,863 | 2.648 / 2.650 | Rejected |
| Pair first-hash constants for rounds 26–27 | 708.12 | 11,175,916 | 2.655 / 2.654 | Rejected |
| Pair first-hash constants for rounds 26–29 | 706.79 | 11,153,469 | 2.660 / 2.659 | Rejected |
| Carry first-hash constants for rounds 26 and 28 in q22 | 705.82 | 11,197,666 | 2.663 / 2.662 | Rejected after confirmation |
| Carry first-hash constants for rounds 26 and 28 in q23 | 706.52 | 11,197,941 | 2.661 / 2.662 | Rejected |
| Load first-hash constant pairs before the message sigma | 707.12 | 11,153,968 | 2.658 / 2.657 | Rejected |
| Load first-hash constant pairs before the sigma and swap destination registers | 707.11 | 11,189,913 | 2.658 / 2.657 | Rejected |
| Load first-hash constant pairs after the sigma into q23 and q22 | 705.82 | 11,208,285 | 2.663 / 2.662 | Rejected after confirmation |
| Load second-hash constant pairs before the message sigma | 709.60 | 11,129,536 | 2.649 / 2.647 | Rejected |
| Load both hashes' constant pairs before the message sigma | 708.04 | 11,173,386 | 2.654 / 2.654 | Rejected |
| Pair first-hash constants and reschedule rounds 24–28 | 706.05 | 11,204,121 | 2.662 / 2.661 | Rejected |
| Pair sparse constants in both hashes and schedule second-hash pairs from round 25 | 707.74 | 11,111,982 | 2.656 / 2.655 | Rejected |

The kept kernel pairs the vector constant loads for first-hash rounds 25–26 and 27–28. It holds the second constant in v21 until the following round. The message schedule first writes that register in round 29. The 13-way function remains 46,968 bytes.

The reference measured 706.94 cycles/hash and 11,195,852 H/s. The kept kernel measured 705.71 cycles/hash and 11,212,555 H/s. It won all five one-thread comparisons and the two four-thread comparisons with valid samples from both builds. One reference four-thread sample and two candidate four-thread samples fell outside the cycle budget.

In the 48-million-nonce four-thread check, the reference measured 11,196,821 H/s and the kept kernel measured 11,214,138 H/s. The medians use five reference samples and four candidate samples. The candidate won all four comparisons with two valid samples.

The packaged release passed all 48 Python harness tests, the scalar, NEON, and hybrid native tests, and systemd unit verification in a staged install. Its generated assembly and rebuilt library matched the timed candidate byte for byte.

## 2026-12-10 tenth round

The deployed 13-way kernel from `89c29e3` served as the reference. Its library matched the rebuilt binary, and `54b63bb` already carried it on `origin/test-harness`. Linux reported 3,938,004 kB of usable RAM. The earlier LotteryPi results, the cpuminer comparison, and the agy wider-kernel measurements guided the choice to retain the 8 NEON plus 5 scalar layout for this sweep.

GCC 14.2.0 built the candidates. Each sweep checked for competing benchmarks and agy jobs, acquired the shared benchmark lock, and paused the miner during timing. The performance governor held the CPU at 2.0 GHz. One-thread runs used core 3 and four-thread runs used all cores. IPC divides PMU instructions by PMU cycles. Samples outside 98–102% of the nominal cycle budget, more than 2 MHz from 2.0 GHz, or with active throttle flags were discarded.

The native scalar, NEON, and hybrid cases passed on 67 candidate builds. The Pi skipped the SHA2-extension case. Eleven early builds failed the native suite and were excluded from timing. Three builds reproduced the reference library and two other builds reproduced each other. The screen timed 63 distinct candidate libraries alongside the reference.

Screening used eight million nonces per run, with twelve million for retries. Italicized rows show medians from five alternating 16-million-nonce runs per build and thread count. One reference four-thread sample fell outside the cycle budget.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| *Live 13-way kernel (`89c29e3`)* | 705.81 | 11,207,324 | 2.663 / 2.662 | **Kept** |
| Fold precomputed first-hash sums into Choose, delay the next constant load | 710.24 | 11,139,482 | 2.646 / 2.645 | Rejected |
| Fold precomputed first-hash sums into Choose, list-schedule the constant load | 709.33 | 11,130,677 | 2.650 / 2.648 | Rejected |
| Fold precomputed first-hash sums into Choose, place the next constant load immediately afterward | 710.17 | 11,105,012 | 2.646 / 2.647 | Rejected, same binary as the delayed first-hash load |
| Fold precomputed second-hash sums into Choose, delay the next constant load | 709.56 | 11,124,009 | 2.649 / 2.649 | Rejected |
| Fold precomputed second-hash sums into Choose, list-schedule the constant load | 708.11 | 11,178,891 | 2.654 / 2.653 | Rejected |
| Fold precomputed second-hash sums into Choose, place the next constant load immediately afterward | 709.43 | 11,146,943 | 2.649 / 2.648 | Rejected |
| Fold precomputed sums in both hashes, delay the next constant loads | 712.54 | 11,107,303 | 2.637 / 2.636 | Rejected |
| Fold precomputed sums in both hashes, list-schedule the constant loads | 712.13 | 11,126,217 | 2.639 / 2.641 | Rejected |
| Fold precomputed sums in both hashes, place the next constant loads immediately afterward | 713.48 | 11,091,316 | 2.634 / 2.633 | Rejected |
| Reuse the dead NEON state word for the round-60 Choose mask | 709.34 | 11,082,317 | 2.650 / 2.649 | Rejected |
| Reuse the round-60 Choose mask and accumulate the final state word in parallel | 709.83 | 11,118,511 | 2.648 / 2.647 | Rejected |
| Combine Choose and Sigma1 before updating h in first-hash inline rounds | 717.47 | 10,984,174 | 2.620 / 2.623 | Rejected |
| Combine Choose and Sigma1 and postpone Majority in first-hash inline rounds | 718.22 | 10,999,621 | 2.617 / 2.616 | Rejected |
| Combine Choose and Sigma1 before updating h in second-hash inline rounds | 714.46 | 11,007,220 | 2.631 / 2.630 | Rejected |
| Combine Choose and Sigma1 and postpone Majority in second-hash inline rounds | 714.04 | 11,083,892 | 2.633 / 2.632 | Rejected |
| Combine Choose and Sigma1 before updating h in shared rounds | 709.90 | 11,145,494 | 2.648 / 2.647 | Rejected |
| Combine Choose and Sigma1 and postpone Majority in shared rounds | 713.74 | 11,102,538 | 2.634 / 2.638 | Rejected |
| Combine Choose and Sigma1 before updating h across the hybrid | 720.67 | 10,978,245 | 2.609 / 2.608 | Rejected |
| Combine Choose and Sigma1 and postpone Majority across the hybrid | 724.69 | 10,921,369 | 2.594 / 2.593 | Rejected |
| Reduce the un-swapped NEON words for a zero target, branch before reduction | 707.68 | 11,178,292 | 2.656 / 2.655 | Rejected |
| Reduce the un-swapped NEON words for a zero target, branch after reduction | 708.70 | 11,162,160 | 2.653 / 2.652 | Rejected |
| Pair precomputed first-hash sums for rounds 4 and 5 | 711.32 | 11,140,964 | 2.642 / 2.646 | Rejected |
| Pair precomputed second-hash sums for rounds 2 and 3 | 711.75 | 11,118,900 | 2.641 / 2.641 | Rejected |
| Pair first-hash rounds 4–5 and second-hash rounds 2–3 | 711.52 | 11,069,540 | 2.641 / 2.640 | Rejected |
| Pair precomputed second-hash sums for rounds 1 and 2 | 712.71 | 11,101,885 | 2.637 / 2.636 | Rejected |
| Pair first-hash rounds 4–5 and second-hash rounds 1–2 | 711.91 | 11,121,057 | 2.640 / 2.640 | Rejected |
| Start shared rounds at byte 36 of a cache line | 706.63 | 11,158,416 | 2.660 / 2.658 | Rejected |
| Start shared rounds at byte 40 of a cache line | 706.23 | 11,200,872 | 2.662 / 2.660 | Rejected |
| Start shared rounds at byte 44 of a cache line | 706.30 | 11,201,551 | 2.662 / 2.661 | Rejected |
| Start shared rounds at byte 52 of a cache line | 706.27 | 11,138,541 | 2.662 / 2.660 | Rejected |
| *Start shared rounds at byte 56 of a cache line* | 705.84 | 11,202,770 | 2.663 / 2.662 | Rejected after confirmation |
| Start shared rounds at byte 60 of a cache line | 706.36 | 11,198,966 | 2.661 / 2.661 | Rejected |
| Align the second-phase entry to 16 bytes | 706.31 | 11,194,000 | 2.662 / 2.660 | Rejected |
| Align the second-phase entry to 32 bytes | 706.23 | 11,130,339 | 2.662 / 2.661 | Rejected |
| Align the second-phase tail to 16 bytes | 706.25 | 11,200,917 | 2.662 / 2.661 | Rejected |
| *Start the hybrid pass at byte 4 of a cache line* | 705.85 | 11,203,770 | 2.663 / 2.662 | Rejected after confirmation |
| Start the hybrid pass at byte 8 of a cache line | 706.34 | 11,191,083 | 2.661 / 2.660 | Rejected |
| Start the hybrid pass at byte 12 of a cache line | 707.52 | 11,178,090 | 2.657 / 2.661 | Rejected |
| Start the hybrid pass at byte 20 of a cache line | 706.33 | 11,204,779 | 2.662 / 2.661 | Rejected |
| Start the hybrid pass at byte 24 of a cache line | 706.85 | 11,203,808 | 2.660 / 2.661 | Rejected |
| Start the hybrid pass at byte 28 of a cache line | 706.31 | 11,173,584 | 2.662 / 2.662 | Rejected |
| Pair the first-hash initial state and Majority operand loads | 710.02 | 11,148,319 | 2.647 / 2.648 | Rejected |
| Pair the first-hash initial state and Majority operand loads, compute Majority early | 709.51 | 11,148,349 | 2.649 / 2.648 | Rejected |
| Pair the second-hash initial state and Majority operand loads | 707.93 | 11,142,939 | 2.655 / 2.653 | Rejected |
| Pair the second-hash initial state and Majority operand loads, compute Majority early | 708.88 | 11,083,227 | 2.652 / 2.650 | Rejected |
| Pair the initial state and Majority operand loads in both hashes | 713.85 | 11,105,858 | 2.633 / 2.637 | Rejected |
| Pair the initial state and Majority operand loads in both hashes, compute Majority early | 711.24 | 11,123,932 | 2.643 / 2.642 | Rejected |
| Pair first-hash sums and preload the fixed Majority operand | 708.07 | 11,173,907 | 2.654 / 2.653 | Rejected |
| Accumulate d and h in parallel in inline second-hash rounds, corrected | 720.41 | 10,983,356 | 2.618 / 2.617 | Rejected |
| Accumulate d and h in parallel in shared rounds, corrected | 713.50 | 11,093,080 | 2.641 / 2.640 | Rejected |
| Use two-cycle NEON ADD latency in shared and inline second-hash scheduling | 708.39 | 11,168,650 | 2.654 / 2.653 | Rejected |
| Use two-cycle NEON ADD latency in shared scheduling | 712.70 | 11,103,334 | 2.638 / 2.637 | Rejected |
| Use two-cycle NEON ADD latency in inline second-hash scheduling | 708.91 | 11,164,422 | 2.652 / 2.651 | Rejected |
| Use three-cycle NEON ADD latency in shared and inline second-hash scheduling | 708.59 | 11,175,306 | 2.653 / 2.654 | Rejected |
| Use two-cycle NEON EOR and BSL latencies in both schedulers | 707.87 | 11,181,453 | 2.656 / 2.655 | Rejected |
| Use three-cycle USRA latency in both schedulers | 706.99 | 11,194,409 | 2.659 / 2.658 | Rejected |
| Use three-cycle USRA latency in shared scheduling | 710.42 | 11,135,871 | 2.646 / 2.645 | Rejected |
| Use three-cycle USRA latency in inline second-hash scheduling | 706.83 | 11,190,842 | 2.660 / 2.659 | Rejected |
| Weight NEON ADD at two cycles and USRA at three cycles | 710.48 | 11,129,213 | 2.646 / 2.645 | Rejected |
| Weight NEON ADD and USRA at three cycles and EOR and BSL at two cycles | 708.80 | 11,166,126 | 2.652 / 2.651 | Rejected |
| *Start shared rounds at byte 56 and the hybrid pass at byte 20* | 705.85 | 11,195,355 | 2.663 / 2.662 | Rejected after confirmation |
| Start shared rounds at byte 56 and the hybrid pass at byte 4 | 706.21 | 11,197,971 | 2.662 / 2.661 | Rejected |
| Start shared rounds at byte 56 and align the second-phase tail to 16 bytes | 706.20 | 11,175,809 | 2.662 / 2.661 | Rejected |
| Start shared rounds at byte 56 and align the second-phase entry to 16 bytes | 707.10 | 11,201,412 | 2.659 / 2.661 | Rejected |
| Align the second-phase tail to 32 bytes | 705.81 | 11,207,324 | 2.663 / 2.662 | Same binary as the reference |
| Use three-cycle load latency in both schedulers | 705.81 | 11,207,324 | 2.663 / 2.662 | Same binary as the reference |
| Use five-cycle load latency in both schedulers | 705.81 | 11,207,324 | 2.663 / 2.662 | Same binary as the reference |
| Pair the initial state and Majority operand loads in first-hash, second-hash, or both regions, with either Majority placement, initial builds (6) | — | — | — | Rejected by `test_sha256d` |
| Pair first-hash sums and preload the fixed Majority operand, initial build (1) | — | — | — | Rejected by `test_sha256d` |
| Accumulate d and h in parallel in shared or inline second-hash rounds, first two builds of each (4) | — | — | — | Rejected by `test_sha256d` |

The incumbent led the confirmation runs at 705.81 cycles/hash and 11,207,324 H/s. The three alignment finalists measured 705.84–705.85 cycles/hash and 11,195,355–11,203,770 H/s. The results kept the incumbent as the default on the Pi and on `test-harness`.

The packaged miner passed all 48 Python harness tests, the native suite, and systemd unit verification in a staged install. The first assembly comparison found Windows archive line endings. Rebuilding from an LF archive matched the generated assembly and the benchmarked and installed libraries byte for byte. After timing, `lottery-miner.service` resumed on four workers. At 106 seconds of uptime, `status.json` reported a connected and authorized pool and 11,014,531 H/s.

## 2026-12-10 eleventh round

The live 13-way kernel from `89c29e3` served as the reference. Its library matched the rebuilt binary and the kernel on `origin/test-harness`. The Pi reported 3,938,004 kB of usable RAM. The earlier LotteryPi results, the cpuminer comparison, and the agy wider-kernel results guided this round's focus on instruction scheduling within the existing lane split.

GCC 14.2.0 built the candidates. The sweeps acquired the Pi's benchmark lock, checked for competing benchmark processes and agy jobs, and paused the miner during timing. The performance governor held the CPU at 2.0 GHz. One-thread runs used core 3 and four-thread runs used all four cores. IPC is retired instructions divided by PMU cycles. Samples outside 98–102% of the expected cycle budget, more than 2 MHz from 2.0 GHz, or with active throttle flags were discarded.

All 78 candidate builds passed `test_sha256d` on the scalar, NEON, and hybrid backends. The Pi skipped the SHA2-extension case. The builds produced 77 distinct candidate libraries. Screening used eight million nonces per run and sixteen million for four-thread retries. Italicized rows use the medians from five alternating sets of 20 million nonces per build and thread count.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| *Live 13-way kernel (`89c29e3`)* | 706.10 | 11,208,063 | 2.662 / 2.663 | Replaced |
| Pre-add all four NEON d+h pairs before round 57 | 707.23 | 11,193,211 | 2.658 / 2.661 | Rejected |
| Pre-add each NEON d+h pair in its own round | 708.22 | 11,118,835 | 2.654 / 2.654 | Rejected |
| *Pre-add NEON d+h and accumulate Choose plus W+K in rounds 57–60 (`f2fe5f8`)* | 705.09 | 11,212,267 | 2.666 / 2.665 | **Kept** |
| Pre-add all four scalar d+h pairs before round 57 | 706.11 | 11,204,252 | 2.662 / 2.661 | Rejected |
| Pre-add each scalar d+h pair in its own round | 706.28 | 11,208,878 | 2.662 / 2.661 | Rejected |
| Pre-add d+h before round 57 in scalar and NEON | 706.25 | 11,138,125 | 2.662 / 2.661 | Rejected |
| Pre-add d+h within each round in scalar and NEON | 708.64 | 11,178,819 | 2.653 / 2.654 | Rejected |
| Combine balanced NEON terminal sums with scalar d+h pre-adds | 709.00 | 11,160,205 | 2.651 / 2.651 | Rejected |
| Carry the next NEON round's W+K into h in first-hash inline, add K after message expansion | 709.60 | 11,126,826 | 2.649 / 2.648 | Rejected |
| Carry the next NEON round's W+K into h in first-hash inline, add K early | 708.15 | 11,151,642 | 2.655 / 2.654 | Rejected |
| Carry the next NEON round's W+K into h in second-hash inline, add K after message expansion | 707.31 | 11,186,736 | 2.658 / 2.657 | Rejected |
| Carry the next NEON round's W+K into h in second-hash inline, add K early | 708.94 | 11,145,813 | 2.652 / 2.654 | Rejected |
| Carry the next NEON round's W+K into h in shared rounds, add K after message expansion | 708.77 | 11,155,800 | 2.652 / 2.651 | Rejected |
| Carry the next NEON round's W+K into h in shared rounds, add K early | 708.90 | 11,139,205 | 2.652 / 2.650 | Rejected |
| Carry the next NEON round's W+K into h in both inline regions, add K after message expansion | 710.25 | 11,142,263 | 2.647 / 2.646 | Rejected |
| Carry the next NEON round's W+K into h in shared and inline rounds, add K after message expansion | 707.51 | 11,117,015 | 2.657 / 2.657 | Rejected |
| Carry the next NEON round's W+K into h in shared and inline rounds, add K early | 709.76 | 11,149,795 | 2.649 / 2.647 | Rejected |
| Space loads in shared rounds, favor NEON on load ties, inspect 1 prior instructions, skew 1 | 706.21 | 11,204,263 | 2.662 / 2.660 | Rejected |
| Space loads in shared rounds, favor scalar on load ties, inspect 1 prior instructions, skew 1 | 706.24 | 11,160,339 | 2.662 / 2.661 | Rejected |
| Space loads in shared rounds, favor NEON on load ties, inspect 2 prior instructions, skew 2 | 710.44 | 11,126,955 | 2.646 / 2.646 | Rejected |
| Space loads in shared rounds, favor scalar on load ties, inspect 2 prior instructions, skew 2 | 706.29 | 11,168,256 | 2.662 / 2.658 | Rejected |
| Space loads in both inline regions, favor NEON on load ties, inspect 1 prior instructions, skew 1 | 708.90 | 11,162,596 | 2.652 / 2.651 | Rejected |
| Space loads in both inline regions, favor scalar on load ties, inspect 1 prior instructions, skew 1 | 708.88 | 11,146,504 | 2.652 / 2.651 | Rejected |
| Space loads in both inline regions, favor NEON on load ties, inspect 2 prior instructions, skew 2 | 712.92 | 11,099,592 | 2.637 / 2.636 | Rejected |
| Space loads in both inline regions, favor scalar on load ties, inspect 2 prior instructions, skew 2 | 711.32 | 11,121,073 | 2.643 / 2.642 | Rejected |
| Space loads in shared and inline rounds, favor NEON on load ties, inspect 1 prior instructions, skew 1 | 711.96 | 11,112,307 | 2.640 / 2.639 | Rejected |
| Space loads in shared and inline rounds, favor scalar on load ties, inspect 1 prior instructions, skew 1 | 712.83 | 11,101,757 | 2.637 / 2.636 | Rejected |
| Space loads in shared and inline rounds, favor NEON on load ties, inspect 2 prior instructions, skew 2 | 712.02 | 11,111,928 | 2.640 / 2.639 | Rejected |
| Space loads in shared and inline rounds, favor scalar on load ties, inspect 2 prior instructions, skew 2 | 711.38 | 11,123,285 | 2.643 / 2.641 | Rejected |
| Interleave the shared rounds in five groups, scalar offsets 0/0 | 710.92 | 11,118,341 | 2.644 / 2.642 | Rejected |
| Interleave the shared rounds in five groups, scalar offsets 0/1 | 712.20 | 11,104,308 | 2.640 / 2.639 | Rejected |
| Interleave the shared rounds in five groups, scalar offsets 1/0 | 710.97 | 11,126,503 | 2.644 / 2.643 | Rejected |
| Interleave the shared rounds in five groups, scalar offsets 1/1 | 710.12 | 11,069,953 | 2.647 / 2.646 | Rejected |
| Interleave the shared rounds in two groups, scalar offsets 0/0 | 709.51 | 11,153,093 | 2.650 / 2.649 | Rejected |
| Interleave the shared rounds in two groups, scalar offsets 0/1 | 708.66 | 11,166,080 | 2.653 / 2.652 | Rejected |
| Interleave the shared rounds in two groups, scalar offsets 0/2 | 713.38 | 11,091,435 | 2.635 / 2.634 | Rejected |
| Start the next NEON message sum early in shared rounds, insertion offset 1 | 708.96 | 11,105,723 | 2.652 / 2.650 | Rejected |
| Start the next NEON message sum early in shared rounds, insertion offset 5 | 709.42 | 11,080,195 | 2.650 / 2.649 | Rejected |
| Start the next NEON message sum early in shared rounds, insertion offset 9 | 712.49 | 11,107,104 | 2.638 / 2.638 | Rejected |
| Start the next NEON message sum early in first-hash inline, insertion offset 1 | 706.97 | 11,112,841 | 2.659 / 2.658 | Rejected |
| Start the next NEON message sum early in second-hash inline, insertion offset 1 | 708.78 | 11,164,997 | 2.652 / 2.655 | Rejected |
| Start the next NEON message sum early in both inline regions, insertion offset 1 | 708.26 | 11,174,855 | 2.654 / 2.653 | Rejected |
| Start the next NEON message sum early in shared and inline rounds, insertion offset 1 | 709.66 | 11,150,954 | 2.649 / 2.649 | Rejected |
| Start the next NEON message sum early in shared and inline rounds, insertion offset 5 | 710.94 | 11,127,760 | 2.644 / 2.643 | Rejected |
| Carry two rotations of scalar message σ0 from the preceding odd round, front placement | 706.21 | 11,204,885 | 2.662 / 2.661 | Rejected |
| Carry two rotations of scalar message σ0 from the preceding odd round, middle placement | 706.63 | 11,198,625 | 2.660 / 2.661 | Rejected |
| Carry two rotations of scalar message σ0 from the preceding odd round, late placement | 706.22 | 11,144,949 | 2.662 / 2.661 | Rejected |
| Carry the first rotation of scalar message σ0 from the preceding odd round, front placement | 706.19 | 11,131,829 | 2.662 / 2.661 | Rejected |
| Carry two rotations of scalar message σ1 from the preceding odd round, front placement | 706.25 | 11,196,756 | 2.662 / 2.661 | Rejected |
| Carry two rotations of scalar message σ1 from the preceding odd round, middle placement | 706.18 | 11,205,120 | 2.662 / 2.661 | Rejected |
| Carry two rotations of scalar message σ1 from the preceding odd round, late placement | 706.23 | 11,200,729 | 2.662 / 2.661 | Rejected |
| Carry the first rotation of scalar message σ1 from the preceding odd round, front placement | 706.21 | 11,199,221 | 2.662 / 2.661 | Rejected |
| Carry the next even scalar message's W[r−16]+W[r−7] sum | 706.22 | 11,202,104 | 2.662 / 2.661 | Rejected |
| Compute scalar Choose before terminal message expansion | 707.09 | 11,198,850 | 2.659 / 2.661 | Rejected |
| Interleave scalar Choose with terminal message expansion | 706.26 | 11,191,697 | 2.662 / 2.660 | Rejected |
| Compute scalar Sigma1 before terminal message expansion | 706.29 | 11,200,752 | 2.662 / 2.661 | Rejected |
| Interleave scalar Sigma1 with terminal message expansion | 706.17 | 11,205,481 | 2.662 / 2.661 | Rejected |
| Compute scalar Choose and Sigma1 before terminal message expansion | 708.64 | 11,170,569 | 2.653 / 2.652 | Rejected |
| Interleave scalar Choose and Sigma1 with terminal message expansion | 707.27 | 11,208,054 | 2.658 / 2.660 | Rejected |
| Compute scalar Choose before terminal message expansion and pre-add d+h | 708.57 | 11,148,065 | 2.653 / 2.652 | Rejected |
| Interleave scalar Choose with terminal message expansion and pre-add d+h | 708.52 | 11,164,278 | 2.653 / 2.652 | Rejected |
| Compute scalar Sigma1 before terminal message expansion and pre-add d+h | 708.62 | 11,166,931 | 2.653 / 2.652 | Rejected |
| Interleave scalar Sigma1 with terminal message expansion and pre-add d+h | 708.63 | 11,170,138 | 2.653 / 2.652 | Rejected |
| Compute scalar Choose and Sigma1 before terminal message expansion and pre-add d+h | 708.68 | 11,150,076 | 2.653 / 2.653 | Rejected |
| Interleave scalar Choose and Sigma1 with terminal message expansion and pre-add d+h | 709.52 | 11,171,209 | 2.650 / 2.652 | Rejected |
| Accumulate Choose, W+K and Sigma1 before adding to NEON d | 706.05 | 11,205,038 | 2.663 / 2.662 | Rejected |
| Combine W+K with Sigma1 in the balanced NEON tail | 707.62 | 11,181,707 | 2.657 / 2.656 | Rejected |
| Group Choose and Sigma1 in the balanced NEON tail | 706.36 | 11,196,974 | 2.661 / 2.660 | Rejected |
| Pre-add NEON d+h two rounds at a time with balanced sums | 707.80 | 11,163,747 | 2.656 / 2.655 | Rejected |
| Pre-add each NEON d+h locally with balanced sums | 709.13 | 11,179,137 | 2.651 / 2.655 | Rejected |
| Reassociate NEON W+K in rounds 59–60 with balanced tail sums, late additions | 706.87 | 11,194,732 | 2.659 / 2.658 | Rejected |
| Reassociate NEON W+K in rounds 59–60 with balanced tail sums, split additions | 707.47 | 11,186,062 | 2.657 / 2.657 | Rejected |
| Reassociate NEON W+K in rounds 59–60 with balanced tail sums, early additions | 705.84 | 11,191,160 | 2.663 / 2.662 | Rejected |
| Reassociate NEON W+K in round 59 with balanced tail sums, early additions | 708.37 | 11,178,406 | 2.654 / 2.655 | Rejected |
| Reassociate NEON W+K in round 60 with balanced tail sums, early additions | 706.80 | 11,193,816 | 2.660 / 2.659 | Rejected |
| Combine balanced NEON tail with scalar d+h pre-adds before round 57 | 709.07 | 11,055,659 | 2.651 / 2.649 | Rejected, same library as the balanced NEON and scalar pre-add build |
| Combine balanced NEON tail with scalar d+h pre-adds in each round | 705.64 | 11,113,080 | 2.664 / 2.662 | Rejected |
| Combine balanced NEON tail with shared-round load spacing | 705.95 | 11,213,572 | 2.663 / 2.664 | Rejected |

The kept kernel pre-adds the four independent NEON d+h pairs before round 57. The final rounds only need the new e values for the top-word filter. Each round adds Choose and W+K together and combines them with the pre-added state and Sigma1. The 13-way function remains 46,968 bytes.

The candidate won all five paired one-thread comparisons and four of five paired four-thread comparisons. At 48 million nonces, the four-thread medians were 11,214,980 H/s for the reference and 11,223,172 H/s for the kept kernel. Each build had three valid samples. The kept kernel won both comparisons with valid samples from both builds.

The packaged generator reproduced the timed assembly byte for byte. The packaged miner built the same native library, passed all 48 Python harness tests and the native suite, and passed systemd unit verification in a staged install.

## 2026-12-10 twelfth round

The 13-way reference from `878891d` on `test-harness` rebuilt byte for byte against the live library. The SHL + USRA merge from Step A was already present through `6ff2f55`. Linux reported 3,938,004 kB of usable memory on the 4 GB Pi 4. The earlier wider-kernel runs showed L1 instruction-cache pressure on larger lane splits, so this round kept eight NEON lanes and five scalar lanes.

GCC 14.2.0 built 49 candidates that passed `test_sha256d` on the scalar, NEON, and hybrid backends. The Pi skipped the SHA2-extension case. Three initial state-reuse builds failed because the next message load could overwrite the current W+K before Choose consumed it. The revised initialization builds consumed W+K before interleaving the message instructions and passed.

The sweeps checked for competing benchmark processes and agy jobs, held the shared benchmark lock, and paused the live service during timing. The Pi ran at 2.0 GHz with the performance governor. One-thread scans used core 3 and four-thread scans used all four cores. `perf stat` measured cycles and retired instructions. Samples outside 98–102% of the nominal cycle budget, more than 2 MHz from 2.0 GHz, or with current throttle flags were discarded.

Screening used 8, 9, and 10 million nonces per invocation. The table reports medians of valid screening samples where a build ran more than once. Italicized rows report five interleaved confirmation trials of 24 million nonces at each thread count.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| *Deployed 13-way reference (`f2fe5f8`)* | 705.04 | 11,211,513 | 2.666 / 2.666 | Replaced |
| NEON BIT in rounds 57, 58, 59, 60, early placement, Choose + W+K first | 706.51 | 11,186,873 | 2.660 / 2.658 | Rejected |
| NEON BIT in rounds 57, 58, 59, 60, middle placement, Choose + W+K first | 706.94 | 11,190,337 | 2.658 / 2.657 | Rejected |
| NEON BIT in rounds 57, 58, 59, 60, late placement, Choose + W+K first | 708.91 | 11,161,771 | 2.651 / 2.650 | Rejected |
| NEON BIT in rounds 57, 58, 59, 60, middle placement, state + W+K first | 710.32 | 11,099,293 | 2.646 / 2.643 | Rejected |
| NEON BIT in rounds 57, 58, 59, 60, middle placement, state + Choose first | 706.23 | 11,204,059 | 2.662 / 2.661 | Rejected |
| NEON BIT in rounds 57, 58, middle placement, Choose + W+K first | 707.49 | 11,187,209 | 2.657 / 2.656 | Rejected |
| NEON BIT in rounds 57, 59, middle placement, Choose + W+K first | 707.40 | 11,187,441 | 2.657 / 2.657 | Rejected |
| NEON BIT in rounds 58, 60, middle placement, Choose + W+K first | 706.32 | 11,201,946 | 2.661 / 2.660 | Rejected |
| NEON BIT in rounds 57, 58, 59, middle placement, Choose + W+K first | 707.29 | 11,193,196 | 2.657 / 2.657 | Rejected |
| NEON BIT in rounds 60, middle placement, Choose + W+K first | 709.96 | 11,143,670 | 2.648 / 2.647 | Rejected |
| NEON BIT in rounds 57, middle placement, Choose + W+K first | 707.37 | 11,178,114 | 2.657 / 2.656 | Rejected |
| *NEON BIT in rounds 59, 60, middle placement, Choose + W+K first* | 704.59 | 11,228,423 | 2.667 / 2.667 | Kept |
| Scalar filter sum the two Choose terms separately, front placement | 705.54 | 11,214,400 | 2.664 / 2.664 | Rejected |
| Scalar filter sum the two Choose terms separately, mix placement | 705.55 | 11,203,663 | 2.664 / 2.663 | Rejected |
| Scalar filter sum the two Choose terms separately, late placement | 705.85 | 11,149,267 | 2.663 / 2.664 | Rejected |
| Scalar filter compute Choose with XOR and AND, front placement | 705.54 | 11,197,303 | 2.664 / 2.664 | Rejected |
| Scalar filter compute Choose with XOR and AND, mix placement | 705.61 | 11,179,478 | 2.664 / 2.663 | Rejected |
| Scalar filter compute Choose with XOR and AND, late placement | 705.55 | 11,212,784 | 2.664 / 2.663 | Rejected |
| Combine scalar and NEON filter flags without a branch | 708.14 | 11,175,407 | 2.655 / 2.654 | Rejected |
| Combine scalar and NEON filter flags with conditional comparison | 707.43 | 11,186,881 | 2.657 / 2.657 | Rejected |
| Combine scalar and NEON filter flags with a branch around the store | 709.61 | 11,145,378 | 2.649 / 2.648 | Rejected |
| In first hash, fold W+K into Choose in the first 1 hot round(s) | 711.65 | 11,109,292 | 2.641 / 2.640 | Rejected |
| In second hash, fold W+K into Choose in the first 1 hot round(s) | 707.68 | 11,165,643 | 2.656 / 2.655 | Rejected |
| In both hashes, fold W+K into Choose in the first 1 hot round(s) | 713.95 | 11,085,161 | 2.633 / 2.632 | Rejected |
| In first hash, fold W+K into Choose in the first 3 hot round(s) | 711.08 | 11,122,433 | 2.643 / 2.642 | Rejected |
| In second hash, fold W+K into Choose in the first 3 hot round(s) | 709.22 | 11,171,013 | 2.650 / 2.652 | Rejected |
| In both hashes, fold W+K into Choose in the first 3 hot round(s) | 713.21 | 11,097,676 | 2.634 / 2.634 | Rejected |
| In first hash, seed Choose from a dead state register in the first 1 hot round(s) | 708.65 | 11,161,167 | 2.652 / 2.651 | Rejected |
| In second hash, seed Choose from a dead state register in the first 1 hot round(s) | 711.31 | 11,136,885 | 2.642 / 2.644 | Rejected |
| In both hashes, seed Choose from a dead state register in the first 1 hot round(s) | 711.09 | 11,131,053 | 2.643 / 2.642 | Rejected |
| In both hashes, seed Choose from a dead state register in the first 3 hot round(s) | 711.91 | 11,111,274 | 2.639 / 2.638 | Rejected |
| Fold digest word 0 into the two second-hash round-0 bases, late load | 705.45 | 11,217,497 | 2.665 / 2.664 | Rejected |
| Fold digest word 0 into the two second-hash round-0 bases, early load | 708.79 | 11,164,440 | 2.652 / 2.652 | Rejected |
| NEON BIT in rounds 59, 60, early placement, Choose + W+K first | 706.41 | 11,192,362 | 2.661 / 2.660 | Rejected |
| NEON BIT in rounds 59, 60, late placement, Choose + W+K first | 705.79 | 11,207,616 | 2.663 / 2.662 | Rejected |
| NEON BIT in rounds 59, middle placement, Choose + W+K first | 707.61 | 11,180,250 | 2.656 / 2.656 | Rejected |
| NEON BIT in rounds 58, 59, middle placement, Choose + W+K first | 706.38 | 11,170,010 | 2.661 / 2.660 | Rejected |
| NEON BIT in rounds 58, 59, 60, middle placement, Choose + W+K first | 708.63 | 11,181,022 | 2.652 / 2.654 | Rejected |
| NEON BIT in rounds 59, 60, middle placement, state + Choose first | 706.91 | 11,142,306 | 2.660 / 2.659 | Rejected |
| NEON BIT in rounds 59, 60, middle placement, state + W+K first | 706.99 | 11,191,021 | 2.658 / 2.658 | Rejected |
| NEON BIT in rounds 59, 60, middle placement, Choose + W+K first plus Scalar filter sum the two Choose terms separately, front placement | 705.05 | 11,159,526 | 2.666 / 2.665 | Rejected |
| *NEON BIT in rounds 59, 60, middle placement, Choose + W+K first plus Scalar filter compute Choose with XOR and AND, late placement* | 704.89 | 11,230,246 | 2.666 / 2.667 | Rejected |
| Derive scalar nonces from the vector counter after 3 vector instructions | 710.52 | 11,135,669 | 2.645 / 2.644 | Rejected |
| Derive scalar nonces from the vector counter after 4 vector instructions | 709.09 | 11,144,723 | 2.650 / 2.648 | Rejected |
| Derive scalar nonces from the vector counter after 5 vector instructions | 711.15 | 11,126,090 | 2.643 / 2.642 | Rejected |
| Derive scalar nonces from the vector counter after 3 vector instructions, with 64-bit offset swaps | 711.23 | 11,137,219 | 2.642 / 2.644 | Rejected |
| Derive scalar nonces from the vector counter after 4 vector instructions, with 64-bit offset swaps | 709.12 | 11,158,899 | 2.650 / 2.650 | Rejected |
| Derive scalar nonces from the vector counter after 5 vector instructions, with 64-bit offset swaps | 711.38 | 11,067,380 | 2.642 / 2.642 | Rejected |
| NEON BIT in rounds 59, 60, middle placement, Choose + W+K first plus Derive scalar nonces from the vector counter after 3 vector instructions, with 64-bit offset swaps | 710.82 | 11,121,556 | 2.644 / 2.643 | Rejected |
| Reuse dead state for initial Choose in first hash region, initial build | — | — | — / — | Rejected by `test_sha256d` |
| Reuse dead state for initial Choose in second hash region, initial build | — | — | — / — | Rejected by `test_sha256d` |
| Reuse dead state for initial Choose in both hash region, initial build | — | — | — / — | Rejected by `test_sha256d` |

The selected kernel uses NEON `BIT` to compute Choose directly in the old g state register in rounds 59 and 60. The filter already includes that word in the next round's pre-added state where needed. The change removes one instruction from each of the two rounds in each NEON pass. The 13-way function remains 46,968 bytes.

The selected kernel beat the reference in all five paired one-thread trials and two of the three paired four-thread trials with valid samples. Two reference four-thread samples fell outside the cycle budget. In the 48-million-nonce four-thread trials, the reference measured 11,222,446 H/s, the selected kernel measured 11,232,015 H/s, and the build that also changed scalar Choose measured 11,229,232 H/s. The selected kernel won all four pairs with valid samples. One of its four-thread samples fell outside the cycle budget.

## 2026-12-10 thirteenth round

The Pi 4 reported 3,938,004 kB of usable RAM. Step A was already on `test-harness` through `6ff2f55`. The packaged 13-way reference (`efa5bfe` on `codex-wider`, `aceeeff` on `test-harness`) rebuilt byte for byte against the live library. The earlier wider-kernel sweeps showed instruction-cache pressure, so this round kept eight NEON lanes and five scalar lanes.

GCC 14.2.0 built 68 timed candidates with 56 distinct candidate libraries. Each timed build passed `test_sha256d` for the scalar, NEON, and hybrid backends. The Pi skipped the SHA2-extension case. Initial digest cursor and paired-constant prototypes failed during generation, assembly, or the native test. The corrected builds passed before timing.

The sweeps checked for competing benchmarks and agy jobs, held the shared Pi benchmark lock, and paused the live service during measurements. The performance governor held 2.0 GHz. One-thread scans used core 3, and four-thread scans used all cores. `perf stat` measured cycles and retired instructions. Samples were discarded if the cycle budget fell outside 98–102% of nominal, the clock deviated by more than 2 MHz, or the Pi reported active throttle flags.

Screening used 9 or 12 million nonces per run. Two candidate four-thread samples outside the cycle budget were retried at 24 million nonces. Italicized rows show medians from five interleaved 24-million-nonce trials per thread count. The combination that starts using spare registers at round 59 had four valid four-thread samples.

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| *Deployed 13-way reference (`efa5bfe` / `aceeeff`)* | 704.61 | 11,225,961 | 2.667 / 2.667 | Kept |
| Swap scalar nonce pairs with 64-bit loads and stores | 705.51 | 11,222,860 | 2.664 / 2.665 | Rejected |
| Schedule the NEON filter in two-round windows with 2 state sums at entry | 706.34 | 11,202,483 | 2.661 / 2.660 | Rejected |
| Schedule the NEON filter in two-round windows with 3 state sums at entry | 707.89 | 11,175,162 | 2.655 / 2.652 | Rejected |
| Schedule the NEON filter in two-round windows with 4 state sums at entry | 707.50 | 11,129,719 | 2.657 / 2.656 | Rejected |
| Schedule the NEON filter in single-round windows with 4 state sums at entry | 707.46 | 11,172,582 | 2.657 / 2.656 | Rejected |
| Schedule the NEON filter in one window for all filter rounds with 2 state sums at entry | 707.47 | 11,183,865 | 2.657 / 2.656 | Rejected |
| Schedule the NEON filter in one window for all filter rounds with 4 state sums at entry | 707.22 | 11,197,128 | 2.658 / 2.658 | Rejected |
| Advance the digest pointer with the last paired store | 707.66 | 11,177,850 | 2.655 / 2.654 | Rejected |
| Advance the digest pointer with the last paired store + Swap scalar nonce pairs with 64-bit loads and stores | 707.67 | 11,178,342 | 2.655 / 2.654 | Rejected |
| Use a pointer and end pointer for the digest buffer | 707.64 | 11,174,996 | 2.655 / 2.654 | Rejected |
| Use byte offsets for the digest-buffer cursor and end | 706.82 | 11,198,379 | 2.659 / 2.658 | Rejected |
| Use byte offsets for the digest-buffer cursor and end + Swap scalar nonce pairs with 64-bit loads and stores | 706.80 | 11,128,962 | 2.659 / 2.658 | Rejected |
| Use a pointer and end pointer for the digest buffer + Swap scalar nonce pairs with 64-bit loads and stores | 707.63 | 11,168,815 | 2.655 / 2.655 | Rejected |
| Advance scalar pairs by half a pair in the shared block | 710.76 | 11,133,780 | 2.644 / 2.643 | Rejected |
| Advance scalar pairs by a quarter of a pair in the shared block | 708.84 | 11,155,868 | 2.652 / 2.650 | Rejected |
| Delay scalar pairs by a quarter of a pair in the shared block | 708.93 | 11,155,600 | 2.651 / 2.650 | Rejected |
| Delay scalar pairs by half a pair in the shared block | 710.05 | 11,163,051 | 2.647 / 2.651 | Rejected |
| Advance scalar pairs by half a pair in the first-hash inline block | 707.83 | 11,181,311 | 2.655 / 2.654 | Rejected |
| Delay scalar pairs by half a pair in the first-hash inline block | 708.71 | 11,162,850 | 2.652 / 2.651 | Rejected |
| Advance scalar pairs by half a pair in the first-to-second hash transition | 709.48 | 11,147,026 | 2.649 / 2.648 | Rejected |
| Delay scalar pairs by half a pair in the first-to-second hash transition | 708.88 | 11,163,053 | 2.651 / 2.650 | Rejected |
| Advance scalar pairs by half a pair in the second-hash inline block | 708.61 | 11,111,151 | 2.652 / 2.652 | Rejected |
| Delay scalar pairs by half a pair in the second-hash inline block | 708.21 | 11,168,245 | 2.654 / 2.653 | Rejected |
| Advance scalar pairs by half a pair in the final filter | 707.08 | 11,188,122 | 2.658 / 2.657 | Rejected |
| Delay scalar pairs by half a pair in the final filter | 707.87 | 11,180,967 | 2.655 / 2.654 | Rejected |
| List-schedule first-hash NEON code from round 32 in 2-round windows | 707.85 | 11,180,611 | 2.655 / 2.655 | Rejected |
| List-schedule first-hash NEON code from round 33 in 2-round windows | 706.42 | 11,193,019 | 2.661 / 2.659 | Rejected |
| List-schedule first-hash NEON code from round 40 in 2-round windows | 709.81 | 11,161,049 | 2.648 / 2.651 | Rejected |
| List-schedule first-hash NEON code from round 41 in 2-round windows | 709.44 | 11,155,563 | 2.649 / 2.648 | Rejected |
| List-schedule first-hash NEON code from round 32 in 3-round windows | 707.82 | 11,174,780 | 2.655 / 2.655 | Rejected |
| List-schedule first-hash NEON code from round 32 in single-round windows | 706.23 | 11,203,199 | 2.661 / 2.660 | Rejected |
| Allocate the split scalar hash’s Majority carry directly | 706.83 | 11,188,857 | 2.659 / 2.658 | Rejected |
| Load four NEON feedforward constants before adding them | 708.59 | 11,110,817 | 2.653 / 2.652 | Rejected |
| *Defer digest words 0 and 1 until after words 2–7* | 704.62 | 11,198,118 | 2.667 / 2.667 | Rejected after confirmation |
| Alternate independent σ0 and σ1 instructions using spare message registers from round 58 (existing schedule) | 705.59 | 11,209,941 | 2.664 / 2.663 | Rejected |
| Start both rotations before their XORs using spare message registers from round 58 (existing schedule) | 708.39 | 11,170,585 | 2.653 / 2.652 | Rejected |
| Group σ0 and σ1 instructions separately using spare message registers from round 58 (existing schedule) | 707.50 | 11,185,042 | 2.656 / 2.656 | Rejected |
| Alternate independent σ0 and σ1 instructions using spare message registers from round 59 (existing schedule) | 705.08 | 11,221,722 | 2.666 / 2.665 | Rejected |
| Alternate independent σ0 and σ1 instructions using spare message registers from round 60 (existing schedule) | 705.10 | 11,218,672 | 2.666 / 2.665 | Rejected |
| Alternate independent σ0 and σ1 instructions using spare message registers from round 58 (pairs starting at round 57) | 705.61 | 11,217,379 | 2.664 / 2.663 | Rejected, same binary as an earlier row |
| Alternate independent σ0 and σ1 instructions using spare message registers from round 59 (pairs starting at round 57) | 705.02 | 11,226,708 | 2.666 / 2.665 | Rejected, same binary as an earlier row |
| Alternate independent σ0 and σ1 instructions using spare message registers from round 58 (one window for all filter rounds) | 706.10 | 11,193,735 | 2.662 / 2.661 | Rejected |
| Alternate independent σ0 and σ1 instructions using spare message registers from round 58 (original per-round order) | 707.92 | 11,166,837 | 2.655 / 2.654 | Rejected |
| Carry paired constants for rounds 59 and 60 using spare message registers from round 58 (existing schedule) | 706.24 | 11,202,434 | 2.661 / 2.660 | Rejected |
| Carry paired constants for rounds 59 and 60 using spare message registers from round 59 (pairs starting at round 57) | 705.71 | 11,222,908 | 2.663 / 2.665 | Rejected |
| Carry paired constants for rounds 59 and 60 using spare message registers from round 59 (one window for all filter rounds) | 706.27 | 11,190,211 | 2.661 / 2.660 | Rejected |
| Defer digest words 0 and 1 until after words 2–7 + Alternate independent σ0 and σ1 instructions using spare message registers from round 59 (pairs starting at round 57) | 705.63 | 11,219,744 | 2.664 / 2.665 | Rejected |
| *Defer digest words 0 and 1 until after words 2–7 + Alternate independent σ0 and σ1 instructions using spare message registers from round 59 (existing schedule)* | 704.81 | 11,205,466 | 2.666 / 2.666 | Rejected after confirmation |
| *Defer digest words 0 and 1 until after words 2–7 + Alternate independent σ0 and σ1 instructions using spare message registers from round 60 (existing schedule)* | 704.84 | 11,214,133 | 2.666 / 2.666 | Rejected after confirmation |
| Schedule digest feedforward and second-hash setup with 0 compression instructions and a 5-instruction ready window | 705.40 | 11,226,532 | 2.664 / 2.666 | Rejected |
| Schedule digest feedforward and second-hash setup with 8 compression instructions and a 5-instruction ready window | 706.99 | 11,200,107 | 2.658 / 2.660 | Rejected |
| Schedule digest feedforward and second-hash setup with 18 compression instructions and a 5-instruction ready window | 708.53 | 11,164,757 | 2.653 / 2.652 | Rejected |
| Schedule digest feedforward and second-hash setup with 32 compression instructions and a 5-instruction ready window | 705.62 | 11,212,388 | 2.664 / 2.663 | Rejected |
| Schedule digest feedforward and second-hash setup with 0 compression instructions and a 10-instruction ready window | 705.12 | 11,224,412 | 2.665 / 2.665 | Rejected, same binary as an earlier row |
| Schedule digest feedforward and second-hash setup with 8 compression instructions and a 10-instruction ready window | 706.40 | 11,195,848 | 2.661 / 2.660 | Rejected, same binary as an earlier row |
| Schedule digest feedforward and second-hash setup with 18 compression instructions and a 10-instruction ready window | 709.26 | 11,163,416 | 2.650 / 2.652 | Rejected, same binary as an earlier row |
| Schedule digest feedforward and second-hash setup with 32 compression instructions and a 10-instruction ready window | 705.64 | 11,216,813 | 2.663 / 2.663 | Rejected, same binary as an earlier row |
| Schedule digest feedforward and second-hash setup with 64 compression instructions and a 10-instruction ready window | 706.40 | 11,200,442 | 2.661 / 2.660 | Rejected |
| Schedule digest feedforward and second-hash setup with 18 compression instructions and a 16-instruction ready window | 708.53 | 11,142,363 | 2.653 / 2.652 | Rejected, same binary as an earlier row |
| Schedule digest feedforward and second-hash setup with 32 compression instructions and a 16-instruction ready window | 705.90 | 11,214,789 | 2.663 / 2.663 | Rejected, same binary as an earlier row |
| Schedule first-hash setup with 0 compression instructions and a 5-instruction ready window | 705.11 | 11,177,001 | 2.666 / 2.665 | Rejected |
| Schedule first-hash setup with 8 compression instructions and a 5-instruction ready window | 707.00 | 11,193,792 | 2.658 / 2.658 | Rejected |
| Schedule first-hash setup with 20 compression instructions and a 5-instruction ready window | 707.16 | 11,187,681 | 2.658 / 2.657 | Rejected |
| Schedule first-hash setup with 0 compression instructions and a 10-instruction ready window | 706.03 | 11,224,400 | 2.662 / 2.665 | Rejected, same binary as an earlier row |
| Schedule first-hash setup with 8 compression instructions and a 10-instruction ready window | 706.84 | 11,154,240 | 2.659 / 2.658 | Rejected, same binary as an earlier row |
| Schedule first-hash setup with 20 compression instructions and a 10-instruction ready window | 707.16 | 11,145,054 | 2.658 / 2.657 | Rejected, same binary as an earlier row |
| Defer digest words 0 and 1 until after words 2–7 + Schedule digest feedforward and second-hash setup with 8 compression instructions and a 5-instruction ready window | 706.94 | 11,162,777 | 2.659 / 2.658 | Rejected |
| Defer digest words 0 and 1 until after words 2–7 + Schedule digest feedforward and second-hash setup with 18 compression instructions and a 10-instruction ready window | 708.57 | 11,130,705 | 2.653 / 2.651 | Rejected |

The reference measured 704.61 cycles/hash and 11,225,961 H/s. Deferring digest words 0 and 1 gave the closest one-thread result at 704.62 cycles/hash, with 11,198,118 H/s on four cores. The post-indexed digest cursor retired about 0.5 fewer instructions per hash and increased cycle cost to 707.66 cycles/hash. No candidate improved both confirmed measurements. The deployed kernel remains 46,968 bytes.

The `rpi4-4gb` package reproduced the tested assembly and library, passed all 48 Python harness tests and the native suite, and passed systemd unit verification in a staged installation. After timing, `lottery-miner.service` was active with a connected and authorized pool and 10,937,353 H/s on four workers at 62.4 seconds of uptime.

## 2026-12-10 fourteenth round

The Pi 4 reported 3,938,004 kB of usable RAM. Step A was already on `test-harness` through `6ff2f55`. The 4 GB package rebuilt to the same library as the 13-way reference on the Pi. Earlier wider-kernel measurements showed instruction-cache pressure, so the sweep retained eight NEON lanes and five scalar lanes.

GCC 14.2.0 built 62 timed candidates. Each passed `test_sha256d` for scalar, NEON and hybrid. The Pi 4 skipped the SHA2-extension test. Eight initial first-hash prototypes failed the hybrid test because their pre-added values overlapped the saved digest constants. The corrected builds passed before timing.

The sweeps checked for running benchmarks and agy jobs, held the shared benchmark lock and stopped the miner during timing. The performance governor held 2.0 GHz, with one thread pinned to core 3 and four threads using all cores. `perf stat` measured cycles and retired instructions. Screening scanned 12 million nonces per run, with invalid samples retried at 24 or 48 million. Both confirmation sweeps used five interleaved 24-million-nonce trials per thread count. Samples outside 98–102% of the expected cycle budget, more than 2 MHz from nominal, or with active throttle flags were excluded. This excluded five four-thread screening or retry samples and one four-thread confirmation sample.

### Screening

| Candidate | Cycles/hash (1T) | H/s (4T) | IPC (1T / 4T) | Result |
| --- | ---: | ---: | ---: | --- |
| *Deployed 13-way reference (aceeeff / efa5bfe)* | 704.91 | 11,221,796 | 2.666 / 2.666 | Reference |
| Pre-add the fixed NEON state for first-hash round 4 | 710.03 | 11,144,068 | 2.647 / 2.646 | Rejected |
| Pre-add fixed NEON state for first-hash rounds 4–5 | 708.72 | 11,162,256 | 2.651 / 2.650 | Rejected |
| Pre-add first-hash round 4 and overwrite g with Choose | 707.43 | 11,163,797 | 2.656 / 2.656 | Rejected |
| Pre-add first-hash rounds 4–5 and overwrite g with Choose | 706.26 | 11,166,535 | 2.660 / 2.660 | Rejected |
| Pre-add first-hash rounds 4–5, overwrite g, update d first | 707.20 | 11,178,257 | 2.657 / 2.656 | Rejected |
| Pre-add fixed NEON state for second-hash round 1 | 706.96 | 11,195,710 | 2.658 / 2.658 | Rejected |
| Pre-add fixed NEON state for second-hash rounds 1–2 | 709.67 | 11,150,052 | 2.648 / 2.647 | Rejected |
| Pre-add second-hash round 1 and overwrite g with Choose | 710.77 | 11,131,378 | 2.644 / 2.643 | Rejected |
| Pre-add second-hash rounds 1–2 and overwrite g with Choose | 710.27 | 11,140,666 | 2.645 / 2.644 | Rejected |
| Pre-add second-hash rounds 1–2, overwrite g, update d first | 709.24 | 11,156,984 | 2.649 / 2.650 | Rejected |
| Pre-add two early NEON rounds in each hash | 713.64 | 11,085,847 | 2.633 / 2.634 | Rejected |
| Pre-add two early rounds per hash and overwrite g with Choose | 711.00 | 11,080,448 | 2.642 / 2.641 | Rejected |
| Pre-add two early rounds per hash, overwrite g, update d first | 710.49 | 11,135,060 | 2.644 / 2.643 | Rejected |
| Pre-add first-hash rounds 4–5 and pair constant loads | 708.37 | 11,125,221 | 2.653 / 2.652 | Rejected |
| Pre-add first-hash rounds 4–5, overwrite g, pair constant loads | 707.59 | 11,174,023 | 2.655 / 2.654 | Rejected |
| Pre-add second-hash rounds 1–2 and pair constant loads | 707.70 | 11,129,309 | 2.655 / 2.654 | Rejected |
| Pre-add second-hash rounds 1–2, overwrite g, pair constant loads | 707.27 | 11,151,541 | 2.656 / 2.656 | Rejected |
| Pre-add two early rounds per hash and pair constant loads | 710.77 | 11,132,458 | 2.643 / 2.642 | Rejected |
| Pre-add two early rounds per hash, overwrite g, pair constant loads | 710.57 | 11,136,443 | 2.643 / 2.642 | Rejected |
| Pre-add two early rounds per hash, overwrite g, pair loads, update d first | 709.98 | 11,146,603 | 2.645 / 2.647 | Rejected |
| Set a sticky match flag in the scalar filter with CSINC | 706.27 | 11,195,096 | 2.661 / 2.660 | Rejected |
| Set a sticky match flag in the NEON filter with CSINC | 706.24 | 11,158,636 | 2.661 / 2.661 | Rejected |
| Set a sticky match flag in both filters with CSINC | 708.26 | 11,150,074 | 2.653 / 2.652 | Rejected |
| Set a sticky match flag in both filters with CSINV | 708.26 | 11,148,139 | 2.653 / 2.652 | Rejected |
| Combine one scalar and one NEON top-word check with CCMP | 706.99 | 11,204,662 | 2.658 / 2.659 | Rejected |
| Combine one scalar and one NEON check, using CSINC for match updates | 707.25 | 11,188,885 | 2.656 / 2.656 | Rejected |
| Combine one scalar and one NEON check, using CSINV for match updates | 707.87 | 11,188,872 | 2.654 / 2.656 | Rejected |
| Pair first-hash scalar constants from even expanded rounds | 709.17 | 11,156,674 | 2.650 / 2.650 | Rejected |
| Move the digest buffer to stack offset 1376 | 705.46 | 11,226,166 | 2.664 / 2.666 | Rejected |
| Move the digest buffer to stack offset 1408 | 704.85 | 11,223,356 | 2.666 / 2.666 | Advanced to confirmation |
| Align the hybrid stack frame to 32 bytes | 704.85 | 11,183,753 | 2.666 / 2.666 | Rejected |
| Align the hybrid stack frame to 64 bytes | 705.10 | 11,228,329 | 2.666 / 2.666 | Advanced to confirmation |
| Place the stack frame 16 bytes into a 64-byte boundary | 704.84 | 11,197,635 | 2.667 / 2.666 | Rejected |
| Place the stack frame 32 bytes into a 64-byte boundary | 704.85 | 11,211,254 | 2.666 / 2.666 | Rejected |
| Place the stack frame 48 bytes into a 64-byte boundary | 704.84 | 11,201,466 | 2.667 / 2.665 | Rejected |
| Align the stack to 64 bytes and the digest buffer to 32 bytes | 705.38 | 11,226,800 | 2.664 / 2.666 | Rejected |
| Align the stack and digest buffer to 64 bytes | 704.83 | 11,225,892 | 2.667 / 2.666 | Advanced to confirmation |
| Align the stack to 64 bytes and pair constants from even rounds | 709.14 | 11,158,398 | 2.650 / 2.649 | Rejected |
| Align the stack and digest buffer, pair constants from even rounds | 709.16 | 11,154,238 | 2.650 / 2.649 | Rejected |
| Pre-add fixed NEON state for second-hash round 1, preserve surrounding scalar and NEON instruction positions | 708.28 | 11,167,187 | 2.653 / 2.652 | Rejected |
| Pre-add fixed NEON state for second-hash round 1, preserve positions and place new instructions in the following slot | 708.03 | 11,121,474 | 2.654 / 2.653 | Rejected |
| Pre-add first-hash round 4 and overwrite g with Choose, preserve surrounding scalar and NEON instruction positions | 707.38 | 11,174,753 | 2.657 / 2.655 | Rejected |
| Pre-add first-hash rounds 4–5, overwrite g, update d first, preserve surrounding scalar and NEON instruction positions | 707.73 | 11,081,351 | 2.655 / 2.654 | Rejected |
| Pre-add first-hash rounds 4–5, overwrite g, pair constant loads, preserve surrounding scalar and NEON instruction positions | 707.25 | 11,166,935 | 2.656 / 2.656 | Rejected |
| Pre-add second-hash rounds 1–2 and pair constant loads, preserve surrounding scalar and NEON instruction positions | 708.74 | 11,139,609 | 2.651 / 2.650 | Rejected |
| Pre-add two early rounds per hash, overwrite g, pair constant loads, preserve surrounding scalar and NEON instruction positions | 711.10 | 11,129,500 | 2.641 / 2.640 | Rejected |
| Pre-add two early rounds per hash, overwrite g, pair constant loads, preserve positions and place new instructions in the following slot | 708.18 | 11,172,234 | 2.652 / 2.651 | Rejected |
| Set a sticky match flag in both filters with CSINC, preserve surrounding scalar and NEON instruction positions | 705.90 | 11,191,298 | 2.662 / 2.661 | Rejected |
| Combine one scalar and one NEON check, using CSINC for match updates, preserve surrounding scalar and NEON instruction positions | 707.03 | 11,191,100 | 2.657 / 2.656 | Rejected |
| Combine one scalar and one NEON check, using CSINC for match updates, preserve positions and place new instructions in the following slot | 707.06 | 11,187,607 | 2.657 / 2.656 | Rejected |
| Pair first-hash scalar constants from even expanded rounds, preserve surrounding scalar and NEON instruction positions | 708.14 | 11,175,052 | 2.654 / 2.654 | Rejected |
| Keep first-hash W17 in its NEON message slot | 708.05 | 11,161,392 | 2.654 / 2.655 | Rejected |
| Keep first-hash W16 and W17 in the scalar message slots | 711.66 | 11,109,618 | 2.640 / 2.641 | Rejected |
| Keep first-hash W17 in the scalar message slot | 710.51 | 11,135,404 | 2.645 / 2.644 | Rejected |
| Keep scalar W16 and W17 only for the split first hash | 704.97 | 11,223,377 | 2.666 / 2.665 | Advanced to confirmation |
| Keep NEON W17 and scalar W16 and W17 | 709.95 | 11,130,038 | 2.646 / 2.645 | Rejected |
| Keep NEON W17 and keep scalar W16 and W17 only for the split hash | 707.91 | 11,118,934 | 2.655 / 2.654 | Rejected |
| Keep first-hash W17 in its NEON message slot, preserve surrounding scalar and NEON instruction positions | 705.65 | 11,117,205 | 2.663 / 2.662 | Rejected |
| Keep first-hash W16 and W17 in the scalar message slots, preserve surrounding scalar and NEON instruction positions | 705.40 | 11,153,346 | 2.664 / 2.665 | Rejected |
| Keep scalar W16 and W17 only for the split first hash, preserve surrounding scalar and NEON instruction positions | 704.85 | 11,210,379 | 2.666 / 2.666 | Rejected |
| Keep NEON W17 and scalar W16 and W17, preserve surrounding scalar and NEON instruction positions | 705.62 | 11,215,058 | 2.663 / 2.662 | Rejected |
| Keep NEON W17 and keep scalar W16 and W17 only for the split hash, preserve surrounding scalar and NEON instruction positions | 705.61 | 11,166,895 | 2.663 / 2.663 | Rejected |

### Stack and digest buffer confirmation

| Candidate | Cycles/hash (1T) | H/s (4T) | IPC (1T / 4T) | Result |
| --- | ---: | ---: | ---: | --- |
| *Deployed 13-way reference (aceeeff / efa5bfe)* | 704.64 | 11,227,213 | 2.667 / 2.667 | Kept |
| Align the stack and digest buffer to 64 bytes | 704.65 | 11,219,791 | 2.667 / 2.666 | Rejected after confirmation |
| Align the hybrid stack frame to 64 bytes | 704.64 | 11,226,060 | 2.667 / 2.666 | Rejected after confirmation |
| Move the digest buffer to stack offset 1408 | 704.63 | 11,222,179 | 2.667 / 2.667 | Rejected after confirmation |

### Scalar message word confirmation

| Candidate | Cycles/hash (1T) | H/s (4T) | IPC (1T / 4T) | Result |
| --- | ---: | ---: | ---: | --- |
| *Deployed 13-way reference (aceeeff / efa5bfe)* | 704.61 | 11,213,677 | 2.667 / 2.667 | Reference |
| Keep scalar W16 and W17 only for the split first hash | 704.64 | 11,225,738 | 2.667 / 2.666 | Rejected after confirmation |

The deployed reference measured 704.64 cycles/hash and 11,227,213 H/s in the stack and digest buffer confirmation. Moving the digest buffer to offset 1408 saved 0.01 cycles/hash and cost 5,034 H/s. Retaining W16 and W17 for the split scalar hash gained 12,061 H/s and cost 0.03 cycles/hash in its separate confirmation, with four valid four-thread samples. No candidate improved both measurements.

The packaged generator reproduced the checked-in assembly byte for byte, and the rebuilt and staged libraries matched the library on the Pi. All 48 Python harness tests and the native tests passed. The staged systemd units passed `systemd-analyze verify`. After timing, `lottery-miner.service` was active with four workers, `pool_connected=true`, `pool_authorized=true` and a live hashrate.

## 2026-12-10 fifteenth round

The Pi 4 reported 3,938,004 kB of usable RAM. The Step A merge was already on `test-harness` through `6ff2f55`. The deployed 13-way reference (`efa5bfe` on `codex-wider`, `aceeeff` on `test-harness`) rebuilt byte for byte against the installed library. The sweep retained eight NEON lanes and five scalar lanes based on the earlier instruction-cache measurements.

GCC 14.2.0 built the 29 timed candidates. Each timed build passed `test_sha256d` for scalar, NEON and hybrid. The Pi skipped the SHA2-extension case. The initial paired index and vector-counter prototypes failed assembly because their stack offsets exceeded the signed immediate range. The measured builds used encodable offsets.

Each sweep checked for competing workloads, held the shared Pi benchmark lock and stopped the miner during timing. The performance governor held the nominal clock at 2.0 GHz. One-thread scans ran on core 3 and four-thread scans used all four cores. `perf stat` measured cycles and retired instructions. Samples outside 98–102% of the nominal cycle budget, more than 2 MHz from 2.0 GHz or with current throttle flags were discarded. Screening used 12 million nonces and retried missing measurements at 24 or 48 million. Confirmation rows use medians from five interleaved 24-million-nonce trials per thread count. The scalar rotation repeat used three interleaved 36-million-nonce trials. Two four-thread samples for the shared-block scalar rotation variant were excluded from the first confirmation.

### Screening

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way reference | 704.88 | 11,223,506 | 2.666 / 2.666 | Reference |
| Pair NEON second-hash constants for rounds 4–5 | 708.90 | 11,159,725 | 2.651 / 2.650 | Rejected |
| Pair NEON second-hash constants for rounds 6–7 | 709.81 | 11,127,795 | 2.648 / 2.647 | Rejected |
| Pair NEON second-hash constants for rounds 4–7 | 707.31 | 11,188,227 | 2.657 / 2.657 | Rejected |
| Reverse the scalar nonce before updating its counter | 708.20 | 11,136,686 | 2.654 / 2.653 | Rejected |
| Accumulate the macro-batch minimum top word | 707.16 | 11,179,699 | 2.657 / 2.656 | Rejected |
| Reverse the order of the first two scalar message rotations | 704.84 | 11,224,096 | 2.667 / 2.666 | Rejected |
| Reverse the order of the first two scalar compression rotations | 704.84 | 11,225,641 | 2.666 / 2.666 | Advanced to confirmation |
| Reverse the first two scalar rotations in message expansion and compression | 704.84 | 11,226,295 | 2.667 / 2.666 | Advanced to confirmation |
| Reverse the first two scalar rotations only in the shared block | 704.83 | 11,216,275 | 2.667 / 2.665 | Advanced to confirmation |
| Pair vector nonce swaps and load the vector step separately | 708.97 | 11,162,548 | 2.651 / 2.650 | Rejected |
| Load the macro-batch limit and index together | 708.06 | 11,178,964 | 2.654 / 2.653 | Rejected |
| Place both scalar nonce pairs in one paired load and store | 704.91 | 11,224,148 | 2.666 / 2.666 | Rejected |
| Place both vector counters next to each other and retain the paired step load | 704.86 | 11,228,616 | 2.666 / 2.666 | Advanced to confirmation |
| Load the phase and digest index together at phase dispatch | 705.37 | 11,225,094 | 2.665 / 2.666 | Rejected |
| Reduce the NEON top word with two pairwise minima | 708.84 | 11,157,193 | 2.652 / 2.650 | Rejected |
| Reduce the NEON top word by comparing halves first | 707.71 | 11,181,009 | 2.656 / 2.655 | Rejected |
| Accumulate the macro-batch minimum top word + Branch around the minimum store for the NEON result | 709.47 | 11,153,382 | 2.648 / 2.647 | Rejected |
| Accumulate the macro-batch minimum top word + Reduce the NEON top word with two pairwise minima | 710.03 | 11,121,331 | 2.647 / 2.646 | Rejected |
| Pair NEON second-hash constants for rounds 4–7 + Load the macro-batch limit and index together | 709.56 | 11,155,282 | 2.648 / 2.649 | Rejected |
| Place both vector counters next to each other and retain the paired step load + Load the macro-batch limit and index together | 708.36 | 11,179,759 | 2.653 / 2.653 | Rejected |
| Accumulate the macro-batch minimum top word + Load the macro-batch limit and index together | 707.75 | 11,173,862 | 2.655 / 2.654 | Rejected |

### Confirmation

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way reference | 704.66 | 11,222,087 | 2.667 / 2.666 | Kept |
| Reverse the first two scalar rotations only in the shared block | 704.63 | 11,222,967 | 2.667 / 2.667 | Rejected after confirmation |
| Place both vector counters next to each other and retain the paired step load | 704.66 | 11,212,838 | 2.667 / 2.666 | Rejected after confirmation |
| Reverse the first two scalar rotations in message expansion and compression | 704.77 | 11,190,662 | 2.667 / 2.666 | Rejected after confirmation |
| Reverse the order of the first two scalar compression rotations | 704.65 | 11,224,825 | 2.667 / 2.667 | Rejected after confirmation |

### Zero top-word screening

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way reference | 705.04 | 11,216,204 | 2.666 / 2.666 | Reference |
| Specialize a zero top word with separate scalar and NEON branches | 707.73 | 11,181,846 | 2.654 / 2.653 | Rejected |
| Specialize a zero top word with a combined scalar and NEON check | 706.94 | 11,185,362 | 2.657 / 2.656 | Rejected |
| Specialize a zero top word and retain filter instruction placement | 707.24 | 11,197,306 | 2.656 / 2.657 | Rejected |
| Specialize all zero top-word checks | 707.10 | 11,157,759 | 2.654 / 2.653 | Rejected |
| Specialize all zero top-word checks and retain filter instruction placement | 707.85 | 11,171,649 | 2.651 / 2.651 | Rejected |
| Specialize all zero top-word checks + Load the macro-batch limit and index together | 707.02 | 11,194,125 | 2.654 / 2.654 | Rejected |
| Specialize all zero top-word checks + Reverse the first two scalar rotations in message expansion and compression | 707.08 | 11,182,687 | 2.654 / 2.654 | Rejected |
| Specialize all zero top-word checks + Place both vector counters next to each other and retain the paired step load | 707.03 | 11,185,472 | 2.654 / 2.655 | Rejected |

### Scalar rotation repeat

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way reference | 704.61 | 11,216,673 | 2.667 / 2.667 | Kept |
| Reverse the first two scalar rotations only in the shared block | 704.62 | 11,216,518 | 2.667 / 2.667 | Rejected after confirmation |
| Reverse the order of the first two scalar compression rotations | 704.52 | 11,222,084 | 2.668 / 2.667 | Rejected after confirmation |

The reference measured 704.66 cycles/hash and 11,222,087 H/s in the five-trial confirmation. Swapping the first two scalar compression rotations led both medians in the 36-million-nonce repeat, at 704.52 cycles/hash and 11,222,084 H/s against 704.61 cycles/hash and 11,216,673 H/s. Across the confirmation and repeat it won four of eight paired trials at each thread count. The shared-block rotation variant lost both medians in the longer repeat. The zero top-word variants retired fewer instructions and all increased cycles per hash. The existing 13-way kernel remains the default on the Pi and on `test-harness`.

The package in `rpi4-4gb` reproduced the generated assembly and the benchmarked library. All 48 Python harness tests and the native suite passed, and systemd verified the staged install. The running service loaded the verified library. Its four workers reported 11,096,039 H/s at 72 seconds of uptime with `pool_connected=true` and `pool_authorized=true`.

## 2026-12-10 sixteenth round

The Pi 4 reported 3,938,004 kB of usable RAM. The Step A kernel was already on `test-harness` through `6ff2f55`. The deployed 13-way reference (`efa5bfe` on `codex-wider`, `aceeeff` on `test-harness`) rebuilt byte for byte against the installed library. Earlier wider-kernel tests showed instruction-cache pressure, so this round kept eight NEON lanes and five scalar lanes.

All 42 candidate libraries passed `test_sha256d` for scalar, NEON, and hybrid. The Pi 4 skipped the SHA2-extension case. GCC 14.2.0 built the candidates. Each sweep checked for benchmark processes and agy jobs, acquired the shared benchmark lock, and paused the miner during timing.

The performance governor held the Pi at 2.0 GHz. One thread ran on core 3 and four threads used all four cores. `perf stat` measured cycles and retired instructions. Samples outside 98–102% of the nominal core-cycle budget, more than 2 MHz from 2.0 GHz, or with active throttle flags were excluded. Screening used 12 million nonces per sample, with a 24-million-nonce retry for the missing candidate measurement. Confirmation used five interleaved 24-million-nonce trials per thread count. The final repeat used three interleaved 36-million-nonce trials per thread count.

### Paired constants

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way reference | 704.86 | 11,218,124 | 2.666 / 2.665 | Reference |
| Pair first-hash state constants for rounds 4–5 | 708.04 | 11,115,350 | 2.654 / 2.654 | Rejected |
| Pair first-hash padding constants for rounds 7–14 | 706.35 | 11,204,723 | 2.660 / 2.659 | Rejected |
| Pair first-hash state and padding constants | 708.23 | 11,160,822 | 2.653 / 2.651 | Rejected |
| Pair second-hash constants for rounds 25–28 | 707.01 | 11,165,482 | 2.658 / 2.657 | Rejected |
| Pair first-hash padding and second-hash sparse constants | 708.53 | 11,153,746 | 2.651 / 2.650 | Rejected |
| Pair expanded constants in shared NEON rounds, reuse the compression scratch register | 709.09 | 11,138,366 | 2.648 / 2.647 | Rejected |
| Pair expanded constants in inline first-hash NEON rounds, reuse the compression scratch register | 710.30 | 11,143,671 | 2.644 / 2.643 | Rejected |
| Pair expanded constants in inline second-hash NEON rounds, reuse the compression scratch register | 705.72 | 11,212,272 | 2.663 / 2.662 | Rejected |
| Pair expanded constants in all three NEON regions, reuse the compression scratch register | 712.05 | 11,106,872 | 2.634 / 2.634 | Rejected |
| Reuse the compression scratch register in shared rounds without pairing constants | 708.45 | 11,168,254 | 2.653 / 2.652 | Rejected |

### NEON rotation and XOR dependencies

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way reference | 704.90 | 11,204,330 | 2.666 / 2.666 | Reference |
| Pair expanded NEON constants in shared rounds with a two-register sigma, rotate first | 708.48 | 11,172,690 | 2.650 / 2.650 | Rejected |
| Pair expanded NEON constants in shared rounds with a two-register sigma, logical shift first | 710.22 | 11,140,967 | 2.644 / 2.643 | Rejected |
| Pair expanded NEON constants in inline first-hash rounds with a two-register sigma, rotate first | 712.29 | 11,108,553 | 2.636 / 2.636 | Rejected |
| Pair expanded NEON constants in inline first-hash rounds with a two-register sigma, logical shift first | 715.02 | 11,061,571 | 2.626 / 2.626 | Rejected |
| Pair expanded NEON constants in inline second-hash rounds with a two-register sigma, rotate first | 705.95 | 11,198,764 | 2.662 / 2.662 | Rejected |
| Pair expanded NEON constants in inline second-hash rounds with a two-register sigma, logical shift first | 705.79 | 11,159,116 | 2.662 / 2.662 | Rejected |
| Reassociate NEON compression Σ0 XORs | 724.02 | 10,930,285 | 2.596 / 2.595 | Rejected |
| Reassociate NEON compression Σ1 XORs | 713.33 | 11,087,944 | 2.635 / 2.634 | Rejected |
| Reassociate both NEON compression sigma XOR chains | 722.44 | 10,952,196 | 2.602 / 2.601 | Rejected |
| Reassociate NEON message-expansion sigma XORs | 712.15 | 11,109,684 | 2.639 / 2.637 | Rejected |

### Scalar compression rotations

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way reference | 704.87 | 11,217,869 | 2.666 / 2.666 | Reference |
| Rebase scalar Σ0 and Σ1 throughout the hybrid, standalone rotate last | 707.42 | 11,179,538 | 2.657 / 2.655 | Rejected |
| Rebase scalar Σ0 and Σ1 throughout the hybrid, standalone rotate between XORs | 705.07 | 11,218,257 | 2.666 / 2.664 | Rejected |
| Rebase scalar Σ0 and Σ1 throughout the hybrid, standalone rotate last with the second rotation as the base | 707.40 | 11,177,480 | 2.657 / 2.655 | Rejected |
| Rebase scalar Σ0 throughout the hybrid, standalone rotate last | 705.75 | 11,215,051 | 2.663 / 2.663 | Rejected |
| Rebase scalar Σ1 throughout the hybrid, standalone rotate last | 705.98 | 11,213,107 | 2.662 / 2.662 | Rejected |
| Rebase scalar Σ0 throughout the hybrid, standalone rotate between XORs | 704.87 | 11,228,009 | 2.666 / 2.666 | Advanced to confirmation |
| Rebase scalar Σ1 throughout the hybrid, standalone rotate between XORs | 705.46 | 11,211,894 | 2.664 / 2.663 | Rejected |
| Rebase scalar Σ0 and Σ1 in shared rounds, standalone rotate last | 704.84 | 11,174,322 | 2.667 / 2.666 | Rejected |
| Rebase scalar Σ0 and Σ1 outside shared rounds, standalone rotate last | 707.99 | 11,179,051 | 2.655 / 2.656 | Rejected |
| Rebase scalar Σ0 and Σ1 in shared rounds, standalone rotate between XORs | 704.88 | 11,223,889 | 2.666 / 2.666 | Advanced to confirmation |
| Rebase scalar Σ0 and Σ1 outside shared rounds, standalone rotate between XORs | 705.38 | 11,216,693 | 2.664 / 2.665 | Rejected |
| Rebase scalar Σ0 and Σ1 in shared rounds, standalone rotate last with the second rotation as the base | 704.86 | 11,224,177 | 2.666 / 2.666 | Advanced to confirmation |
| Rebase scalar Σ0 and Σ1 outside shared rounds, standalone rotate last with the second rotation as the base | 707.47 | 11,175,044 | 2.657 / 2.656 | Rejected |

### Scalar and NEON issue spacing

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way reference | 704.92 | 11,210,806 | 2.666 / 2.665 | Reference |
| Separate dependent scalar shifts in shared rounds | 711.22 | 11,126,063 | 2.643 / 2.642 | Rejected |
| Separate dependent scalar shifts outside shared rounds | 715.42 | 11,059,602 | 2.627 / 2.626 | Rejected |
| Separate dependent scalar shifts throughout the hybrid | 717.34 | 11,024,947 | 2.620 / 2.621 | Rejected |
| Separate dependent scalar instructions in shared rounds | 719.72 | 10,993,389 | 2.611 / 2.611 | Rejected |
| Separate dependent scalar instructions outside shared rounds | 739.07 | 10,663,218 | 2.543 / 2.542 | Rejected |
| Separate dependent scalar adds in shared rounds | 712.88 | 11,093,164 | 2.636 / 2.637 | Rejected |
| Separate dependent scalar adds outside shared rounds | 721.19 | 10,921,094 | 2.606 / 2.605 | Rejected |
| Separate adjacent scalar and NEON memory instructions or dependent scalar shifts in shared rounds | 711.52 | 11,126,363 | 2.641 / 2.642 | Rejected |
| Separate adjacent scalar and NEON memory instructions or dependent scalar shifts outside shared rounds | 715.52 | 11,055,880 | 2.627 / 2.626 | Rejected |

### Confirmation

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way reference | 704.65 | 11,223,265 | 2.667 / 2.667 | Kept |
| Rebase scalar Σ0 and Σ1 in shared rounds, standalone rotate last with the second rotation as the base | 704.65 | 11,218,046 | 2.667 / 2.667 | Rejected |
| Rebase scalar Σ0 throughout the hybrid, standalone rotate between XORs | 704.64 | 11,226,419 | 2.667 / 2.667 | Rejected |
| Rebase scalar Σ0 and Σ1 in shared rounds, standalone rotate between XORs | 704.61 | 11,221,582 | 2.667 / 2.667 | Rejected |

### Repeat

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way reference | 704.49 | 11,230,957 | 2.668 / 2.667 | Kept |
| Rebase scalar Σ0 and Σ1 in shared rounds, standalone rotate between XORs | 704.51 | 11,230,470 | 2.668 / 2.667 | Rejected |
| Rebase scalar Σ0 throughout the hybrid, standalone rotate between XORs | 704.51 | 11,230,664 | 2.668 / 2.667 | Rejected |

Five four-thread samples were excluded during screening and retry. The repeat excluded one four-thread sample for the shared-round variant that rebases both scalar sigma functions.

Pairing the expanded NEON constants in all three regions reduced retired instructions from about 1,879 to 1,876 per hash. Cycle cost rose from 704.86 to 712.05 cycles/hash and IPC fell from 2.666 to 2.634. Separating dependent scalar instructions with NEON instructions also increased cycles per hash in each tested region.

In confirmation, rebasing scalar Σ0 throughout the hybrid led both medians by 0.01 cycles/hash and 3,154 H/s. It won two of five paired one-thread trials and one of five paired four-thread trials. The two finalists both lost the medians in the longer repeat. The deployed 13-way kernel led that repeat at 704.49 cycles/hash and 11,230,957 H/s, with IPC of 2.668 on one thread and 2.667 on four. The kernel on `test-harness` and the Pi is `aceeeff`.

The `rpi4-4gb` package regenerated the checked-in assembly and rebuilt the benchmarked library byte for byte. The hybrid function measured 46,968 bytes. All 48 Python harness tests and the native suite passed, and systemd verified both staged units. After the sweep, the live miner loaded the verified library and reported `pool_connected=true`, `pool_authorized=true`, and 11,088,032 H/s on four workers at 74.5 seconds of uptime.

## 2026-12-10 seventeenth round

The 13-way kernel from `aceeeff` served as the reference. The rebuilt library matched the Pi's installed binary byte for byte. Step A had already been deployed through `6ff2f55` on `test-harness`. Linux reported 3,938,004 kB of usable RAM.

GCC 14.2.0 built the candidates. Each sweep checked for competing benchmark processes and agy jobs, held the shared benchmark lock, and paused the live miner during timing. The performance governor held 2.0 GHz. One-thread runs used core 3 and four-thread runs used all cores. `perf stat` measured PMU cycles and instructions. IPC divides retired instructions by cycles. Samples outside 98–102% of the expected core-cycle budget, more than 2 MHz from nominal, or with current throttle flags were excluded. Historical throttle flags were set before the sweep.

Each timed build passed `test_sha256d` for scalar, NEON, and hybrid. The Pi 4 skipped the SHA2-extension case. The initial conditional branch crossed interleaved NEON code and failed the hybrid test. Five initial prepared-table prototypes reserved four fewer vector slots than the generator used and failed the hybrid test. Two corrected builds with a misnamed packed-constant option failed generation and were rebuilt with the correct option.

Screening scanned 12 million nonces per invocation, with 24 million for the packed prepared-table combinations. Each screen includes its own reference. The first confirmation used five interleaved 24-million-nonce runs at each thread count. The repeat used five interleaved 36-million-nonce runs per thread count. The first confirmation used the same prepared-scalar binary shown in the prepared job table screen. Tables report medians for repeated runs.

### Top-word filters and fixed constant copies

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (aceeeff) | 704.86 | 11,221,780 | 2.666 / 2.665 | Reference |
| Saturating match flag in the scalar filter | 706.26 | 11,206,629 | 2.661 / 2.660 | Rejected |
| Saturating match flag in the NEON filter | 706.21 | 11,204,716 | 2.661 / 2.660 | Rejected |
| Saturating match flags in both filters | 708.69 | 11,151,097 | 2.651 / 2.652 | Rejected |
| Load the threshold first in both flag updates | 710.81 | 11,128,014 | 2.643 / 2.643 | Rejected |
| Combine scalar and NEON checks, scalar first | 707.30 | 11,186,459 | 2.656 / 2.655 | Rejected |
| Combine scalar and NEON checks, NEON first | 707.32 | 11,181,801 | 2.656 / 2.655 | Rejected |
| Compare the threshold in NEON and reduce the lane masks | 710.75 | 11,145,252 | 2.644 / 2.646 | Rejected |
| Copy fixed scalar round constants with paired NEON loads and stores | 704.88 | 11,181,631 | 2.666 / 2.666 | Rejected |
| Copy fixed scalar round constants with paired general-register loads and stores | 704.87 | 11,218,846 | 2.666 / 2.665 | Rejected |
| Saturating match flags in both filters + Copy fixed scalar round constants with paired NEON loads and stores | 708.49 | 11,167,832 | 2.652 / 2.652 | Rejected |
| Combine scalar and NEON checks, scalar first + Copy fixed scalar round constants with paired NEON loads and stores | 707.21 | 11,187,217 | 2.656 / 2.656 | Rejected |
| Compare the threshold in NEON and reduce the lane masks + Copy fixed scalar round constants with paired NEON loads and stores | 710.24 | 11,142,038 | 2.646 / 2.646 | Rejected |
| Pair the stores that initialize the vector nonce counters | 705.45 | 11,221,246 | 2.664 / 2.665 | Rejected |
| Pair the stores that initialize the vector nonce counters + Copy fixed scalar round constants with paired NEON loads and stores | 704.89 | 11,221,559 | 2.666 / 2.666 | Rejected |
| Branch around the scalar match store | — | — | — / — | Rejected by test_sha256d |
| Branch around the scalar match store + Copy fixed scalar round constants with paired NEON loads and stores | — | — | — / — | Rejected by test_sha256d |

### Phase dispatch and scalar Choose

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (aceeeff) | 704.88 | 11,198,260 | 2.666 / 2.666 | Reference |
| Carry the phase condition across the shared block | 706.83 | 11,149,509 | 2.659 / 2.658 | Rejected |
| Carry the phase condition across the shared block + Saturating match flags in both filters | 708.77 | 11,162,569 | 2.651 / 2.650 | Rejected |
| Carry the phase condition across the shared block + Copy fixed scalar round constants with paired NEON loads and stores | 706.84 | 11,180,448 | 2.659 / 2.658 | Rejected |
| Carry the phase condition across the shared block + Combine scalar and NEON checks, scalar first + Copy fixed scalar round constants with paired NEON loads and stores | 709.93 | 11,135,757 | 2.646 / 2.645 | Rejected |
| Combine disjoint scalar Choose terms with XOR in shared rounds | 704.88 | 11,222,335 | 2.666 / 2.665 | Advanced to confirmation |
| Combine disjoint scalar Choose terms with XOR in inline compression | 705.20 | 11,228,004 | 2.665 / 2.665 | Rejected |
| Combine disjoint scalar Choose terms with XOR in the filter tail | 704.90 | 11,222,786 | 2.666 / 2.665 | Rejected |
| Combine disjoint scalar Choose terms with XOR throughout the hybrid | 705.16 | 11,228,450 | 2.665 / 2.666 | Rejected |
| Combine disjoint scalar Choose terms with ADD in shared rounds | 704.87 | 11,193,220 | 2.666 / 2.665 | Advanced to confirmation |
| Combine disjoint scalar Choose terms with ADD in inline compression | 704.87 | 11,220,040 | 2.666 / 2.665 | Advanced to confirmation |
| Combine disjoint scalar Choose terms with ADD in the filter tail | 705.50 | 11,223,579 | 2.664 / 2.665 | Rejected |
| Combine disjoint scalar Choose terms with ADD throughout the hybrid | 704.94 | 11,222,696 | 2.666 / 2.666 | Rejected |

### Prepared job tables

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (aceeeff) | 705.00 | 11,211,721 | 2.666 / 2.665 | Reference |
| Copy prepared scalar and vector job tables | 705.21 | 11,178,820 | 2.665 / 2.665 | Rejected |
| Address the prepared job tables directly | 705.15 | 11,218,730 | 2.665 / 2.666 | Rejected |
| Copy the prepared vector job table | 705.13 | 11,219,779 | 2.665 / 2.666 | Rejected |
| Copy the prepared scalar job table | 705.55 | 11,218,841 | 2.664 / 2.665 | Rejected |

### Prepared job tables with packed fixed constants

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (aceeeff) | 704.79 | 11,220,624 | 2.667 / 2.667 | Reference |
| Copy prepared scalar and vector job tables + Copy fixed scalar round constants with paired NEON loads and stores | 704.63 | — | 2.667 / — | Rejected |
| Address the prepared job tables directly + Copy fixed scalar round constants with paired NEON loads and stores | 704.66 | 11,224,832 | 2.667 / 2.666 | Advanced to confirmation |

Excluded samples outside the clock, throttle, or cycle-budget limits (1).

### Confirmation

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (aceeeff) | 704.62 | 11,225,972 | 2.667 / 2.667 | Reference |
| Copy prepared job-dependent scalar constants | 704.74 | 11,214,505 | 2.667 / 2.667 | Rejected |
| Combine disjoint scalar Choose terms with ADD in inline compression | 704.63 | 11,213,206 | 2.667 / 2.666 | Rejected |
| Combine disjoint scalar Choose terms with ADD in shared rounds | 704.64 | 11,229,934 | 2.667 / 2.667 | Rejected |
| Combine disjoint scalar Choose terms with XOR in shared rounds | 704.65 | 11,209,925 | 2.667 / 2.666 | Rejected |

Excluded samples outside the clock, throttle, or cycle-budget limits (2).

### Confirmation, sweep 2

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (aceeeff) | 704.53 | 11,228,799 | 2.667 / 2.667 | Reference |
| Combine disjoint scalar Choose terms with ADD in shared rounds | 704.67 | 11,222,824 | 2.667 / 2.667 | Rejected |
| Address the prepared job tables directly + Copy fixed scalar round constants with paired NEON loads and stores | 704.47 | 11,231,926 | 2.668 / 2.667 | Kept |

Excluded samples outside the clock, throttle, or cycle-budget limits (2).

### Four-thread retry

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (aceeeff) | — | 11,231,332 | — / 2.667 | Reference |
| Address the prepared job tables directly + Copy fixed scalar round constants with paired NEON loads and stores | — | 11,221,452 | — / 2.667 | Kept |
| Copy prepared scalar and vector job tables + Copy fixed scalar round constants with paired NEON loads and stores | — | 11,223,230 | — / 2.667 | Rejected |

The direct-table kernel prepares the scalar and broadcast NEON tables when the job's midstate is initialized. The 13-way kernel addresses those tables directly and copies fixed scalar constants in pairs. It reduced the hybrid symbol from 46,968 to 45,624 bytes.

The deployed reference measured 704.53 cycles/hash and 11,228,799 H/s in the 36-million-nonce repeat. The selected kernel measured 704.47 cycles/hash and 11,231,926 H/s at 2.668 / 2.667 IPC. It won four of five paired one-thread runs and three of four valid paired four-thread runs. The shared-round scalar Choose variant gained 3,962 H/s in the first confirmation, then lost both medians in the repeat.

The four-thread retry recovered the missing measurement for the copy-table candidate. Both prepared-table variants trailed the reference in wall-clock throughput during that retry. The selected kernel still used fewer four-thread PMU core-cycles per hash, at 704.60 against 704.65. Across the repeat and retry, four-thread medians were 11,231,420 H/s for the selected kernel and 11,230,787 H/s for the reference.

Commits `8675ad3` on `codex-wider` and `dafcb23` on `test-harness` carry the selected kernel. The `rpi4-4gb` package regenerated the assembly and job-table initializer and rebuilt the timed binary byte for byte. All 48 Python harness tests and the native suite passed, and systemd verified both staged service units. The restarted miner loaded that binary and reported `pool_connected=true`, `pool_authorized=true`, and 11,051,875 H/s on four workers at 48.4 seconds of uptime.

## 2026-12-10 eighteenth round

The 13-way kernel from `dafcb23` served as the reference. Step A had already been deployed through `6ff2f55` on `test-harness`. The Raspberry Pi 4 reported 3,938,004 kB of usable RAM, and the rebuilt reference library matched the installed binary byte for byte. Prior LotteryPi, cpuminer and agy wider-kernel results guided this round toward the existing lane split and the placement of shared rounds and table loads.

GCC 14.2.0 built the candidates. Each sweep checked for competing benchmarks and agy jobs, held the shared benchmark lock, and paused the miner during measurements. One-thread tests used core 3, four-thread tests used all cores, and the performance governor held 2.0 GHz. `perf stat` measured cycles and retired instructions. IPC is retired instructions divided by cycles. The sweeps excluded samples outside 98–102% of the nominal CPU cycle budget, more than 2 MHz from 2.0 GHz, or with current throttle flags. Historical throttle flags were already set.

All 34 timed configurations passed `test_sha256d` for the scalar, NEON and hybrid backends. The Pi 4 skipped the SHA2-extension case. Screening used 12 million nonces per run. The four-thread retry used 24 million nonces. Confirmation reports medians of three 24-million-nonce runs per thread count. The first repeat reports medians of five 36-million-nonce runs. The second repeat alternated the reference and the byte-32 variant across six 48-million-nonce trials.

### Rejected before timing

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Reserve a scalar register for the prepared-table pointer, including adjusted setup and padding variants (6) | — | — | — / — | Rejected by `test_sha256d` |
| Reserve a scalar register for the phase, digest index, or both (3) | — | — | — / — | Rejected by `test_sha256d` |
| Reserve a scalar register for the top-word filter, including combined phase control (3) | — | — | — / — | Rejected by `test_sha256d` |
| Initial paired nonce stores and initial paired-index arithmetic (2) | — | — | — / — | Rejected by the assembler |

The register-reservation variants conflicted with scalar message word W[10]. The assembler rejected stack offsets in the paired nonce stores and an immediate in the paired-index arithmetic.

### Scalar filter, code placement, table restores and scheduling

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.86 | 11,205,768 | 2.666 / 2.665 | Kept |
| Pre-add scalar d+h for rounds 57–60 | 705.33 | 11,168,435 | 2.665 / 2.664 | Rejected |
| Pre-add scalar d+h and add Choose earlier | 705.34 | 11,185,047 | 2.665 / 2.664 | Rejected |
| Pre-add scalar d+h and accumulate W+K, Choose and Sigma1 directly into d | 705.32 | — | 2.665 / — | Rejected |
| Start shared rounds at byte 0 of a cache line | 704.84 | 11,225,475 | 2.666 / 2.665 | Rejected |
| Start shared rounds at byte 16 of a cache line | 705.42 | 11,180,907 | 2.664 / 2.666 | Rejected |
| Start shared rounds at byte 32 of a cache line | 704.86 | 11,226,899 | 2.666 / 2.666 | Rejected |
| Start shared rounds at byte 56 of a cache line | 705.13 | 11,225,137 | 2.665 / 2.666 | Rejected |
| Start the hybrid pass 16 bytes into a cache line | 704.87 | 11,207,218 | 2.666 / 2.665 | Rejected |
| Start the hybrid pass 32 bytes into a cache line | 705.14 | 11,206,552 | 2.665 / 2.665 | Rejected |
| Restore both table bases with one pair load after offset calls | 707.54 | — | 2.656 / — | Rejected |
| Restore both table bases with one pair load after every call | 707.60 | 11,178,544 | 2.656 / 2.655 | Rejected |
| Restore both table bases with one pair load, vector base first | 707.98 | 11,171,086 | 2.654 / 2.654 | Rejected |
| Start the first vector-base adjustment earlier and restore both bases | 707.80 | 11,187,453 | 2.655 / 2.656 | Rejected |
| Pair the table-base restores and preserve their original instruction positions | 704.87 | 11,226,853 | 2.666 / 2.666 | Rejected |
| Store the macro-batch index and limit in paired 64-bit stack slots | 705.88 | 11,205,425 | 2.662 / 2.662 | Rejected |
| Load the paired index and limit before saving the scalar digest | 708.04 | 11,135,486 | 2.654 / 2.653 | Rejected |
| Favor earlier shared-round loads within a four-instruction window | 707.20 | 11,176,120 | 2.658 / 2.659 | Rejected |
| Favor earlier shared-round loads within an eight-instruction window | 708.30 | 11,168,348 | 2.653 / 2.652 | Rejected |
| Alternate shared-round pipe classes within a four-instruction window | 716.00 | 11,035,447 | 2.625 / 2.624 | Rejected |
| Alternate shared-round pipe classes within an eight-instruction window | 715.95 | 11,043,495 | 2.625 / 2.624 | Rejected |
| Favor shared-round dependencies on the critical path | 707.79 | 11,186,098 | 2.655 / 2.657 | Rejected |
| Favor ready shared-round instructions with more producer spacing | 721.26 | 10,960,641 | 2.606 / 2.605 | Rejected |
| Favor more producer spacing in a wider shared-round window | 719.34 | — | 2.613 / — | Rejected |

Excluded samples totaled 4.

### Biased vector table base

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.83 | 11,223,903 | 2.666 / 2.666 | Kept |
| Bias the vector table base and restore both bases after the second call | 709.88 | 11,139,055 | 2.647 / 2.646 | Rejected |
| Bias the vector table base and preserve the first and third call layouts | 706.10 | 11,148,583 | 2.662 / 2.661 | Rejected |
| Bias the vector table base and restore both bases after every call | 707.26 | — | 2.657 / — | Rejected |
| Bias the vector table base and restore the bases separately | 709.88 | 11,151,537 | 2.647 / 2.647 | Rejected |

Excluded samples totaled 1.

### Cache-line placement

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.83 | 11,208,371 | 2.666 / 2.666 | Kept |
| Start shared rounds at byte 8 of a cache line | 704.84 | 10,894,716 | 2.666 / 2.599 | Rejected |
| Start shared rounds at byte 24 of a cache line | 705.55 | 11,224,647 | 2.664 / 2.666 | Rejected |
| Start shared rounds at byte 40 of a cache line | 704.83 | 11,225,763 | 2.666 / 2.666 | Rejected |
| Start shared rounds at byte 52 of a cache line | 704.86 | 11,225,492 | 2.666 / 2.666 | Rejected |
| Start shared rounds at byte 60 of a cache line | 704.85 | 11,230,491 | 2.666 / 2.666 | Rejected |
| Start shared rounds at byte 0 and align phase-1 entry to 16 bytes | 704.86 | 11,219,454 | 2.666 / 2.665 | Rejected |
| Start shared rounds at byte 32 and align phase-1 tail to 16 bytes | 704.85 | 11,207,307 | 2.666 / 2.666 | Rejected |

Excluded samples totaled 0.

### Four-thread retry

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | — | 11,228,413 | — / 2.667 | Kept |
| Pre-add scalar d+h and accumulate W+K, Choose and Sigma1 directly into d | — | 11,221,123 | — / 2.665 | Rejected |
| Restore both table bases with one pair load after offset calls | — | 11,189,289 | — / 2.656 | Rejected |
| Favor more producer spacing in a wider shared-round window | — | 11,004,337 | — / 2.614 | Rejected |
| Bias the vector table base and restore both bases after every call | — | 11,105,006 | — / 2.656 | Rejected |

Excluded samples totaled 0.

### Confirmation

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.56 | 11,223,382 | 2.667 / 2.665 | Kept |
| Start shared rounds at byte 0 of a cache line | 704.57 | 11,231,823 | 2.667 / 2.667 | Rejected |
| Start shared rounds at byte 32 of a cache line | 704.58 | 11,232,196 | 2.667 / 2.667 | Rejected |
| Start shared rounds at byte 40 of a cache line | 704.57 | 11,231,481 | 2.667 / 2.667 | Rejected |
| Start shared rounds at byte 60 of a cache line | 704.86 | 11,231,261 | 2.666 / 2.667 | Rejected |
| Pair the table-base restores and preserve their original instruction positions | 704.56 | 11,226,111 | 2.667 / 2.666 | Rejected |

Excluded samples totaled 0.

### 36-million-nonce repeat

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.49 | 11,229,748 | 2.668 / 2.667 | Kept |
| Start shared rounds at byte 0 of a cache line | 704.63 | 11,229,601 | 2.667 / 2.667 | Rejected |
| Start shared rounds at byte 32 of a cache line | 704.48 | 11,230,167 | 2.668 / 2.667 | Rejected |

Excluded samples totaled 0.

### 48-million-nonce paired repeat

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.43 | 11,227,519 | 2.668 / 2.667 | Kept |
| Start shared rounds at byte 32 of a cache line | 704.44 | 11,225,015 | 2.668 / 2.667 | Rejected |

Excluded samples totaled 2.

Pairing the table-base restores raised one-thread cost from 704.86 to 707.54 cycles/hash in screening. Preserving the surrounding instruction positions with padding brought it back to 704.87. The shared-round scheduling variants all increased cycle cost. The two pipe-class windows generated identical libraries.

The byte-32 layout shortened the hybrid symbol by 16 bytes. It led the 36-million-nonce medians by 0.007 cycles/hash and 419 H/s, with gains in two of five paired one-thread trials and three of five paired four-thread trials. In the 48-million-nonce repeat, the deployed kernel measured 704.434 cycles/hash and 11,227,519 H/s. The byte-32 layout measured 704.441 cycles/hash and 11,225,015 H/s. It won three of six paired one-thread trials and two of four paired four-thread trials with valid samples. The deployed kernel won both medians in the final repeat and was selected for the Pi and test-harness.

The rpi4-4gb package regenerated the assembly and prepared-table initializer and reproduced the installed library byte for byte. All 48 Python harness tests and the applicable native tests passed, and systemd verified both staged units. After testing, lottery-miner.service loaded the verified library. The status.json file reported pool_connected=true, pool_authorized=true, and 11,091,583 H/s on four workers at 77.5 seconds of uptime.

## 2026-12-10 nineteenth round

Step A had already landed in `6ff2f55` on `test-harness`. The Pi 4 reported 3,938,004 kB of usable RAM. The deployed 13-way library from `dafcb23` matched the rebuild byte for byte. The earlier LotteryPi benchmarks, the cpuminer comparison, and the agy wider-kernel measurements informed the choice to retain the 8 NEON plus 5 scalar lane split.

GCC 14.2.0 built the candidates. The sweeps checked for benchmark processes and agy jobs, took the shared benchmark lock, and paused the live service. The performance governor held the A72 at 2.0 GHz. One-thread runs used core 3 and four-thread runs used all cores. `perf stat` measured core cycles and retired instructions. IPC divides instructions by cycles. Samples outside 98–102% of the nominal cycle budget, more than 2 MHz from 2.0 GHz, or showing current throttle flags were excluded. Historical throttle flags were already set.

All 32 timed candidates passed `test_sha256d` for the scalar, NEON, and hybrid backends. The Pi 4 skipped the ARM SHA2 extension case. Screening used 12 million nonces per run. Retries used 24 or 48 million nonces. The finalist and reference ran in three interleaved 36-million-nonce trials, followed by five interleaved 48-million-nonce trials.

### Initial table prototypes

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Inline, all-direct, compact and padded table prototypes (4) | — | — | — / — | Rejected during generation |
| Shared table prefix prototypes (2) | — | — | — / — | Rejected by `test_sha256d` |
| Revised inline table prototype | — | — | — / — | Rejected by `test_sha256d` |
| Revised compact frame prototype | — | — | — / — | Rejected during generation |

The first shared-table builds omitted scalar round constants still read by the inline first hash. An intermediate inline build also redirected initialization stores into the read-only table. The timed builds retained the shared stack constants where needed and redirected only the intended scalar loads.

### Paired NEON constant loads

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.82 | 11,148,386 | 2.667 / 2.657 | Reference |
| Pair early first-hash NEON constants from rounds 4, 7, 9, 11 and 13 | 708.56 | 11,139,160 | 2.651 / 2.652 | Rejected |
| Pair early first-hash NEON constants from rounds 5, 8, 10 and 12 | 707.53 | 11,189,724 | 2.655 / 2.656 | Rejected |
| Pair first-hash constants from rounds 4, 7, 9, 11, 13 and 16 | 707.72 | — | 2.654 / — | Rejected |
| Pair second-hash digest constants from rounds 1, 4 and 6 | 708.53 | 11,169,579 | 2.652 / 2.651 | Rejected |
| Pair second-hash digest constants from rounds 2 and 5 | 707.25 | 11,192,252 | 2.657 / 2.656 | Rejected |
| Pair second-hash expansion constants from rounds 25 and 27 in q22 | 706.96 | 11,196,679 | 2.658 / 2.657 | Rejected |
| Pair second-hash expansion constants from rounds 26 and 28 in q22 | 707.37 | 11,189,694 | 2.656 / 2.657 | Rejected |
| Pair second-hash expansion constants from rounds 25 and 27 in q23 | 707.20 | 11,190,635 | 2.657 / 2.657 | Rejected |
| Pair early constants in both hashes | 711.38 | 11,121,974 | 2.640 / 2.639 | Rejected |
| Pair early constants in both hashes with alternate starting rounds | 709.28 | — | 2.648 / — | Rejected |
| Pair second-hash digest and expansion constants | 708.41 | 11,121,419 | 2.652 / 2.651 | Rejected |
| Pair early and expansion constants in both hashes | 713.45 | 11,070,280 | 2.632 / 2.631 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (2).

### Cortex-A72 instruction grouping

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.91 | 11,226,640 | 2.666 / 2.666 | Reference |
| Dispatch limits in the shared block (weight 1) | 718.16 | 11,013,926 | 2.617 / 2.616 | Rejected |
| Dispatch limits in the shared block (weight 2) | 718.10 | — | 2.617 / — | Rejected |
| Issue limits in the shared block (weight 1) | 717.65 | 10,998,288 | 2.619 / 2.618 | Rejected |
| Issue limits in the shared block (weight 2) | 717.43 | 11,023,208 | 2.620 / 2.618 | Rejected |
| Load and store issue limits in the shared block (weight 2) | 715.16 | 11,065,437 | 2.628 / 2.627 | Rejected |
| Vector shift limits in the shared block (weight 2) | 718.15 | 10,994,968 | 2.617 / 2.608 | Rejected |
| Dispatch limits in the first inline block (weight 1) | 726.28 | 10,901,348 | 2.588 / 2.588 | Rejected |
| Issue limits in the first inline block (weight 1) | 726.62 | 10,848,017 | 2.587 / 2.576 | Rejected |
| Dispatch limits in the second inline block (weight 1) | 715.31 | 11,016,537 | 2.627 / 2.627 | Rejected |
| Issue limits in the second inline block (weight 1) | 715.94 | 11,053,123 | 2.625 / 2.624 | Rejected |
| Dispatch limits in the shared and inline blocks (weight 1) | 746.20 | 10,561,397 | 2.519 / 2.518 | Rejected |
| Issue limits in the shared and inline blocks (weight 1) | 748.06 | — | 2.512 / — | Rejected |
| Dispatch limits in the filter tail (weight 1) | 706.73 | 11,186,911 | 2.659 / 2.659 | Rejected |
| Issue limits in the filter tail (weight 1) | 708.55 | — | 2.652 / — | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (4).

### Read-only scalar constant tables

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.86 | 11,224,403 | 2.666 / 2.666 | Reference |
| Load shared-round scalar constants from the vector table prefix | 706.27 | 11,208,849 | 2.662 / 2.662 | Rejected |
| Load all fixed scalar constants directly | 705.98 | 11,211,581 | 2.663 / 2.662 | Rejected |
| Load all fixed scalar constants directly and add padding after the second shared call | 706.67 | 11,206,517 | 2.660 / 2.662 | Rejected |
| Align the shared vector tables to 64 bytes and load the scalar prefix directly | 706.00 | 11,186,208 | 2.663 / 2.662 | Rejected |

### Corrected inline table loads

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 705.07 | 11,219,576 | 2.666 / 2.665 | Reference |
| Load inline scalar constants directly from the read-only table | 705.10 | 11,206,026 | 2.665 / 2.657 | Kept |

### Compacted stack frame

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.99 | 11,200,411 | 2.666 / 2.665 | Reference |
| Load all fixed scalar constants directly and shrink the stack frame | 705.93 | 11,145,903 | 2.663 / 2.662 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (1).

### Four-thread retry

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | — | 11,230,396 | — / 2.666 | Reference |
| Dispatch limits in the shared block (weight 2) | — | 11,015,788 | — / 2.617 | Rejected |
| Issue limits in the shared and inline blocks (weight 1) | — | 10,577,872 | — / 2.512 | Rejected |
| Issue limits in the filter tail (weight 1) | — | 11,125,362 | — / 2.651 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (2).

### Four-thread retry for corrected table builds

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Pair first-hash constants from rounds 4, 7, 9, 11, 13 and 16 | — | 11,174,815 | — / 2.654 | Rejected |
| Pair early constants in both hashes with alternate starting rounds | — | 11,159,604 | — / 2.649 | Rejected |
| Deployed 13-way kernel (`dafcb23`) | — | 11,230,575 | — / 2.667 | Reference |

Samples excluded by the clock, throttle, or cycle budget checks (2).

### 36-million-nonce paired trials

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.67 | 11,219,214 | 2.667 / 2.667 | Reference |
| Load inline scalar constants directly from the read-only table | 704.47 | 11,227,937 | 2.668 / 2.667 | Kept |

### 48-million-nonce paired confirmation

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel (`dafcb23`) | 704.48 | 11,207,865 | 2.668 / 2.667 | Reference |
| Load inline scalar constants directly from the read-only table | 704.41 | 11,232,724 | 2.668 / 2.667 | Kept |

Samples excluded by the clock, throttle, or cycle budget checks (1).

The best additional NEON pairing measured 706.96 cycles/hash against 704.82 for its reference. Grouping instructions by the tested dispatch or issue limits increased cycles per hash in every region. The fastest build that moved all fixed scalar constants off the stack measured 705.93 cycles/hash. Keeping the shared block's 24 scalar constants on the stack and loading the inline constants directly reduced the entry copy from 256 to 96 bytes and the hybrid symbol from 45,624 to 45,560 bytes.

The inline-table kernel won both sets of interleaved medians. In the 48-million-nonce confirmation, it reduced one-thread cost from 704.477 to 704.414 cycles/hash and raised four-thread throughput from 11,207,865 to 11,232,724 H/s. The median four-thread PMU cost fell from 704.710 to 704.544 core-cycles per hash. The candidate won four of five paired one-thread trials and three of four paired four-thread trials with valid samples.

Commits `51c1cd0` on `codex-wider` and `335612e` on `test-harness` carry the selected kernel. The `rpi4-4gb` package regenerated the timed assembly and rebuilt the benchmarked library byte for byte. All 48 Python harness tests and the applicable native tests passed. Systemd verified the staged miner and LED units.

After restart, lottery-miner.service loaded the verified library. The status.json file reported pool_connected=true, pool_authorized=true, and 11,056,273 H/s on four workers at 36.2 seconds of uptime.

## 2026-12-10 twentieth round

The 13-way kernel from `51c1cd0` on `codex-wider` and `335612e` on `test-harness` served as the reference. The rebuilt library matched the live library byte for byte. Step A had already landed through `6ff2f55`. Linux reported 3,938,004 kB of usable RAM on the 4 GB Pi 4. The earlier LotteryPi, cpuminer and agy wider-kernel results informed the decision to retain the eight NEON plus five scalar lane split.

The sweeps checked for other benchmark processes and agy jobs, held the shared benchmark lock, and paused the miner during timing. GCC 14.2.0 built the candidates. The performance governor held the nominal clock at 2.0 GHz. One thread ran on core 3 and four threads used all cores. `perf stat` measured core cycles and retired instructions. IPC divides instructions by cycles. Samples outside 98–102% of the nominal cycle budget, more than 2 MHz from nominal, or with active throttle flags were excluded. Historical throttle flags were set before the sweep.

The mixed scheduler changed the relative progress weights for scalar and NEON instructions while preserving instruction order within each stream. The flag variants carried the second-hash top-word result across groups with conditional compares. The signed cursor variants encoded the current phase in the sign of the digest-buffer index or byte offset. The assembler rejected the initial four signed-cursor builds because the extended-register form of `ADD` accepts shifts through four bits. The timed builds used pre-scaled offsets or a sign-extending load followed by a shifted-register address calculation.

All 41 timed candidates passed `test_sha256d` for scalar, NEON and hybrid. The Pi 4 skipped the SHA2-extension case. Two scheduler variants that lowered the load weight in the shared block produced the reference binary and were omitted from timing. The first screen used 10 million nonces per sample, and the cursor screens used 16 million. Four-thread retries used 24 or 36 million nonces. Confirmation used three interleaved 36-million-nonce trials per thread count.

### Mixed instruction scheduling and top-word filters

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.95 | 11,221,883 | 2.666 / 2.665 | Kept |
| Sticky NZCV using HI, compact comparison layout | 707.19 | 11,190,763 | 2.655 / 2.655 | Rejected |
| Sticky NZCV using HI, compact comparison layout and early NEON result transfer | 707.20 | 11,173,294 | 2.655 / 2.656 | Rejected |
| Sticky NZCV using HI, compact comparison layout and target reuse | 707.14 | 11,126,555 | 2.655 / 2.654 | Rejected |
| Sticky NZCV using HI, early comparison layout | 707.11 | 11,190,129 | 2.658 / 2.657 | Rejected |
| Sticky NZCV using HI, early comparison layout and target reuse | 706.97 | 11,194,849 | 2.658 / 2.658 | Rejected |
| Sticky NZCV using HI, late comparison layout | 707.98 | 11,176,607 | 2.655 / 2.654 | Rejected |
| Sticky NZCV using LO, compact comparison layout | 707.13 | 11,190,006 | 2.656 / 2.654 | Rejected |
| Sticky NZCV using LO, compact comparison layout and early NEON result transfer | 707.17 | 11,160,976 | 2.655 / 2.654 | Rejected |
| Sticky NZCV using LO, compact comparison layout and target reuse | 707.14 | 11,180,630 | 2.655 / 2.654 | Rejected |
| Sticky NZCV using LO, late comparison layout | 707.95 | 11,171,559 | 2.655 / 2.654 | Rejected |
| Lower the scalar shift weight in the first-hash inline block | 707.43 | 11,184,608 | 2.657 / 2.656 | Rejected |
| Raise the scalar shift weight in the first-hash inline block | 707.66 | 11,180,922 | 2.656 / 2.655 | Rejected |
| Lower the NEON shift weight in the first-hash inline block | 708.10 | 11,172,556 | 2.654 / 2.653 | Rejected |
| Raise the NEON shift weight in the first-hash inline block | 708.10 | 11,173,401 | 2.654 / 2.653 | Rejected |
| Raise the NEON load weight in the shared block | 706.46 | 11,136,287 | 2.660 / 2.660 | Rejected |
| Raise the scalar load weight in the shared block | 709.15 | 11,151,631 | 2.650 / 2.650 | Rejected |
| Lower the scalar shift weight in the shared block | 705.43 | 11,217,819 | 2.664 / 2.663 | Rejected |
| Raise the scalar shift weight in the shared block | 707.71 | 11,174,110 | 2.656 / 2.655 | Rejected |
| Lower the NEON shift weight in the shared block | 710.53 | 11,146,208 | 2.645 / 2.647 | Rejected |
| Raise the NEON shift weight in the shared block | 707.81 | 11,182,413 | 2.655 / 2.654 | Rejected |
| Lower the scalar shift weight in the filter tail | 706.32 | 11,203,902 | 2.661 / 2.660 | Rejected |
| Raise the scalar shift weight in the filter tail | 705.73 | 11,213,679 | 2.663 / 2.662 | Rejected |
| Lower the NEON shift weight in the filter tail | 706.48 | 11,187,746 | 2.660 / 2.662 | Rejected |
| Raise the NEON shift weight in the filter tail | 707.32 | 11,154,766 | 2.657 / 2.656 | Rejected |
| Lower the scalar shift weight in the hash transition | 709.44 | 11,153,462 | 2.649 / 2.648 | Rejected |
| Raise the scalar shift weight in the hash transition | 706.26 | 11,205,217 | 2.661 / 2.660 | Rejected |
| Lower the NEON shift weight in the hash transition | 711.39 | 11,081,162 | 2.642 / 2.634 | Rejected |
| Raise the NEON shift weight in the hash transition | 707.02 | 11,184,321 | 2.658 / 2.657 | Rejected |

### Descending group counters and signed byte offsets

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.95 | 11,228,636 | 2.666 / 2.666 | Kept |
| Descending group counter | 708.01 | 11,168,442 | 2.654 / 2.654 | Rejected |
| Descending group counter with sticky NZCV | 707.30 | 11,174,785 | 2.654 / 2.653 | Rejected |
| Descending group counter with sticky NZCV and target reuse | 708.14 | 11,160,283 | 2.651 / 2.651 | Rejected |
| Signed byte offset, negative first phase, with sticky NZCV and target reuse | 707.29 | 11,167,279 | 2.654 / 2.654 | Rejected |
| Signed byte offset, positive first phase, with sticky NZCV and target reuse | 707.19 | 11,187,624 | 2.655 / 2.654 | Rejected |

### Signed group indices and remaining byte-offset variants

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.86 | 11,198,766 | 2.666 / 2.665 | Kept |
| Signed byte offset, negative first phase | 706.61 | 11,196,612 | 2.659 / 2.658 | Rejected |
| Signed byte offset, positive first phase | 707.91 | 11,178,316 | 2.654 / 2.655 | Rejected |
| Signed byte offset, negative first phase, with sticky NZCV | 707.80 | 11,146,394 | 2.652 / 2.653 | Rejected |
| Signed byte offset, positive first phase, with sticky NZCV | 707.34 | 11,171,105 | 2.654 / 2.653 | Rejected |
| Sign-extended group index, negative first phase | 706.16 | 11,205,717 | 2.661 / 2.660 | Rejected |
| Sign-extended group index, positive first phase | 706.16 | 11,173,015 | 2.661 / 2.660 | Rejected |
| Sign-extended group index, negative first phase, with sticky NZCV and target reuse | 707.65 | 10,951,821 | 2.653 / 2.615 | Rejected |
| Sign-extended group index, positive first phase, with sticky NZCV and target reuse | 707.25 | 11,190,599 | 2.654 / 2.654 | Rejected |

### 36-million-nonce confirmation

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.59 | 11,206,810 | 2.667 / 2.667 | Kept |
| Lower the scalar shift weight in the shared block | 705.17 | 11,196,131 | 2.665 / 2.665 | Rejected |

Five samples were excluded from the reported sweeps and retries, including one four-thread reference sample in confirmation. The deployed kernel won all three paired one-thread confirmation trials. It also led the four-thread median. Lowering the weight of shifted scalar instructions in the shared block gave the closest result. The deployed kernel remained the default on `test-harness` and on the Pi.

The `rpi4-4gb` package regenerated the assembly and prepared tables and rebuilt the deployed library byte for byte. All 48 Python harness tests and the applicable native tests passed. Systemd verified the staged miner and LED units. After timing, `lottery-miner.service` loaded the verified library. Its HTTP `status.json` reported `pool_connected=true`, `pool_authorized=true`, and 11,017,876 H/s on four workers at 35.2 seconds of uptime.

## 2026-12-10 twenty-first round

The deployed 13-way kernel from `51c1cd0` on `codex-wider` and `335612e` on `test-harness` served as the reference. Its rebuilt library matched the installed library byte for byte. Step A had already landed through `6ff2f55`. Linux reported 3,938,004 kB of usable RAM on the 4 GB Pi 4.

The shared 24-round scalar block loads a pair of constants into `w25` and `w28`. Once the odd round consumes its constant, the next message expansion can start in `w28`. The candidates moved one to three instructions of scalar σ0 or σ1 into that gap. Some also moved an addition into the prior round. Two other candidates used the dead scalar state register as a temporary for Choose when the initial sum was precomputed.

All 22 timed candidates passed `test_sha256d` for scalar, NEON, and hybrid. The Pi 4 skipped the ARM SHA2-extension case. Eleven initial prototypes retained assembly placeholders, and two overwrote the partial σ1 result with the next constant pair. The corrected builds passed before timing.

GCC 14.2.0 built the candidates. The sweeps waited for the benchmark lock and checked for competing jobs before pausing the miner. One thread ran on core 3 and four threads used all cores, with the performance governor at 2.0 GHz. The screen scanned 12 million nonces per sample and the four-thread retry scanned 24 million. PMU cycles and instructions supplied cycles per hash and IPC. Samples outside 98–102% of the nominal cycle budget, more than 2 MHz from 2.0 GHz, or showing active throttling were excluded.

### Scalar message schedule and Choose

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.98 | 11,222,411 | 2.666 / 2.666 | Kept |
| Move 1 step of scalar Ïƒ0 into the prior round, 1 instruction from the end | 705.20 | 11,192,759 | 2.665 / 2.665 | Rejected |
| Move 1 step of scalar Ïƒ0 into the prior round, 6 instructions from the end | 705.20 | 11,222,240 | 2.665 / 2.666 | Rejected |
| Move 1 step of scalar Ïƒ0 into the prior round, 13 instructions from the end | 704.90 | 11,140,939 | 2.666 / 2.665 | Rejected |
| Move 2 steps of scalar Ïƒ0 into the prior round, 6 instructions from the end | 705.18 | â€” | 2.665 / â€” | Rejected |
| Move 2 steps of scalar Ïƒ0 into the prior round, 13 instructions from the end | 704.93 | 11,226,519 | 2.666 / 2.664 | Rejected |
| Move 1 step of scalar Ïƒ1 into the prior round, 6 instructions from the end | 704.92 | 11,226,405 | 2.666 / 2.665 | Rejected |
| Move 1 step of scalar Ïƒ1 into the prior round, 13 instructions from the end | 705.14 | 11,134,100 | 2.665 / 2.665 | Rejected |
| Use the dead scalar state register for Choose, add Choose first | 705.84 | 11,112,136 | 2.663 / 2.661 | Rejected |
| Use the dead scalar state register for Choose, add Î£1 first | 705.93 | 11,211,958 | 2.662 / 2.662 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (1).

### Full Ïƒ calculations and partial sums

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.86 | 11,226,106 | 2.666 / 2.666 | Kept |
| Move 3 steps of scalar Ïƒ0 into the prior round, 1 instruction from the end | 704.81 | â€” | 2.667 / â€” | Rejected |
| Compute Ïƒ0 and add it to W[râˆ’16] in the prior round, 1 instruction from the end | 704.80 | â€” | 2.667 / â€” | Rejected |
| Compute Ïƒ0 and add it to W[râˆ’7] in the prior round, 1 instruction from the end | 704.87 | 11,230,268 | 2.666 / 2.665 | Rejected |
| Move 3 steps of scalar Ïƒ0 into the prior round, 6 instructions from the end | 704.84 | 11,223,866 | 2.666 / 2.666 | Rejected |
| Compute Ïƒ0 and add it to W[râˆ’16] in the prior round, 6 instructions from the end | 704.83 | 11,206,341 | 2.666 / 2.666 | Rejected |
| Compute Ïƒ0 and add it to W[râˆ’7] in the prior round, 6 instructions from the end | 704.86 | 11,224,627 | 2.666 / 2.666 | Rejected |
| Move 3 steps of scalar Ïƒ0 into the prior round, 13 instructions from the end | 705.34 | 11,231,546 | 2.665 / 2.666 | Rejected |
| Compute Ïƒ0 and add it to W[râˆ’16] in the prior round, 13 instructions from the end | 704.85 | 11,230,603 | 2.666 / 2.666 | Rejected |
| Compute Ïƒ0 and add it to W[râˆ’7] in the prior round, 13 instructions from the end | 704.82 | â€” | 2.667 / â€” | Rejected |
| Move 2 steps of scalar Ïƒ1 into the prior round, 6 instructions from the end | 705.02 | 11,221,871 | 2.666 / 2.665 | Rejected |
| Move 3 steps of scalar Ïƒ1 into the prior round, 6 instructions from the end | 705.10 | 11,202,427 | 2.665 / 2.665 | Rejected |
| Move 2 steps of scalar Ïƒ1 into the prior round, 13 instructions from the end | 705.05 | 11,138,922 | 2.666 / 2.664 | Rejected |
| Move 3 steps of scalar Ïƒ1 into the prior round, 13 instructions from the end | 705.01 | 11,129,558 | 2.666 / 2.661 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (3).

### Four-thread retry

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | â€” | 11,230,986 | â€” / 2.667 | Kept |
| Move 2 steps of scalar Ïƒ0 into the prior round, 6 instructions from the end | â€” | 11,228,590 | â€” / 2.667 | Rejected |
| Compute Ïƒ0 and add it to W[râˆ’16] in the prior round, 1 instruction from the end | â€” | 11,224,619 | â€” / 2.667 | Rejected |
| Compute Ïƒ0 and add it to W[râˆ’7] in the prior round, 13 instructions from the end | â€” | 11,225,494 | â€” / 2.666 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (2).

### 36-million-nonce paired trials

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.46 | 11,227,764 | 2.668 / 2.667 | Kept |
| Compute Ïƒ0 and add it to W[râˆ’16] in the prior round, 1 instruction from the end | 704.46 | 11,229,116 | 2.668 / 2.667 | Rejected |
| Move 3 steps of scalar Ïƒ0 into the prior round, 1 instruction from the end | 704.55 | 11,231,748 | 2.667 / 2.667 | Rejected |
| Move 2 steps of scalar Ïƒ0 into the prior round, 13 instructions from the end | 704.47 | 10,943,483 | 2.668 / 2.618 | Rejected |
| Move 1 step of scalar Ïƒ1 into the prior round, 6 instructions from the end | 704.47 | 11,221,869 | 2.668 / 2.667 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (5).

### 48-million-nonce paired trials

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.43 | 11,232,815 | 2.668 / 2.667 | Kept |
| Compute Ïƒ0 and add it to W[râˆ’16] in the prior round, 1 instruction from the end | 704.60 | 11,230,980 | 2.667 / 2.667 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (1).

The candidate that added σ0 directly to `W[r−16]` in the prior round led the 36-million-nonce medians by 0.007 cycles/hash and 1,352 H/s. In five 48-million-nonce pairs, the deployed reference led at 704.43 cycles/hash and 11,232,815 H/s against 704.60 cycles/hash and 11,230,980 H/s. One four-thread reference sample fell outside the cycle budget. The deployed kernel remains the default on the Pi and on `test-harness`.

The `rpi4-4gb` package regenerated the assembly and prepared tables, and the rebuilt library matched the benchmarked and live libraries byte for byte. All 48 Python harness tests and the applicable native tests passed. Systemd verified the staged miner and LED units. The restarted `lottery-miner.service` loaded the verified library, and `status.json` reported `pool_connected=true`, `pool_authorized=true`, and 11,024,350 H/s on four workers at 35.6 seconds of uptime.

## 2026-12-10 twenty-second round

The deployed 13-way reference came from `51c1cd0` on `codex-wider` and `335612e` on `test-harness`. Its rebuilt library matched the installed library byte for byte. Step A had already landed in `6ff2f55`. The Pi 4 reported 3,938,004 kB of usable RAM. Earlier LotteryPi results, the cpuminer comparison and the agy wider-kernel runs guided the choice to keep eight NEON and five scalar lanes.

The final two message words have no later schedule users. The candidates used dead registers for paired NEON constants, reassociated the message and K sums, or loaded K before the last shift finished. The feed-forward candidates moved the first midstate word into first-hash K[63], used the difference between midstate words 4 and 0 for the e output, and wrote the a output directly to the next hash's message register. One NEON variant also fetched the next midstate word in the K load.

All 35 timed candidates passed `test_sha256d` for scalar, NEON and hybrid. The Pi 4 skipped the SHA2-extension case. Seven initial prototypes stopped during generation and were corrected before timing.

GCC 14.2.0 built the candidates. The sweeps checked for other benchmark processes and agy jobs, held the shared benchmark lock, and paused the miner during timing. The performance governor held the nominal clock at 2.0 GHz. One-thread runs used core 3 and four-thread runs used all cores. PMU cycles and retired instructions supplied cycles per hash and IPC. Samples outside 98–102% of the nominal cycle budget, more than 2 MHz from nominal, or showing active throttling were excluded. Screening scanned 12 or 16 million nonces per sample. Missing four-thread screening measurements were retried at 36 million. Confirmation used three interleaved 36-million-nonce trials and five interleaved 48-million-nonce trials. The last four-thread check used five interleaved 96-million-nonce trials.

### Final NEON loads and sum order

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.82 | 11,215,530 | 2.667 / 2.665 | Kept |
| Pair NEON K loads in first-hash rounds 62–63 | 708.14 | 11,156,731 | 2.654 / 2.653 | Rejected |
| Pair NEON K loads in second-hash rounds 59–60 | 706.71 | 11,181,291 | 2.659 / 2.658 | Rejected |
| Pair NEON K loads in both hashes | 709.92 | 11,145,682 | 2.647 / 2.646 | Rejected |
| Combine NEON K and σ1 before the other sum in first-hash rounds 62–63 | 704.86 | 11,223,040 | 2.666 / 2.666 | Rejected |
| Combine NEON K and σ1 before the other sum in second-hash rounds 59–60 | 706.45 | 11,204,226 | 2.660 / 2.661 | Rejected |
| Combine NEON K and σ1 before the other sum in both hashes | 706.20 | 11,198,120 | 2.661 / 2.661 | Rejected |
| Pair NEON loads and combine K with σ1 in the first hash | 708.06 | 11,168,866 | 2.654 / 2.652 | Rejected |
| Pair NEON loads and combine K with σ1 in the second hash | 706.27 | 11,204,096 | 2.661 / 2.660 | Rejected |
| Pair NEON loads and combine K with σ1 in both hashes | 707.81 | 11,174,882 | 2.655 / 2.654 | Rejected |
| Reuse the dead W register for σ1 and load NEON K early in the first hash | 707.15 | 11,186,905 | 2.658 / 2.657 | Rejected |
| Reuse the dead W register for σ1 and load NEON K early in the second hash | 706.68 | 11,194,229 | 2.659 / 2.659 | Rejected |
| Reuse the dead W register for σ1 and load NEON K early in both hashes | 708.96 | 11,147,623 | 2.651 / 2.650 | Rejected |
| Pair early NEON K loads in both hashes | 709.48 | 11,111,172 | 2.649 / 2.647 | Rejected |
| Combine scalar K and σ1 before the other sum in rounds 59–60 | 704.79 | 11,221,298 | 2.667 / 2.665 | Rejected |
| Pair final NEON K loads and combine scalar K with σ1 | 709.88 | 11,146,169 | 2.647 / 2.646 | Rejected |
| Load final NEON K early and combine scalar K with σ1 | 709.45 | 11,157,204 | 2.649 / 2.650 | Rejected |
| Pair first-hash NEON K loads with padding | 707.20 | 11,193,319 | 2.658 / 2.659 | Rejected |

### First-hash feed-forward and padded paired loads

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.82 | 11,184,142 | 2.667 / 2.665 | Kept |
| Fold the first-hash feed-forward into NEON round 63 | 707.09 | 11,187,979 | 2.658 / 2.657 | Rejected |
| Fold the first-hash feed-forward into scalar round 63 | 709.93 | — | 2.647 / — | Rejected |
| Fold the first-hash feed-forward into both paths | 709.84 | — | 2.647 / — | Rejected |
| Fold the NEON feed-forward with padding | 705.93 | 11,205,444 | 2.662 / 2.661 | Rejected |
| Fold the scalar feed-forward with padding | 705.29 | 11,217,999 | 2.665 / 2.663 | Rejected |
| Fold both feed-forwards with padding | 706.85 | — | 2.659 / — | Rejected |
| Fold NEON feed-forward and pair the next midstate load | 707.50 | 11,175,263 | 2.656 / 2.655 | Rejected |
| Fold both feed-forwards and pair the next NEON midstate load | 714.57 | 11,076,092 | 2.629 / 2.630 | Rejected |
| Pair second-hash NEON K loads with padding | 706.20 | 11,203,222 | 2.661 / 2.661 | Rejected |
| Pair NEON K loads in both hashes with padding | 707.83 | 11,182,211 | 2.655 / 2.654 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (3).

### Round-specific message sums

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.77 | 11,191,866 | 2.667 / 2.665 | Kept |
| Combine scalar K and σ1 before the other sum in rounds 59–60 | 705.12 | 11,226,378 | 2.665 / 2.666 | Rejected |
| Combine NEON K and σ1 before the other sum in first-hash rounds 62–63 | 704.71 | 11,230,977 | 2.667 / 2.666 | Rejected |
| Combine scalar K and σ1 before the other sum in round 59 | 704.73 | — | 2.667 / — | Rejected |
| Combine scalar K and σ1 before the other sum in round 60 | 704.75 | 11,207,887 | 2.667 / 2.665 | Rejected |
| Combine scalar K with σ0 in rounds 59–60 | 704.81 | 11,089,522 | 2.667 / 2.650 | Rejected |
| Combine scalar K with σ0 and sum σ1 separately in rounds 59–60 | 704.80 | 11,221,824 | 2.666 / 2.666 | Rejected |
| Combine NEON K and σ1 before the other sum in first-hash round 62 | 704.77 | 11,196,394 | 2.667 / 2.666 | Rejected |
| Combine NEON K and σ1 before the other sum in first-hash round 63 | 704.71 | 11,206,177 | 2.667 / 2.665 | Rejected |
| Combine final K with σ1 in the first-hash NEON and second-hash scalar paths | 704.80 | 11,208,348 | 2.667 / 2.665 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (2).

### Early scalar constant load

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.92 | 11,218,417 | 2.666 / 2.666 | Kept |
| Load scalar K early and combine it with σ0 in rounds 59–60 | 704.77 | 11,206,478 | 2.667 / 2.666 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (1).

### 36-million-nonce four-thread retries

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Fold the first-hash feed-forward into scalar round 63 | — | 11,146,828 | — / 2.647 | Rejected |
| Fold the first-hash feed-forward into both paths | — | 11,079,782 | — / 2.647 | Rejected |
| Fold both feed-forwards with padding | — | 11,122,340 | — / 2.660 | Rejected |
| Combine scalar K and σ1 before the other sum in round 59 | — | 11,228,551 | — / 2.667 | Rejected |
| Deployed 13-way kernel | — | 11,228,664 | — / 2.667 | Kept |

Samples excluded by the clock, throttle, or cycle budget checks (1).

### 36-million-nonce confirmation

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.46 | 11,230,944 | 2.668 / 2.667 | Kept |
| Combine NEON K and σ1 before the other sum in first-hash round 63 | 704.47 | 11,229,798 | 2.668 / 2.667 | Rejected |
| Combine NEON K and σ1 before the other sum in first-hash rounds 62–63 | 704.55 | 11,232,340 | 2.667 / 2.667 | Rejected |
| Combine scalar K and σ1 before the other sum in round 59 | 704.47 | 11,218,031 | 2.668 / 2.667 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (3).

### 48-million-nonce paired confirmation

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | 704.51 | 11,231,731 | 2.667 / 2.667 | Kept |
| Combine NEON K and σ1 before the other sum in first-hash round 63 | 704.43 | 11,225,404 | 2.668 / 2.667 | Rejected |

Samples excluded by the clock, throttle, or cycle budget checks (2).

### 96-million-nonce four-thread confirmation

| Candidate | 1T cycles/hash | 4T H/s | IPC (1T / 4T) | Decision |
| --- | ---: | ---: | ---: | --- |
| Deployed 13-way kernel | — | 11,231,485 | — / 2.667 | Kept |
| Combine NEON K and σ1 before the other sum in first-hash round 63 | — | 11,185,821 | — / 2.666 | Rejected |

The round-63 NEON variant led four of five one-thread comparisons at 48 million nonces. It measured 704.427 cycles/hash against 704.512 for the reference. The reference led the four-thread medians at 11,231,731 H/s against 11,225,404 H/s. It won all five paired four-thread trials at 96 million nonces, with medians of 11,231,485 H/s for the reference and 11,185,821 H/s for the variant. The reference remains the default on `test-harness` and on the Pi.

The `rpi4-4gb` package regenerated the assembly and prepared tables, and its rebuilt library matched the benchmarked and live libraries byte for byte. All 48 Python harness tests and the applicable native tests passed. Systemd verified the staged miner and LED units. After the final sweep, `lottery-miner.service` was active and mapped the verified library. `status.json` reported `pool_connected=true`, `pool_authorized=true`, and a positive hashrate on four workers.
