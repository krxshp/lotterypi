# LotteryPi Raspberry Pi 5 preparation

Prepared on KRISH-NODE on December 10, 2026. The watcher deploys `e10ca223846eed38aae206ecd3ccf3b89751999e`. The Pi 5 package is in `rpi5-8gb/`, ported from the Pi 4 round 20 tree at `6f1391a`.

The miner uses the Cortex-A76 SHA2 instructions for two interleaved SHA-256d nonce scans. The crypto object builds with `-mcpu=cortex-a76+crypto`. Runtime dispatch uses the NEON hybrid fallback when SHA2 is unavailable. The pool worker name is `lotterypi5`, with the same payout address as the Pi 4. The service runs from the SD-backed home directory. The on-device benchmark records the root filesystem, detected drives, available firmware readings, and one- and four-thread hashrates.

## Verification on KRISH-NODE

| Check | Result |
| --- | --- |
| AArch64 cross-build with Zig 0.17.1 | Linux ELF64 shared library, native test executable, and benchmark executable built. The crypto assembly contains `sha256h`, `sha256h2`, `sha256su0`, and `sha256su1`. |
| QEMU 11.1.93 with four emulated Cortex-A76 cores | Scalar, NEON, SHA2 and NEON hybrid passed the full C suite, including the genesis and block 125552 header vectors, nonce boundaries and threaded scans. |
| QEMU with `HWCAP_SHA2` masked | Scalar and both NEON paths passed. Automatic dispatch selected the NEON hybrid. |
| Emulated benchmark | All four backends completed the 4,096-nonce smoke run. |
| Python and shell | All 48 Windows Python tests passed with the native scalar library loaded. Both Bash scripts and the PowerShell watcher passed syntax checks. |
| Watcher integration with simulated SSH | Rejected a Pi 4, deployed to the Pi 5 fixture, recorded pending pool status, replaced it with a successful report, and skipped an already verified revision. |

## Unattended deployment

Windows task `LotteryPi-Pi5-Watch` started at 10:20 p.m. Eastern and completed its first LAN check. It is running with a five-minute interval. The script is `C:\farm\jobs\n1\pi5-watch.ps1` and logs to `C:\farm\jobs\n1\pi5-watch.log`. It uses the Pi 4 `lotterypi` account and Ed25519 SSH key and verifies the Pi 5 model before upload.

The Pi 5 was unavailable during preparation. On a 64-bit Raspberry Pi OS image with that SSH key provisioned and passwordless `sudo` for the account, the watcher will install dependencies, build with GCC, run the tests, enable `lottery-miner-pi5.service`, and benchmark. It writes `RESULT_PI5.md` and waits for the service to report pool authorization and positive hashrate. Physical deployment, NVMe detection, hardware benchmark rates and live mining are pending.
