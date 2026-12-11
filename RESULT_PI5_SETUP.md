# LotteryPi Pi 5 setup

December 11, 2026 · `picrab.local` · Raspberry Pi 5 Model B Rev 1.1, 8 GB · Debian 13 arm64

## Boot, storage and OS

| Item | Observed state |
| --- | --- |
| Boot device | Firmware boot mode `0x06` (NVMe). The Kingston OM8PGP4512Q-A0 512 GB SSD (`/dev/nvme0n1`) has a 512 MiB FAT32 boot partition mounted at `/boot/firmware` and a 476.4 GiB ext4 root partition. Root had 438 GiB available. The SSD already hosted the running OS and was preserved. |
| SD fallback | EEPROM `BOOT_ORDER=0xf416` tries NVMe, SD, then USB and repeats. The SD contains a FAT32 boot partition with Pi 5 boot files and an ext4 root partition. Its boot arguments point to its own root partition. A fallback boot was not exercised. |
| PCIe | The NVMe link negotiated 5 GT/s ×1 (Gen 2). The ASMedia ASM1182e switch on the SSD path advertises a maximum of 5 GT/s ×1, so enabling Gen 3 would leave that path limited to Gen 2. |
| Swap | 2 GiB zram at priority 100. The requested 4 GiB SSD swapfile requires administrative access. |
| OS profile | Ethernet carries the default route and Wi-Fi is disconnected. The default target is `graphical.target`, the display manager and Bluetooth are active, and boot config enables audio. |

## Miner correctness and benchmark

Built `rpi5-8gb` from `f60ae07` on the Pi 5. All 48 Python tests and the scalar, NEON, SHA2 and NEON hybrid native suites passed. Runtime dispatch selected `crypto`.

| SHA2 benchmark | Rate |
| --- | ---: |
| 1 thread | 16.361 MH/s |
| 4 threads | 65.475 MH/s |

The benchmark scanned 16 million nonces per run. With the existing `ondemand` governor, the measured clock was about 2.40 GHz, with a 45.0 °C peak during the sampled benchmark and 46.1 °C immediately afterward. Firmware reported `throttled=0x0`.

## Live mining and service

The Pi 5 and Pi 4 repository configurations match for the pool host and port (`public-pool.io:21496`), payout address, pool password and difficulty hint. The Pi 5 uses the `lotterypi5` worker name.

| 10-minute pool observation | Result |
| --- | ---: |
| Workers | 4 |
| Mean hashrate from total hashes | 64.960 MH/s |
| Rolling hashrate at the end | 63.923 MH/s |
| Accepted shares | 6 |
| Rejected shares | 0 |
| Stale shares | 0 |
| CPU clock range | 1.90–2.40 GHz |
| Peak CPU temperature | 67.2 °C |

The temporary unprivileged miner stayed connected and authorized throughout the observation and stopped afterward. The fan was detected, and firmware reported `throttled=0x0` before and after the run. CPU clocks were stock.

The Pi has no `lotterypi` account. The workstation's existing `krish` profile accepts the requested key, but `sudo -n` requires a password. `lottery-miner-pi5.service` was absent and inactive. Installation as an enabled system service, OS tuning, SSD swap and post-reboot verification require administrative access.
