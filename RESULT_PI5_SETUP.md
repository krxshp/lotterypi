# LotteryPi Pi 5 setup

December 11, 2026 · `picrab.local` · Raspberry Pi 5 Model B Rev 1.1, 8 GB · Debian 13 arm64

## Boot, storage and OS

| Item | Observed state |
| --- | --- |
| Boot device | Firmware boot mode `0x06` (NVMe). The Kingston OM8PGP4512Q-A0 512 GB SSD (`/dev/nvme0n1`) has a 512 MiB FAT32 boot partition mounted at `/boot/firmware` and a 476.4 GiB ext4 root partition. Root had 438 GiB available. The SSD already hosted the running OS and was preserved. |
| SD fallback | EEPROM `BOOT_ORDER=0xf416` tries NVMe, SD, then USB and repeats. The SD contains a FAT32 boot partition with Pi 5 boot files and an ext4 root partition. Its boot arguments point to its own root partition. A fallback boot was not exercised. |
| PCIe | The NVMe link negotiated 5 GT/s ×1 (Gen 2). The ASMedia ASM1182e switch on the SSD path advertises a maximum of 5 GT/s ×1, so enabling Gen 3 would leave that path limited to Gen 2. |
| Swap | `/swapfile` on the NVMe root is 4 GiB, owned by `root` with mode `0600`, and activated from `/etc/fstab` at priority 10. The 2 GiB `/dev/zram0` remains active at priority 100. Both were active after reboot. |
| OS profile | The default target is `multi-user.target`. LightDM, Xorg display checks, WayVNC control, CUPS, and NFS/RPC services and their startup triggers are disabled. AccountsService, UDisks2 and Bluetooth are masked. SSH, Avahi and NetworkManager are active. |
| Firmware | Onboard audio and automatic camera and display overlays are disabled. The legacy framebuffer count is `0`. The firmware reports `gpu=4M`. Raspberry Pi 5 ignores the legacy `gpu_mem` setting. [Raspberry Pi firmware documentation](https://www.raspberrypi.com/documentation/computers/legacy_config_txt.html#legacy-memory-options) |

## Miner correctness and benchmark

Built `rpi5-8gb` from `f60ae07` on the Pi 5. All 48 Python tests and the scalar, NEON, SHA2 and NEON hybrid native suites passed. Runtime dispatch selected `crypto`.

| SHA2 benchmark | Rate |
| --- | ---: |
| 1 thread | 16.361 MH/s |
| 4 threads | 65.475 MH/s |

The benchmark scanned 16 million nonces per run. With the existing `ondemand` governor, the measured clock was about 2.40 GHz, with a 45.0 °C peak during the sampled benchmark and 46.1 °C immediately afterward. Firmware reported `throttled=0x0`.

## Live mining and service

The Pi 5 uses `public-pool.io:21496` with the `lotterypi5` worker name. The pool endpoint, payout address, password and difficulty hint match the tracked Pi 4 `lottery-miner.service` configuration on `test-harness` at `26b6074`. The Pi 4 was unreachable during final setup.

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

### Installed service and reboot

The `rpi5-8gb` miner from `8680e13` is installed at `/home/lotterypi/lottery-miner-pi5` and runs as the dedicated, unprivileged `lotterypi` account. `lottery-miner-pi5.service` is enabled and started automatically 12.5 seconds after boot. It uses four workers and the native SHA2 backend.

| Post-reboot observation | Result |
| --- | ---: |
| Sample duration | 180.8 seconds |
| Mean hashrate from total hashes | 64.777 MH/s |
| Final rolling hashrate | 63.893 MH/s |
| Accepted shares | 3 |
| Rejected shares | 0 |
| Stale shares | 1 |
| Sampled CPU clock | 2.40 GHz |
| Sampled CPU temperature | 59.0–64.5 °C |
| Firmware throttle flags | `0x0` throughout |
| Service restarts | 0 |

The service stayed connected and authorized throughout the sample and remained active afterward.
