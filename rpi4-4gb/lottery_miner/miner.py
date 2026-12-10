"""
Solo lottery miner — each CPU core tries random hashes against the current block.

This is the "buy a lottery ticket with electricity" mode. No pool, no micro-payouts.
"""

import os
import signal
import socket
import time
from multiprocessing import Manager, Process, Value, cpu_count
from pathlib import Path

from lottery_miner import __version__
from lottery_miner.bitcoin import compact_to_target, format_hash_rate, format_odds
from lottery_miner.collector import CollectorJar
from lottery_miner.config import (
    MINING_BATCH_SIZE,
    POOL_ENABLED,
    TEMP_WARN_C,
    WALLET_ADDRESS,
    WORKER_COUNT,
)
from lottery_miner.display import OledDisplay, read_oled_status
from lottery_miner.messages import (
    LOG_SOLO_START,
    LOG_SOLO_TICK,
    MSG_PAUSED,
    MSG_RUNNING_HOT,
    MSG_SOLO_MINING,
    MSG_STOPPED,
    MSG_THROTTLED,
)
from lottery_miner.system import get_pi_stats
from lottery_miner.network import fetch_block_tip, fetch_network_hashrate, wait_for_network
from lottery_miner.status import StatusStore, apply_boot_policy, is_paused, start_status_server
from lottery_miner.workers import mining_worker

BASE_DIR = Path(__file__).resolve().parent.parent
STATUS_FILE = BASE_DIR / "status.json"
STATUS_HOST = os.environ.get("LOTTERY_STATUS_HOST", "0.0.0.0")
STATUS_PORT = int(os.environ.get("LOTTERY_STATUS_PORT", "8765"))
REFRESH_BLOCK_EVERY = int(os.environ.get("LOTTERY_BLOCK_REFRESH", "300"))
LOG_EVERY = int(os.environ.get("LOTTERY_LOG_EVERY", "60"))
DEFAULT_WORKERS = int(os.environ.get("LOTTERY_WORKERS", WORKER_COUNT)) or cpu_count()


class LotteryMiner:
    def __init__(self) -> None:
        self._running = True
        self._store = StatusStore(STATUS_FILE)
        self._hostname = socket.gethostname()
        self._start_time = time.monotonic()
        self._last_total = 0
        self._last_sample = time.monotonic()
        self._current_hps = 0.0
        self._processes: list[Process] = []
        self._stop_flag = None
        self._manager = None
        self._tip = None
        self._total_hashes = None
        self._best_hash_zeros = None
        self._collector = CollectorJar(BASE_DIR / "collector.json")
        self._cpu_temp_c = 0.0
        self._temp_throttled = False

    def stop(self, *_args) -> None:
        self._running = False
        if self._stop_flag is not None:
            self._stop_flag.value = True

    def _get_metrics(self) -> dict:
        paused = is_paused()
        pi = get_pi_stats()
        self._cpu_temp_c = pi.cpu_temp_c
        self._temp_throttled = pi.temp_throttled
        return {
            "hps": 0.0 if paused else self._current_hps,
            "temp_c": pi.cpu_temp_c,
            "shares": 0,
            "paused": paused,
        }

    def _update_tip(self, tip) -> None:
        self._tip.update(
            hash=tip.hash, height=tip.height, bits=tip.bits, target=compact_to_target(tip.bits),
        )

    def _publish(self, **kwargs) -> None:
        uptime = time.monotonic() - self._start_time
        paused = is_paused()
        self._store.update(
            running=self._running and not paused,
            hostname=self._hostname,
            version=__version__,
            wallet_address=WALLET_ADDRESS,
            uptime_seconds=round(uptime, 1),
            total_hashes=int(self._total_hashes.value),
            hashes_per_second=0.0 if paused else round(self._current_hps, 1),
            best_hash_zeros=int(self._best_hash_zeros.value),
            pid=os.getpid(),
            worker_count=DEFAULT_WORKERS,
            cpu_temp_c=round(self._cpu_temp_c, 1),
            temp_throttled=self._temp_throttled,
            temp_warn_c=TEMP_WARN_C,
            oled_status=read_oled_status(),
            mining_mode="solo",
            mining_paused=paused,
            **kwargs,
        )

    def _sample_hashrate(self) -> None:
        now = time.monotonic()
        total = int(self._total_hashes.value)
        elapsed = max(now - self._last_sample, 0.001)
        self._current_hps = (total - self._last_total) / elapsed
        self._last_total = total
        self._last_sample = now

    def run(self) -> None:
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)

        apply_boot_policy()
        start_status_server(self._store, STATUS_HOST, STATUS_PORT)

        OledDisplay(self._get_metrics).start()

        tip = wait_for_network()
        target = compact_to_target(tip.bits)

        network_hashrate = fetch_network_hashrate()
        if network_hashrate:
            self._collector.set_network_hashrate(network_hashrate)

        self._manager = Manager()
        self._tip = self._manager.dict(
            {
                "hash": tip.hash,
                "height": tip.height,
                "bits": tip.bits,
                "target": target,
            }
        )
        self._stop_flag = Value("b", False)
        pause_flag = Value("b", is_paused())
        self._total_hashes = Value("Q", 0)
        self._best_hash_zeros = Value("i", 0)

        for worker_id in range(DEFAULT_WORKERS):
            proc = Process(
                target=mining_worker,
                args=(
                    worker_id,
                    DEFAULT_WORKERS,
                    self._tip,
                    self._stop_flag,
                    self._total_hashes,
                    self._best_hash_zeros,
                    MINING_BATCH_SIZE,
                    pause_flag,
                ),
                daemon=True,
            )
            proc.start()
            self._processes.append(proc)

        self._collector.begin_session(0)

        self._publish(
            message=MSG_PAUSED if pause_flag.value else MSG_SOLO_MINING,
            block_height=tip.height,
            block_hash=tip.hash,
            target_bits=tip.bits,
            lottery_odds=format_odds(0, target),
        )
        print(
            LOG_SOLO_START.format(
                cores=DEFAULT_WORKERS,
                wallet=f"{WALLET_ADDRESS[:16]}...",
            )
        )

        last_block_refresh = time.monotonic()
        last_log = time.monotonic()

        while self._running:
            now = time.monotonic()
            paused = is_paused()
            pause_flag.value = paused

            if now - last_block_refresh >= REFRESH_BLOCK_EVERY:
                fresh = fetch_block_tip()
                if fresh is not None:
                    tip = fresh
                    target = compact_to_target(tip.bits)
                    self._update_tip(tip)
                    last_block_refresh = now
                    self._publish(
                        block_height=tip.height,
                        block_hash=tip.hash,
                        target_bits=tip.bits,
                        lottery_odds=format_odds(int(self._total_hashes.value), target),
                    )

            self._sample_hashrate()
            pi = get_pi_stats()
            self._cpu_temp_c = pi.cpu_temp_c
            self._temp_throttled = pi.temp_throttled
            jar = self._collector.update(
                int(self._total_hashes.value),
                self._current_hps,
            )
            status_msg = MSG_SOLO_MINING
            if paused:
                status_msg = MSG_PAUSED
            elif self._temp_throttled:
                status_msg = MSG_THROTTLED
            elif self._cpu_temp_c >= TEMP_WARN_C:
                status_msg = MSG_RUNNING_HOT.format(temp=self._cpu_temp_c)
            self._publish(
                message=status_msg,
                lottery_odds=format_odds(int(self._total_hashes.value), target),
                collector_lifetime_hashes=jar.lifetime_hashes,
                collector_jar_sats=round(jar.jar_sats, 8),
                collector_jar_usd=jar.jar_usd,
                collector_goal_usd=jar.goal_usd,
                collector_goal_years=jar.goal_years,
                collector_goal_progress_pct=jar.goal_progress_pct,
                collector_years_to_goal=jar.years_to_goal,
                collector_usd_per_day=jar.usd_per_day,
                collector_note=jar.note,
            )

            if now - last_log >= LOG_EVERY:
                print(
                    LOG_SOLO_TICK.format(
                        speed=format_hash_rate(self._current_hps),
                        cores=DEFAULT_WORKERS,
                        temp=self._cpu_temp_c,
                        hashes=int(self._total_hashes.value),
                        height=tip.height,
                    )
                )
                last_log = now

            time.sleep(1.0)

        self._stop_flag.value = True
        for proc in self._processes:
            proc.join(timeout=5)
            if proc.is_alive():
                proc.terminate()

        self._publish(message=MSG_STOPPED)


def main() -> None:
    if POOL_ENABLED:
        from lottery_miner.pool_miner import PoolMiner

        PoolMiner().run()
        return
    LotteryMiner().run()


if __name__ == "__main__":
    main()
