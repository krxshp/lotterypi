"""Pool miner — connects to a mining pool and hashes on all CPU cores."""

import os
import signal
import socket
import threading
import time
from multiprocessing import Manager, Process, Queue, Value, cpu_count
from pathlib import Path
from queue import Queue as ThreadQueue

from lottery_miner import __version__
from lottery_miner.bitcoin import format_hash_rate
from lottery_miner.collector import CollectorJar
from lottery_miner.config import (
    HASHRATE_WINDOW_SECONDS,
    MINING_BATCH_SIZE,
    POOL_BATCH_MAX_SECONDS,
    POOL_BATCH_MIN_SECONDS,
    POOL_BATCH_TARGET_SECONDS,
    POOL_HASH_BACKEND,
    POOL_HOST,
    POOL_NATIVE_BATCH_SIZE,
    POOL_PASSWORD,
    POOL_PORT,
    POOL_SUGGEST_DIFFICULTY,
    POOL_USER,
    TEMP_WARN_C,
    WALLET_ADDRESS,
    WORKER_COUNT,
)
from lottery_miner.display import OledDisplay, read_oled_status
from lottery_miner.native_hash import (
    IMPL_ARMV8_CRYPTO,
    NativeHashUnavailable,
    NativeHasher,
    load_native_hasher,
)
from lottery_miner.network import fetch_network_hashrate
from lottery_miner.workers import (
    BatchSizer,
    PoolJobChannel,
    RollingHashrate,
    native_pool_mining_loop,
    pool_mining_worker,
)
from lottery_miner.messages import (
    JAR_NOTE_POOL,
    LOG_POOL_CONNECTING,
    LOG_POOL_CONNECT_FAILED,
    LOG_POOL_LOST,
    LOG_POOL_RECONNECT_FAILED,
    LOG_POOL_TICK,
    MSG_PAUSED,
    MSG_POOL_CONNECT_FAILED,
    MSG_POOL_CONNECTED,
    MSG_POOL_MINING,
    MSG_POOL_RECONNECTED,
    MSG_POOL_RECONNECT_FAILED,
    MSG_RESUMED,
    MSG_RUNNING_HOT,
    MSG_SHARE_FOUND,
    MSG_STOPPED,
    MSG_THROTTLED,
)
from lottery_miner.status import (
    StatusStore, start_status_server,
    apply_boot_policy, is_neo_enabled, is_oled_enabled, is_paused, is_thermal_pause,
)
from lottery_miner.system import get_local_ipv4, get_pi_stats
from lottery_miner.stratum import StratumClient, backoff_seconds

BASE_DIR = Path(__file__).resolve().parent.parent
STATUS_FILE = BASE_DIR / "status.json"
STATUS_HOST = os.environ.get("LOTTERY_STATUS_HOST", "0.0.0.0")
STATUS_PORT = int(os.environ.get("LOTTERY_STATUS_PORT", "8765"))
LOG_EVERY = int(os.environ.get("LOTTERY_LOG_EVERY", "60"))
DEFAULT_WORKERS = int(os.environ.get("LOTTERY_WORKERS", WORKER_COUNT)) or cpu_count()
POOL_BATCH_TARGET_SEC = float(os.environ.get("LOTTERY_BATCH_SECONDS", POOL_BATCH_TARGET_SECONDS))
POOL_NATIVE_BATCH_OVERRIDE = int(os.environ.get("LOTTERY_NATIVE_BATCH_SIZE", POOL_NATIVE_BATCH_SIZE))
POOL_BACKEND = os.environ.get("LOTTERY_HASH_BACKEND", POOL_HASH_BACKEND)
HASHRATE_WINDOW_SEC = float(os.environ.get("LOTTERY_HASHRATE_WINDOW", HASHRATE_WINDOW_SECONDS))
ACTIVE_POOL_HOST = os.environ.get("LOTTERY_POOL_HOST", POOL_HOST)
ACTIVE_POOL_PORT = int(os.environ.get("LOTTERY_POOL_PORT", str(POOL_PORT)))
ACTIVE_POOL_USER = os.environ.get("LOTTERY_POOL_USER", POOL_USER)
ACTIVE_POOL_SUGGEST_DIFF = float(
    os.environ.get("LOTTERY_POOL_SUGGEST_DIFF", str(POOL_SUGGEST_DIFFICULTY))
)


class PoolMiner:
    def __init__(self) -> None:
        self._running = True
        self._store = StatusStore(STATUS_FILE)
        self._hostname = socket.gethostname()
        self._start_time = time.monotonic()
        self._last_total = 0
        self._last_sample = time.monotonic()
        self._hashrate = RollingHashrate(window_seconds=HASHRATE_WINDOW_SEC)
        self._hashrate.reset(now=self._last_sample, total_hashes=0)
        self._hash_count_lock = threading.Lock()
        self._native_hashes = 0
        self._current_hps = 0.0
        self._cpu_temp_c = 0.0
        self._temp_throttled = False
        self._last_shares = 0
        self._processes: list[Process] = []
        self._native_thread: threading.Thread | None = None
        self._job_channel: PoolJobChannel | None = None
        self._hasher_backend_name = "python (hashlib)"
        self._stop_flag = None
        self._manager = None
        self._job = None
        self._job_version = None
        self._total_hashes = None
        self._share_queue = None
        self._collector = CollectorJar(BASE_DIR / "collector.json")
        self._stratum = StratumClient(
            ACTIVE_POOL_HOST,
            ACTIVE_POOL_PORT,
            ACTIVE_POOL_USER,
            POOL_PASSWORD,
            on_update=self._on_pool_update,
            suggest_difficulty=ACTIVE_POOL_SUGGEST_DIFF if ACTIVE_POOL_SUGGEST_DIFF > 0 else None,
        )
        self._pool_stats = {
            "pool_connected": False,
            "pool_authorized": False,
            "pool_difficulty": 1.0,
            "pool_shares_accepted": 0,
            "pool_shares_rejected": 0,
            "pool_shares_stale": 0,
            "pool_error": "",
            "pool_job_id": "",
        }
        self._mining_active = False
        self._display_shares = 0
        self._local_ipv4 = get_local_ipv4()
        self._oled: OledDisplay | None = None
        self._reconnect_attempts = 0

    def _sync_oled(self) -> None:
        want = is_oled_enabled()
        if want and self._oled is None:
            self._oled = OledDisplay(self._get_metrics)
            self._oled.start()
        elif not want and self._oled is not None:
            self._oled.stop()
            self._oled = None

    def _share_drain_loop(self) -> None:
        while self._running:
            if (
                self._mining_active
                and self._share_queue is not None
                and self._stratum.connected
            ):
                self._stratum.drain_share_queue(self._share_queue)
            time.sleep(0.05)

    def _add_native_hashes(self, count: int) -> None:
        if count <= 0:
            return
        with self._hash_count_lock:
            self._native_hashes += int(count)
            mp_count = int(self._total_hashes.value) if self._total_hashes is not None else 0
            total = self._native_hashes + mp_count
        self._current_hps = self._hashrate.record(total)

    def _try_load_native_hasher(self) -> tuple[NativeHasher | None, int | None]:
        try:
            hasher = load_native_hasher()
        except NativeHashUnavailable as exc:
            print(f"[pool] hasher=python (hashlib fallback): {exc}", flush=True)
            return None, None
        try:
            impl = hasher.resolve_impl(POOL_BACKEND)
        except ValueError as exc:
            print(
                f"[pool] requested backend {POOL_BACKEND!r} unavailable ({exc}); "
                f"falling back to {hasher.best_impl_name}",
                flush=True,
            )
            impl = hasher.best_impl
        return hasher, impl

    def _halt_mining(self) -> None:
        self._display_shares = max(self._display_shares, self._stratum.shares_accepted)
        if self._job_channel is not None:
            self._job_channel.request_stop()
        if self._native_thread is not None:
            self._native_thread.join(timeout=5)
            self._native_thread = None
        self._job_channel = None
        if self._stop_flag is not None:
            self._stop_flag.value = True
        for proc in self._processes:
            proc.join(timeout=5)
            if proc.is_alive():
                proc.terminate()
        self._processes.clear()
        self._stratum.disconnect()
        self._current_hps = 0.0
        self._hashrate.reset(total_hashes=self._total_hashes_value())
        self._mining_active = False

    def _bootstrap_mining(self) -> bool:
        if self._mining_active:
            return True

        print(LOG_POOL_CONNECTING.format(host=ACTIVE_POOL_HOST, user=ACTIVE_POOL_USER))
        try:
            self._stratum.connect()
        except OSError as exc:
            print(LOG_POOL_CONNECT_FAILED.format(error=exc))
            self._publish(running=False, message=f"{MSG_POOL_CONNECT_FAILED}: {exc}")
            return False

        if not self._stratum.wait_for_job():
            print(LOG_POOL_CONNECT_FAILED.format(error="no mining job from pool"))
            self._stratum.disconnect()
            self._publish(running=False, message=f"{MSG_POOL_CONNECT_FAILED}: no job from pool")
            return False

        time.sleep(0.5)

        hasher, impl = self._try_load_native_hasher()
        if hasher is not None and impl is not None:
            variant = hasher.crypto_variant_name() if impl == IMPL_ARMV8_CRYPTO else None
            impl_label = f"{hasher.impl_name(impl)}/{variant}" if variant else hasher.impl_name(impl)
            self._hasher_backend_name = f"native ({impl_label}, {DEFAULT_WORKERS} threads)"
            print(f"[pool] hasher={self._hasher_backend_name}", flush=True)
            self._job_channel = PoolJobChannel(self._stratum.get_job_snapshot())
            self._share_queue = ThreadQueue()
            sizer = BatchSizer(
                target_seconds=POOL_BATCH_TARGET_SEC,
                min_seconds=POOL_BATCH_MIN_SECONDS,
                max_seconds=POOL_BATCH_MAX_SECONDS,
                fixed_batch_size=POOL_NATIVE_BATCH_OVERRIDE,
                align=max(1, DEFAULT_WORKERS) * 72,
            )
            self._hashrate.reset(total_hashes=self._total_hashes_value())
            self._native_thread = threading.Thread(
                target=native_pool_mining_loop,
                args=(
                    hasher,
                    DEFAULT_WORKERS,
                    self._job_channel,
                    self._add_native_hashes,
                    self._share_queue.put,
                ),
                kwargs={
                    "impl": impl,
                    "batch_sizer": sizer,
                    "on_stale_hits": self._stratum.record_stale_shares,
                },
                daemon=True,
            )
            self._native_thread.start()
            self._mining_active = True
            return True

        self._hasher_backend_name = f"python (hashlib, {DEFAULT_WORKERS} processes)"
        if self._manager is None:
            self._manager = Manager()
        self._job = self._manager.dict(self._stratum.get_job_snapshot())
        self._job_version = Value("i", 0)
        self._sync_job(force=True)
        if self._share_queue is None:
            self._share_queue = Queue()
        self._stop_flag = Value("b", False)
        if self._total_hashes is None:
            self._total_hashes = Value("Q", 0)
        self._hashrate.reset(total_hashes=self._total_hashes_value())

        for worker_id in range(DEFAULT_WORKERS):
            proc = Process(
                target=pool_mining_worker,
                args=(
                    worker_id,
                    DEFAULT_WORKERS,
                    self._job,
                    self._job_version,
                    self._stop_flag,
                    self._total_hashes,
                    self._share_queue,
                    MINING_BATCH_SIZE,
                ),
                daemon=True,
            )
            proc.start()
            self._processes.append(proc)

        self._mining_active = True
        return True

    def _on_pool_update(self, data: dict) -> None:
        self._pool_stats.update(data)
        clean_jobs = bool(data.get("pool_clean_jobs"))
        disconnected = data.get("pool_connected") is False
        channel = getattr(self, "_job_channel", None)
        if (clean_jobs or disconnected) and channel is not None:
            channel.update_job(self._stratum.get_job_snapshot(), clean_jobs=True)
        if clean_jobs and self._share_queue is not None:
            self._stratum.discard_stale_shares(self._share_queue, drop_all=True)
        if (
            "pool_job_id" in data
            or "pool_difficulty" in data
            or "pool_allow_ntime_roll" in data
        ):
            if channel is not None and not clean_jobs and not disconnected:
                channel.update_job(self._stratum.get_job_snapshot(), clean_jobs=False)
            if getattr(self, "_job", None) is not None:
                self._sync_job(force=True)

    def stop(self, *_args) -> None:
        self._running = False
        channel = getattr(self, "_job_channel", None)
        if channel is not None:
            channel.request_stop()
        if self._stop_flag is not None:
            self._stop_flag.value = True
        self._stratum.disconnect()

    def _get_metrics(self) -> dict:
        """Live stats for the OLED — chip temp is read fresh every second."""
        paused = is_paused()
        pi = get_pi_stats()
        self._cpu_temp_c = pi.cpu_temp_c
        self._temp_throttled = pi.temp_throttled
        shares = max(self._display_shares, self._stratum.shares_accepted)
        if not paused:
            self._display_shares = shares
        return {
            "hps": 0.0 if paused else self._current_hps,
            "temp_c": pi.cpu_temp_c,
            "shares": shares,
            "paused": paused,
            "thermal_pause": is_thermal_pause(),
        }

    def _sync_job(self, force: bool = False) -> None:
        channel = getattr(self, "_job_channel", None)
        if channel is not None and force:
            channel.update_job(self._stratum.get_job_snapshot(), clean_jobs=True)
        if self._job is None or self._job_version is None:
            return
        with self._job_version.get_lock():
            snap = self._stratum.get_job_snapshot()
            if force or self._job.copy() != snap:
                self._job.update(snap)
                self._job_version.value += 1

    def _total_hashes_value(self) -> int:
        native_count = int(getattr(self, "_native_hashes", 0))
        mp_hashes = getattr(self, "_total_hashes", None)
        mp_count = int(mp_hashes.value) if mp_hashes is not None else 0
        return native_count + mp_count

    def _publish(self, **kwargs) -> None:
        uptime = time.monotonic() - self._start_time
        payload = {
            "running": self._running and not is_paused(),
            "mining_paused": is_paused(),
            "hostname": self._hostname,
            "version": __version__,
            "wallet_address": WALLET_ADDRESS,
            "uptime_seconds": round(uptime, 1),
            "total_hashes": self._total_hashes_value(),
            "hashes_per_second": round(self._current_hps, 1),
            "pid": os.getpid(),
            "worker_count": DEFAULT_WORKERS if self._mining_active else 0,
            "hasher_backend": getattr(self, "_hasher_backend_name", ""),
            "cpu_temp_c": round(self._cpu_temp_c, 1),
            "temp_throttled": self._temp_throttled,
            "temp_warn_c": TEMP_WARN_C,
            "oled_status": read_oled_status(),
            "mining_mode": "pool",
            "pool_host": ACTIVE_POOL_HOST,
            "pool_user": ACTIVE_POOL_USER,
            "pool_connected": self._stratum.connected,
            "pool_authorized": self._stratum.is_authorized,
            "pool_difficulty": self._pool_stats.get("pool_difficulty", 1.0),
            "pool_shares_accepted": self._stratum.shares_accepted,
            "pool_shares_rejected": self._stratum.shares_rejected,
            "pool_shares_stale": self._stratum.shares_stale,
            "pool_error": self._pool_stats.get("pool_error", ""),
            "pool_job_id": self._pool_stats.get("pool_job_id", ""),
            "local_ipv4": self._local_ipv4,
            "oled_enabled": is_oled_enabled(),
            "neo_enabled": is_neo_enabled(),
            "thermal_pwm_duty": 1.0,
        }
        payload.update(kwargs)
        self._store.update(**payload)

    def _sample_hashrate(self) -> None:
        now = time.monotonic()
        total = self._total_hashes_value()
        hashrate = getattr(self, "_hashrate", None)
        if hashrate is not None:
            self._current_hps = hashrate.record(total, now=now)
        else:
            elapsed = max(now - self._last_sample, 0.001)
            self._current_hps = (total - self._last_total) / elapsed
        self._last_total = total
        self._last_sample = now

    def _reconnect_once(self) -> bool:
        print(LOG_POOL_LOST)
        try:
            self._stratum.reconnect(delay=backoff_seconds(self._reconnect_attempts))
            if not self._stratum.wait_for_job(timeout=15):
                raise OSError("no mining job after reconnect")
            time.sleep(0.5)
            self._sync_job(force=True)
            self._reconnect_attempts = 0
            self._publish(message=MSG_POOL_RECONNECTED)
            return True
        except OSError as exc:
            self._reconnect_attempts += 1
            print(LOG_POOL_RECONNECT_FAILED.format(error=exc))
            self._publish(pool_error=str(exc), message=MSG_POOL_RECONNECT_FAILED)
            return False

    def run(self) -> None:
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)

        apply_boot_policy()
        self._sync_oled()
        start_status_server(self._store, STATUS_HOST, STATUS_PORT)
        threading.Thread(target=self._share_drain_loop, daemon=True).start()

        network_hashrate = fetch_network_hashrate()
        if network_hashrate:
            self._collector.set_network_hashrate(network_hashrate)

        self._collector.begin_session(0)

        if is_paused():
            self._publish(running=False, mining_paused=True, message=MSG_PAUSED)
        elif self._bootstrap_mining():
            self._publish(message=MSG_POOL_CONNECTED, collector_note=JAR_NOTE_POOL)

        last_log = time.monotonic()

        while self._running:
            now = time.monotonic()
            self._sync_oled()

            if is_paused():
                if self._mining_active:
                    self._halt_mining()
                pi = get_pi_stats()
                self._cpu_temp_c = pi.cpu_temp_c
                self._temp_throttled = pi.temp_throttled
                self._current_hps = 0.0

                self._publish(
                    running=False,
                    mining_paused=True,
                    message=MSG_PAUSED,
                    hashes_per_second=0.0,
                )
                time.sleep(1.0)
                continue

            if not self._mining_active:
                if self._bootstrap_mining():
                    self._publish(running=True, mining_paused=False, message=MSG_RESUMED)
                else:
                    time.sleep(5.0)
                    continue

            self._sync_job()
            self._sample_hashrate()

            pi = get_pi_stats()
            self._cpu_temp_c = pi.cpu_temp_c
            self._temp_throttled = pi.temp_throttled

            jar = self._collector.update(self._total_hashes_value(), self._current_hps)

            message = MSG_POOL_MINING.format(cores=DEFAULT_WORKERS)
            if self._temp_throttled:
                message = MSG_THROTTLED
            elif self._cpu_temp_c >= TEMP_WARN_C:
                message = MSG_RUNNING_HOT.format(temp=self._cpu_temp_c)
            if self._stratum.shares_accepted > self._last_shares:
                message = MSG_SHARE_FOUND.format(count=self._stratum.shares_accepted)
                self._last_shares = self._stratum.shares_accepted

            self._publish(
                running=True,
                mining_paused=False,
                message=message,
                collector_lifetime_hashes=jar.lifetime_hashes,
                collector_jar_sats=round(jar.jar_sats, 8),
                collector_jar_usd=jar.jar_usd,
                collector_goal_usd=jar.goal_usd,
                collector_goal_years=jar.goal_years,
                collector_goal_progress_pct=jar.goal_progress_pct,
                collector_years_to_goal=jar.years_to_goal,
                collector_usd_per_day=jar.usd_per_day,
                collector_note=JAR_NOTE_POOL,
            )

            if now - last_log >= LOG_EVERY:
                print(
                    LOG_POOL_TICK.format(
                        speed=format_hash_rate(self._current_hps),
                        shares=self._stratum.shares_accepted,
                        temp=self._cpu_temp_c,
                        hashes=self._total_hashes_value(),
                    )
                )
                last_log = now

            if not self._stratum.connected:
                self._reconnect_once()

            time.sleep(1.0)

        if self._mining_active:
            self._halt_mining()
        elif self._stop_flag is not None:
            self._stop_flag.value = True
        self._stratum.disconnect()
        self._publish(running=False, message=MSG_STOPPED)


def main() -> None:
    PoolMiner().run()
