"""Solo and pool mining workers (native multi-threaded and hashlib multiprocessing)."""

import ctypes as ct
import hashlib
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from functools import partial
from multiprocessing import Queue, Value
from typing import Any, Callable, Optional

from lottery_miner.bitcoin import build_header, check_hash, double_sha256, hash_meets_target
from lottery_miner.config import (
    HASHRATE_WINDOW_SECONDS,
    POOL_BATCH_MAX_SECONDS,
    POOL_BATCH_MIN_SECONDS,
    POOL_BATCH_TARGET_SECONDS,
    WALLET_ADDRESS,
)
from lottery_miner.messages import LOG_JACKPOT
from lottery_miner.native_hash import (
    MAX_NONCE,
    NativeHashUnavailable,
    NativeHasher,
    load_native_hasher,
)

_UINT32_MAX = (1 << 32) - 1


class RollingHashrate:
    """Thread-safe sliding time-window rolling average hashrate calculator."""

    def __init__(self, window_seconds: float = HASHRATE_WINDOW_SECONDS) -> None:
        self.window_seconds = max(1.0, float(window_seconds))
        self._samples: deque[tuple[float, int]] = deque()
        self._lock = threading.Lock()

    def reset(self, now: float | None = None, total_hashes: int = 0) -> None:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._samples.clear()
            self._samples.append((ts, int(total_hashes)))

    def record(self, total_hashes: int, now: float | None = None) -> float:
        ts = time.monotonic() if now is None else float(now)
        total = int(total_hashes)
        with self._lock:
            if not self._samples:
                self._samples.append((ts, total))
                return 0.0
            if total < self._samples[-1][1]:
                self._samples.clear()
                self._samples.append((ts, total))
                return 0.0
            if ts > self._samples[-1][0]:
                self._samples.append((ts, total))
            else:
                self._samples[-1] = (ts, total)
            cutoff = ts - self.window_seconds
            while len(self._samples) > 2 and self._samples[1][0] <= cutoff:
                self._samples.popleft()
            oldest_ts, oldest_total = self._samples[0]
            span = ts - oldest_ts
            if span <= 0.0:
                return 0.0
            return (total - oldest_total) / span

    def rate(self) -> float:
        with self._lock:
            if len(self._samples) < 2:
                return 0.0
            oldest_ts, oldest_total = self._samples[0]
            newest_ts, newest_total = self._samples[-1]
            span = newest_ts - oldest_ts
            if span <= 0.0:
                return 0.0
            return (newest_total - oldest_total) / span


class BatchSizer:
    """Sizes native nonce batches from measured throughput to target ~0.5-2.0 s."""

    def __init__(
        self,
        *,
        target_seconds: float = POOL_BATCH_TARGET_SECONDS,
        min_seconds: float = POOL_BATCH_MIN_SECONDS,
        max_seconds: float = POOL_BATCH_MAX_SECONDS,
        fixed_batch_size: int = 0,
        initial_batch_size: int = 262_144,
        min_batch_size: int = 65_536,
        max_batch_size: int = 64_000_000,
        align: int = 288,
    ) -> None:
        self.min_seconds = max(0.05, float(min_seconds))
        self.max_seconds = max(self.min_seconds, float(max_seconds))
        self.target_seconds = min(self.max_seconds, max(self.min_seconds, float(target_seconds)))
        self.fixed_batch_size = max(0, int(fixed_batch_size))
        self.min_batch_size = max(1, int(min_batch_size))
        self.max_batch_size = min(_UINT32_MAX, max(self.min_batch_size, int(max_batch_size)))
        self.align = max(1, int(align))
        self._measured_rate: float | None = None
        if self.fixed_batch_size > 0:
            self._current = min(_UINT32_MAX, self.fixed_batch_size)
        else:
            self._current = self._clamp_align(int(initial_batch_size))

    def _clamp_align(self, count: int) -> int:
        clamped = min(self.max_batch_size, max(self.min_batch_size, count))
        if self.align > 1 and clamped >= self.align:
            clamped = (clamped // self.align) * self.align
            if clamped < self.min_batch_size:
                clamped = ((self.min_batch_size + self.align - 1) // self.align) * self.align
        return min(self.max_batch_size, max(1, clamped))

    def batch_size(self) -> int:
        if self.fixed_batch_size > 0:
            return min(_UINT32_MAX, self.fixed_batch_size)
        return self._current

    @property
    def measured_rate(self) -> float | None:
        return self._measured_rate

    def observe(self, hashed: int, elapsed: float, *, aborted: bool = False) -> int:
        """Update batch size from a completed batch's measured rate."""
        if self.fixed_batch_size > 0 or aborted or hashed <= 0 or elapsed < 0.005:
            return self.batch_size()
        rate = hashed / elapsed
        if self._measured_rate is None:
            self._measured_rate = rate
            desired = int(rate * self.target_seconds)
            self._current = self._clamp_align(desired)
        else:
            self._measured_rate = 0.35 * rate + 0.65 * self._measured_rate
            desired = int(self._measured_rate * self.target_seconds)
            lo = max(self.min_batch_size, int(self._current * 0.5))
            hi = min(self.max_batch_size, int(self._current * 2.0))
            bounded = min(hi, max(lo, desired))
            self._current = self._clamp_align(bounded)
        return self._current


class PoolJobChannel:
    """Thread-safe job snapshot and C-abort coordination between Stratum and scanner."""

    def __init__(self, initial_snapshot: dict | None = None) -> None:
        self._lock = threading.Lock()
        self._snapshot: dict = dict(initial_snapshot or {})
        self._version: int = 1 if self._snapshot else 0
        self._clean_version: int = 0
        self.abort_flag = ct.c_int(0)
        self._stopped = False

    def update_job(self, snapshot: dict, *, clean_jobs: bool = False) -> int:
        with self._lock:
            self._snapshot = dict(snapshot)
            self._version += 1
            if clean_jobs:
                self._clean_version = self._version
                self.abort_flag.value = 1
            return self._version

    def request_stop(self) -> None:
        with self._lock:
            self._stopped = True
            self.abort_flag.value = 1

    @property
    def stopped(self) -> bool:
        return self._stopped

    @property
    def version(self) -> int:
        return self._version

    def acquire_work(self) -> tuple[int, int, dict, bool]:
        """Return (version, clean_version, snapshot_copy, stopped) and clear abort_flag."""
        with self._lock:
            if self._stopped:
                return self._version, self._clean_version, dict(self._snapshot), True
            self.abort_flag.value = 0
            return self._version, self._clean_version, dict(self._snapshot), False

    def is_stale(self, job_id: str, clean_version: int) -> bool:
        """True if clean_jobs invalidated this batch, job_id changed, or stopped."""
        with self._lock:
            if self._stopped:
                return True
            if self._clean_version != clean_version:
                return True
            return self._snapshot.get("job_id") != job_id


def _load_worker_hasher(worker_id: int) -> NativeHasher | None:
    try:
        hasher = load_native_hasher()
    except NativeHashUnavailable as exc:
        print(f"[core {worker_id}] hasher=python (hashlib): {exc}", flush=True)
        return None
    print(f"[core {worker_id}] hasher=native ({hasher.best_impl_name})", flush=True)
    return hasher


def _scan_python(
    header: bytearray, nonce_start: int, count: int, stride: int, target_be: bytes,
) -> tuple[int, int | None, bytes | None]:
    for index, nonce in enumerate(range(nonce_start, nonce_start + count * stride, stride), 1):
        struct.pack_into("<I", header, 76, nonce)
        digest = double_sha256(header)
        if hash_meets_target(digest, target_be):
            return index, nonce, digest
    return count, None, None


def _prepare_scan(hasher: NativeHasher | None, header: bytes):
    if hasher is None:
        return partial(_scan_python, bytearray(header))
    return partial(hasher.scan, *hasher.midstate_from_header(header))


def _scan_batch(scan_header, nonce: int, count: int, stride: int, target: bytes):
    hashed, hit, digest = scan_header(nonce, count, stride, target)
    next_nonce = nonce + hashed * stride
    hits = []
    # A NEON batch can compute hashes after the first reported hit.
    while hit is not None:
        hits.append((hit, digest))
        nonce = hit + stride
        if nonce == next_nonce:
            break
        done, hit, digest = scan_header(nonce, (next_nonce - nonce) // stride, stride, target)
        hashed += done
    return hashed, next_nonce, hits


# --- Solo worker ---


def _fake_merkle_root(seed: bytes) -> str:
    return hashlib.sha256(seed).hexdigest()


def mining_worker(
    worker_id: int,
    worker_count: int,
    tip: dict,
    stop_flag: Any,
    total_hashes: Value,
    best_hash_zeros: Value,
    batch_size: int = 4096,
    pause_flag: Any = None,
) -> None:
    hasher = _load_worker_hasher(worker_id)
    nonce = worker_id
    merkle_round = 0
    local_best_zeros = 0
    block_hash = None
    header_key = None

    while not stop_flag.value:
        if pause_flag is not None and pause_flag.value:
            time.sleep(0.05)
            continue

        snapshot = tip.copy()
        if snapshot["hash"] != block_hash:
            block_hash = snapshot["hash"]
            nonce = worker_id
            merkle_round = 0
        block_bits = snapshot["bits"]
        timestamp = int(time.time())
        key = (block_hash, block_bits, timestamp, merkle_round)
        if key != header_key:
            seed = f"{block_hash}:{worker_id}:{merkle_round}:{WALLET_ADDRESS}".encode()
            merkle_root = _fake_merkle_root(seed)
            header = build_header(
                version=0x20000000,
                prev_hash_hex=block_hash,
                merkle_root_hex=merkle_root,
                timestamp=timestamp,
                bits=block_bits,
                nonce=0,
            )
            scan_header = _prepare_scan(hasher, header)
            header_key = key

        # Report either a jackpot or an improvement to the leading-zero record.
        # The scan uses inclusive targets, while solo check_hash is strict.
        record_target = 0
        if local_best_zeros < 64:
            record_target = (1 << (4 * (63 - local_best_zeros))) - 1
        scan_target = max(0, snapshot["target"] - 1, record_target).to_bytes(32, "big")
        count = min(batch_size, (MAX_NONCE - nonce) // worker_count + 1)
        hashed, nonce, hits = _scan_batch(scan_header, nonce, count, worker_count, scan_target)
        if nonce > MAX_NONCE:
            nonce = worker_id
            merkle_round += 1

        for _, hash_bytes in hits:
            hash_hex = hash_bytes[::-1].hex()
            zeros = len(hash_hex) - len(hash_hex.lstrip("0"))
            if zeros > local_best_zeros:
                local_best_zeros = zeros
                with best_hash_zeros.get_lock():
                    best_hash_zeros.value = max(best_hash_zeros.value, zeros)
            if check_hash(hash_bytes, snapshot["target"]):
                print(LOG_JACKPOT.format(worker=worker_id, hash=hash_hex))

        with total_hashes.get_lock():
            total_hashes.value += hashed


# --- Pool worker ---


@dataclass
class _JobState:
    job_id: str
    target_bytes: bytes = field(compare=False)
    extranonce2_size: int
    coinbase_prefix: bytes
    coinbase_suffix: bytes
    branch_bytes: list
    version_int: int
    prevhash_rev: bytes
    nbits: int
    base_ntime: int
    ntime_hex: str
    allow_ntime_roll: bool = False
    max_ntime_roll: int = 0

    @classmethod
    def from_snapshot(cls, snap: dict) -> Optional["_JobState"]:
        job_id = snap.get("job_id")
        if not job_id:
            return None
        extranonce2_size = int(snap.get("extranonce2_size", 4))
        share_target = int(snap["share_target"])
        prevhash = bytes.fromhex(snap["prevhash"])
        allow_ntime = bool(snap.get("allow_ntime_roll", False))
        max_ntime = int(snap.get("max_ntime_roll", 7000 if allow_ntime else 0)) if allow_ntime else 0
        return cls(
            job_id=job_id,
            target_bytes=share_target.to_bytes(32, "big"),
            extranonce2_size=extranonce2_size,
            coinbase_prefix=bytes.fromhex(snap["coinb1"] + snap["extranonce1"]),
            coinbase_suffix=bytes.fromhex(snap["coinb2"]),
            branch_bytes=[bytes.fromhex(branch) for branch in snap["merkle_branch"]],
            version_int=int(snap["version"], 16),
            prevhash_rev=b"".join(prevhash[i:i + 4][::-1] for i in range(0, len(prevhash), 4)),
            nbits=int(snap["nbits"], 16),
            base_ntime=int(snap["ntime"], 16),
            ntime_hex=snap["ntime"],
            allow_ntime_roll=allow_ntime,
            max_ntime_roll=max(0, max_ntime),
        )

    def build_header_for(self, extranonce2: bytes, ntime_offset: int = 0) -> tuple[bytes, str]:
        coinbase = self.coinbase_prefix + extranonce2 + self.coinbase_suffix
        merkle = _merkle_root(coinbase, self.branch_bytes)
        if ntime_offset == 0:
            ntime_int = self.base_ntime
            ntime_hex = self.ntime_hex
        else:
            ntime_int = (self.base_ntime + ntime_offset) & _UINT32_MAX
            ntime_hex = f"{ntime_int:08x}"
        header = (
            struct.pack("<I", self.version_int) + self.prevhash_rev + merkle
            + struct.pack("<III", ntime_int, self.nbits, 0)
        )
        return header, ntime_hex


def _merkle_root(coinbase: bytes, branch_bytes: list) -> bytes:
    root = double_sha256(coinbase)
    for branch in branch_bytes:
        root = double_sha256(root + branch)
    return root


def _scan_multi_lossless(
    hasher: NativeHasher,
    midstate: Any,
    tail: bytes,
    nonce_start: int,
    count: int,
    target_bytes: bytes,
    *,
    nthreads: int,
    impl: int | None,
    abort_flag: ct.c_int,
    max_hits: int,
) -> tuple[int, list[tuple[int, bytes]], bool]:
    """Run scan_threaded_multi and handle any rare hit-buffer saturation without losing hits."""
    hashed, hits = hasher.scan_threaded_multi(
        midstate,
        tail,
        nonce_start,
        count,
        target_bytes,
        nthreads=nthreads,
        impl=impl,
        abort_flag=abort_flag,
        max_hits=max_hits,
    )
    if abort_flag.value:
        return hashed, hits, True

    # Normal case: entire range completed without saturating the hit buffer.
    if len(hits) < max_hits or hashed >= count:
        return hashed, hits, False

    # Rare saturation case (e.g. very easy test target): finish chunk-by-chunk
    # single-threaded from nonce_start so no qualifying nonce is skipped or duplicated.
    all_hits: list[tuple[int, bytes]] = []
    seen_nonces: set[int] = set()
    cur = nonce_start
    rem = count
    extra_hashed = 0
    while rem > 0 and not abort_flag.value:
        chunk = min(rem, max_hits)
        done, chunk_hits = hasher.scan_threaded_multi(
            midstate,
            tail,
            cur,
            chunk,
            target_bytes,
            nthreads=1,
            impl=impl,
            abort_flag=abort_flag,
            max_hits=max_hits,
        )
        extra_hashed += done
        for found_nonce, found_hash in chunk_hits:
            if found_nonce not in seen_nonces:
                seen_nonces.add(found_nonce)
                all_hits.append((found_nonce, found_hash))
        cur += chunk
        rem -= chunk
    return max(hashed, extra_hashed), all_hits, bool(abort_flag.value)


def native_pool_mining_loop(
    hasher: NativeHasher,
    nthreads: int,
    job_channel: PoolJobChannel,
    on_hashes: Callable[[int], None],
    on_share: Callable[[dict], None],
    *,
    impl: int | None = None,
    batch_sizer: BatchSizer | None = None,
    on_stale_hits: Callable[[int], None] | None = None,
    max_hits: int = 256,
) -> None:
    """High-throughput pool mining loop spending nearly all time inside multi-threaded C scan."""
    sizer = batch_sizer or BatchSizer(align=max(1, nthreads) * 72)
    state: Optional[_JobState] = None
    local_version = -1
    local_clean_version = -1
    nonce = 0
    extranonce2_counter = 0
    extranonce2_limit = 1
    extranonce2_rolls = 0
    ntime_offset = 0
    extranonce2 = b""
    current_ntime_hex = ""
    midstate = None
    tail = b""
    need_rebuild = True

    while not job_channel.stopped:
        if state is None or job_channel.version != local_version or job_channel.abort_flag.value:
            version, clean_version, snapshot, stopped = job_channel.acquire_work()
            if stopped:
                break
            local_version = version
            local_clean_version = clean_version
            new_state = _JobState.from_snapshot(snapshot)
            if new_state is None:
                state = None
                time.sleep(0.01)
                continue
            if new_state != state:
                extranonce2_limit = 1 << (8 * new_state.extranonce2_size)
                extranonce2_counter = 0
                extranonce2_rolls = 0
                ntime_offset = 0
                nonce = 0
                need_rebuild = True
            state = new_state

        if need_rebuild:
            extranonce2 = extranonce2_counter.to_bytes(state.extranonce2_size, "big")
            header, current_ntime_hex = state.build_header_for(extranonce2, ntime_offset)
            midstate, tail = hasher.midstate_from_header(header)
            need_rebuild = False

        remaining_space = MAX_NONCE - nonce + 1
        count = min(max(1, sizer.batch_size()), remaining_space, _UINT32_MAX)

        t0 = time.monotonic()
        hashed, hits, aborted = _scan_multi_lossless(
            hasher,
            midstate,
            tail,
            nonce,
            count,
            state.target_bytes,
            nthreads=nthreads,
            impl=impl,
            abort_flag=job_channel.abort_flag,
            max_hits=max_hits,
        )
        elapsed = time.monotonic() - t0
        if hashed > 0:
            on_hashes(hashed)

        if job_channel.stopped:
            break

        if aborted or job_channel.is_stale(state.job_id, local_clean_version):
            if hits and on_stale_hits is not None:
                on_stale_hits(len(hits))
            continue

        sizer.observe(hashed, elapsed, aborted=False)

        for idx, (found_nonce, found_hash) in enumerate(hits):
            if job_channel.stopped:
                break
            if job_channel.is_stale(state.job_id, local_clean_version):
                if on_stale_hits is not None:
                    on_stale_hits(len(hits) - idx)
                break
            if not hash_meets_target(found_hash, state.target_bytes):
                continue
            on_share({
                "job_id": state.job_id,
                "extranonce2": extranonce2.hex(),
                "ntime": current_ntime_hex,
                "nonce": f"{found_nonce:08x}",
            })

        nonce += count
        if nonce > MAX_NONCE:
            extranonce2_counter = (extranonce2_counter + 1) % extranonce2_limit
            extranonce2_rolls += 1
            if extranonce2_rolls >= extranonce2_limit:
                extranonce2_rolls = 0
                if state.allow_ntime_roll and ntime_offset < state.max_ntime_roll:
                    ntime_offset += 1
            nonce = 0
            need_rebuild = True


def pool_mining_worker(
    worker_id: int,
    worker_count: int,
    job: Any,
    job_version: Any,
    stop_flag: Any,
    total_hashes: Value,
    share_queue: Queue,
    batch_size: int = 8192,
) -> None:
    hasher = _load_worker_hasher(worker_id)
    state: Optional[_JobState] = None
    local_version = -1
    nonce = worker_id
    extranonce2_counter = worker_id
    extranonce2_limit = 1
    extranonce2_rolls = 0
    ntime_offset = 0
    extranonce2 = b""
    current_ntime_hex = ""
    need_rebuild = True
    scan_header = None

    while not stop_flag.value:
        version = job_version.value
        if version != local_version:
            with job_version.get_lock():
                local_version = job_version.value
                snapshot = job.copy()
            new_state = _JobState.from_snapshot(snapshot)
            if new_state is not None and new_state != state:
                extranonce2_limit = 1 << (8 * new_state.extranonce2_size)
                extranonce2_counter = worker_id % extranonce2_limit
                extranonce2_rolls = 0
                ntime_offset = 0
                nonce = worker_id
                need_rebuild = True
            state = new_state
        if state is None:
            time.sleep(0.01)
            continue

        # Keep the coinbase and midstate fixed for each worker's nonce lane until wrap.
        if need_rebuild or scan_header is None:
            extranonce2 = extranonce2_counter.to_bytes(state.extranonce2_size, "big")
            header, current_ntime_hex = state.build_header_for(extranonce2, ntime_offset)
            scan_header = _prepare_scan(hasher, header)
            need_rebuild = False

        count = min(batch_size, (MAX_NONCE - nonce) // worker_count + 1)
        hashed, nonce, hits = _scan_batch(scan_header, nonce, count, worker_count, state.target_bytes)
        with total_hashes.get_lock():
            total_hashes.value += hashed
        for found_nonce, found_hash in hits:
            if stop_flag.value or job_version.value != local_version:
                break
            if not hash_meets_target(found_hash, state.target_bytes):
                continue
            share_queue.put({
                "job_id": state.job_id,
                "extranonce2": extranonce2.hex(),
                "ntime": current_ntime_hex,
                "nonce": f"{found_nonce:08x}",
            })

        if nonce > MAX_NONCE:
            extranonce2_counter = (extranonce2_counter + 1) % extranonce2_limit
            extranonce2_rolls += 1
            if extranonce2_rolls >= extranonce2_limit:
                extranonce2_rolls = 0
                if state.allow_ntime_roll and ntime_offset < state.max_ntime_roll:
                    ntime_offset += 1
            nonce = worker_id
            need_rebuild = True
