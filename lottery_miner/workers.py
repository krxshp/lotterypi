"""Solo and pool mining workers (multiprocessing)."""

import hashlib
import struct
import time
from dataclasses import dataclass, field
from functools import partial
from multiprocessing import Queue, Value
from typing import Any, Optional

from lottery_miner.bitcoin import build_header, check_hash, double_sha256, hash_meets_target
from lottery_miner.config import WALLET_ADDRESS
from lottery_miner.messages import LOG_JACKPOT
from lottery_miner.native_hash import (
    MAX_NONCE,
    NativeHashUnavailable,
    NativeHasher,
    load_native_hasher,
)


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

    @classmethod
    def from_snapshot(cls, snap: dict) -> Optional["_JobState"]:
        job_id = snap.get("job_id")
        if not job_id:
            return None
        extranonce2_size = int(snap.get("extranonce2_size", 4))
        share_target = int(snap["share_target"])
        prevhash = bytes.fromhex(snap["prevhash"])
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
        )


def _merkle_root(coinbase: bytes, branch_bytes: list) -> bytes:
    root = double_sha256(coinbase)
    for branch in branch_bytes:
        root = double_sha256(root + branch)
    return root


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
                nonce = worker_id
            state = new_state
        if state is None:
            time.sleep(0.01)
            continue

        # Keep the coinbase and midstate fixed for each worker's nonce lane.
        if nonce == worker_id:
            extranonce2 = extranonce2_counter.to_bytes(state.extranonce2_size, "big")
            coinbase = state.coinbase_prefix + extranonce2 + state.coinbase_suffix
            merkle = _merkle_root(coinbase, state.branch_bytes)
            header = (
                struct.pack("<I", state.version_int) + state.prevhash_rev + merkle
                + struct.pack("<III", state.base_ntime, state.nbits, 0)
            )
            scan_header = _prepare_scan(hasher, header)

        count = min(batch_size, (MAX_NONCE - nonce) // worker_count + 1)
        hashed, nonce, hits = _scan_batch(scan_header, nonce, count, worker_count, state.target_bytes)
        with total_hashes.get_lock():
            total_hashes.value += hashed
        for found_nonce, _ in hits:
            if stop_flag.value or job_version.value != local_version:
                break
            share_queue.put({
                "job_id": state.job_id,
                "extranonce2": extranonce2.hex(),
                "ntime": state.ntime_hex,
                "nonce": f"{found_nonce:08x}",
            })

        if nonce > MAX_NONCE:
            extranonce2_counter = (extranonce2_counter + 1) % extranonce2_limit
            nonce = worker_id
