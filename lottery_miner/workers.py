"""Solo and pool mining workers (multiprocessing)."""

import hashlib
import struct
import time
from dataclasses import dataclass
from multiprocessing import Queue, Value
from typing import Any, Optional

from lottery_miner.bitcoin import build_header, check_hash, double_sha256, hash_meets_target
from lottery_miner.config import WALLET_ADDRESS
from lottery_miner.messages import LOG_JACKPOT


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
) -> None:
    nonce = worker_id
    local_best_zeros = 0
    wallet_seed = WALLET_ADDRESS.encode()

    while not stop_flag.value:
        block_hash = tip["hash"]
        block_bits = tip["bits"]

        for _ in range(batch_size):
            if stop_flag.value:
                break

            merkle_root = _fake_merkle_root(f"{block_hash}:{nonce}:{wallet_seed.decode()}".encode())
            header = build_header(
                version=0x20000000,
                prev_hash_hex=block_hash,
                merkle_root_hex=merkle_root,
                timestamp=int(time.time()),
                bits=block_bits,
                nonce=nonce & 0xFFFFFFFF,
            )
            hash_bytes = double_sha256(header)
            nonce += worker_count

            hash_hex = hash_bytes[::-1].hex()
            zeros = 0
            for char in hash_hex:
                if char == "0":
                    zeros += 1
                else:
                    break
            if zeros > local_best_zeros:
                local_best_zeros = zeros

            if check_hash(hash_bytes, tip["target"]):
                print(LOG_JACKPOT.format(worker=worker_id, hash=hash_bytes[::-1].hex()))

        with total_hashes.get_lock():
            total_hashes.value += batch_size

        with best_hash_zeros.get_lock():
            if local_best_zeros > best_hash_zeros.value:
                best_hash_zeros.value = local_best_zeros


# --- Pool worker ---


@dataclass
class _JobState:
    job_id: str
    share_target: int
    target_bytes: bytes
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
        return cls(
            job_id=job_id,
            share_target=share_target,
            target_bytes=share_target.to_bytes(32, "big"),
            extranonce2_size=extranonce2_size,
            coinbase_prefix=bytes.fromhex(snap["coinb1"] + snap["extranonce1"]),
            coinbase_suffix=bytes.fromhex(snap["coinb2"]),
            branch_bytes=[bytes.fromhex(branch) for branch in snap["merkle_branch"]],
            version_int=int(snap["version"], 16),
            prevhash_rev=bytes.fromhex(snap["prevhash"])[::-1],
            nbits=int(snap["nbits"], 16),
            base_ntime=int(snap["ntime"], 16),
            ntime_hex=snap["ntime"],
        )


def _merkle_root(coinbase: bytes, branch_bytes: list) -> bytes:
    root = double_sha256(coinbase)
    for branch in branch_bytes:
        root = double_sha256(root + branch)
    return root


def _build_header_buf(buf: bytearray, version_int: int, prevhash_rev: bytes, merkle_root: bytes, ntime: int, nbits: int, nonce: int) -> bytes:
    buf[0:4] = struct.pack("<I", version_int)
    buf[4:36] = prevhash_rev
    buf[36:68] = merkle_root
    buf[68:80] = struct.pack("<III", ntime, nbits, nonce)
    return bytes(buf)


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
    extranonce2_counter = worker_id
    state: Optional[_JobState] = None
    local_version = -1

    while not stop_flag.value:
        version = job_version.value
        if version != local_version or state is None:
            state = _JobState.from_snapshot(dict(job))
            local_version = version
            if state is None:
                continue
            extranonce2_counter = worker_id

        extranonce2_hex_len = state.extranonce2_size * 2
        hashed = 0
        header_buf = bytearray(80)

        for i in range(batch_size):
            if i & 511 == 0:
                if stop_flag.value or job_version.value != local_version:
                    break

            extranonce2 = extranonce2_counter.to_bytes(state.extranonce2_size, "big")
            coinbase = state.coinbase_prefix + extranonce2 + state.coinbase_suffix
            merkle = _merkle_root(coinbase, state.branch_bytes)
            nonce = extranonce2_counter & 0xFFFFFFFF
            header = _build_header_buf(
                header_buf, state.version_int, state.prevhash_rev, merkle,
                state.base_ntime, state.nbits, nonce,
            )
            hash_bytes = double_sha256(header)

            if hash_meets_target(hash_bytes, state.target_bytes):
                share_queue.put({
                    "job_id": state.job_id,
                    "extranonce2": format(extranonce2_counter, f"0{extranonce2_hex_len}x"),
                    "ntime": state.ntime_hex,
                    "nonce": f"{nonce:08x}",
                })

            extranonce2_counter += worker_count
            hashed += 1

        if hashed:
            with total_hashes.get_lock():
                total_hashes.value += hashed
