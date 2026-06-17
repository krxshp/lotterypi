"""Low-level Bitcoin hashing helpers — the math behind each lottery ticket."""

import hashlib
import struct
from typing import Optional

_sha256 = hashlib.sha256


def double_sha256(data: bytes) -> bytes:
    return _sha256(_sha256(data).digest()).digest()


def hash_to_int(hash_bytes: bytes) -> int:
    return int.from_bytes(hash_bytes[::-1], "big")


def hash_meets_target(hash_bytes: bytes, target_bytes: bytes) -> bool:
    """Compare hash to pool target without allocating a 256-bit integer."""
    for i in range(32):
        hb = hash_bytes[31 - i]
        tb = target_bytes[i]
        if hb != tb:
            return hb < tb
    return True


def compact_to_target(bits: int) -> int:
    exponent = bits >> 24
    coefficient = bits & 0xFFFFFF
    if exponent <= 3:
        return coefficient >> (8 * (3 - exponent))
    return coefficient << (8 * (exponent - 3))


def build_header(
    version: int,
    prev_hash_hex: str,
    merkle_root_hex: str,
    timestamp: int,
    bits: int,
    nonce: int,
) -> bytes:
    prev_hash = bytes.fromhex(prev_hash_hex)[::-1]
    merkle_root = bytes.fromhex(merkle_root_hex)[::-1]
    return struct.pack(
        "<I",
        version,
    ) + prev_hash + merkle_root + struct.pack("<III", timestamp, bits, nonce)


def check_hash(hash_bytes: bytes, target: int) -> bool:
    return hash_to_int(hash_bytes) < target


def format_hash_rate(hps: float) -> str:
    if hps >= 1_000_000:
        return f"{hps / 1_000_000:.2f} MH/s"
    if hps >= 1_000:
        return f"{hps / 1_000:.2f} kH/s"
    return f"{hps:.1f} H/s"


def format_odds(hashes: int, target: int) -> str:
    """Turn raw math into something a human can skim."""
    max_hash = 1 << 256
    if target <= 0:
        return "still calculating..."
    odds = max_hash // target
    if hashes == 0:
        return f"1 in {odds:,} (haven't started yet)"
    progress = (hashes / odds) * 100
    if progress < 0.0001:
        return f"1 in {odds:,} (a tiny fraction of one ticket so far)"
    return f"1 in {odds:,} ({progress:.6f}% of one ticket)"
