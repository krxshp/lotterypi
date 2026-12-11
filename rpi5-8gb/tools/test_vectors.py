"""Block-header, prevhash word-swap, and share-construction test vectors."""

import hashlib
import struct
import threading
import unittest
from multiprocessing import Value
from unittest.mock import Mock, patch

from lottery_miner.bitcoin import build_header, double_sha256, hash_meets_target
from lottery_miner.native_hash import NativeHashUnavailable, load_native_hasher
from lottery_miner.workers import _JobState, _merkle_root, pool_mining_worker

# Genesis block header vector from native/CONTRACT.md
GENESIS_HEADER_HEX = (
    "01000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
    "29ab5f49"
    "ffff001d"
    "1dac2b7c"
)
GENESIS_RAW_HASH_HEX = "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
GENESIS_DISPLAY_HASH_HEX = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
GENESIS_STRATUM_PREVHASH_HEX = "0a8ce26f72b3f1b646a2a6c14ff763ae65831e939c085ae10019d66800000000"
GENESIS_NONCE = 2083236893  # 0x7c2bac1d -> little-endian bytes 1dac2b7c

# Historical Bitcoin mainnet block 125552 (non-genesis 80-byte block header)
BLOCK_125552_HEADER_HEX = (
    "01000000"
    "81cd02ab7e569e8bcd9317e2fe99f2de44d49ab2b8851ba4a308000000000000"
    "e320b6c2fffc8d750423db8b1eb942ae710e951ed797f7affc8892b0f1fc122b"
    "c7f5d74d"
    "f2b9441a"
    "42a14695"
)
BLOCK_125552_RAW_HASH_HEX = "1dbd981fe6985776b644b173a4d0385ddc1aa2a829688d1e0000000000000000"
BLOCK_125552_DISPLAY_HASH_HEX = "00000000000000001e8d6829a8a21adc5d38d0a473b144b6765798e61f98bd1d"
BLOCK_125552_NONCE = 2504433986  # 0x9546a142 -> little-endian bytes 42a14695

# Additional non-zero prevhash from tools/test_native_hash.py
OTHER_STRATUM_PREVHASH_HEX = "4128bf630f57387b00e25b419d1bb77e667e4036a7d8fee80000015600000000"
OTHER_DISPLAY_HASH_HEX = "0000000000000156a7d8fee8667e40369d1bb77e00e25b410f57387b4128bf63"
OTHER_HEADER_PREVHASH_HEX = "63bf28417b38570f415be2007eb71b9d36407e66e8fed8a75601000000000000"


def _hashlib_double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _swap_stratum_prevhash(prevhash_hex: str) -> bytes:
    raw = bytes.fromhex(prevhash_hex)
    return b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))


class BlockVectorTests(unittest.TestCase):
    def test_genesis_header_hashlib(self):
        header = bytes.fromhex(GENESIS_HEADER_HEX)
        self.assertEqual(len(header), 80)
        self.assertEqual(struct.unpack("<I", header[76:80])[0], GENESIS_NONCE)
        self.assertEqual(header[76:80].hex(), "1dac2b7c")

        raw_digest = double_sha256(header)
        self.assertEqual(raw_digest.hex(), GENESIS_RAW_HASH_HEX)
        self.assertEqual(raw_digest[::-1].hex(), GENESIS_DISPLAY_HASH_HEX)
        self.assertTrue(hash_meets_target(raw_digest, bytes.fromhex(GENESIS_DISPLAY_HASH_HEX)))

    def test_genesis_header_native(self):
        try:
            hasher = load_native_hasher()
        except NativeHashUnavailable as exc:
            self.skipTest(str(exc))

        header = bytes.fromhex(GENESIS_HEADER_HEX)
        expected_raw = bytes.fromhex(GENESIS_RAW_HASH_HEX)
        self.assertEqual(hasher.sha256d_hash(header), expected_raw)

        midstate, tail = hasher.midstate_from_header(header)
        exact_target = bytes.fromhex(GENESIS_DISPLAY_HASH_HEX)
        for impl in hasher.available_impls():
            with self.subTest(impl=hasher.impl_name(impl)):
                self.assertEqual(hasher.sha256d_hash(header, impl=impl), expected_raw)
                hashed, found_nonce, found_digest = hasher.scan(
                    midstate, tail, GENESIS_NONCE - 3, 8, 1, exact_target, impl=impl,
                )
                self.assertEqual(found_nonce, GENESIS_NONCE)
                self.assertEqual(found_digest, expected_raw)
                self.assertGreaterEqual(hashed, 4)

                thashed, tnonce, tdigest = hasher.scan_threaded(
                    midstate, tail, GENESIS_NONCE - 11, 20, exact_target, nthreads=4, impl=impl,
                )
                self.assertGreater(thashed, 0)
                self.assertLessEqual(thashed, 20)
                self.assertEqual(tnonce, GENESIS_NONCE)
                self.assertEqual(tdigest, expected_raw)

    def test_block_125552_header_hashlib(self):
        header = bytes.fromhex(BLOCK_125552_HEADER_HEX)
        self.assertEqual(len(header), 80)
        self.assertEqual(struct.unpack("<I", header[76:80])[0], BLOCK_125552_NONCE)
        self.assertEqual(header[76:80].hex(), "42a14695")

        raw_digest = double_sha256(header)
        self.assertEqual(raw_digest.hex(), BLOCK_125552_RAW_HASH_HEX)
        self.assertEqual(raw_digest[::-1].hex(), BLOCK_125552_DISPLAY_HASH_HEX)
        self.assertTrue(hash_meets_target(raw_digest, bytes.fromhex(BLOCK_125552_DISPLAY_HASH_HEX)))

    def test_block_125552_header_native(self):
        try:
            hasher = load_native_hasher()
        except NativeHashUnavailable as exc:
            self.skipTest(str(exc))

        header = bytes.fromhex(BLOCK_125552_HEADER_HEX)
        expected_raw = bytes.fromhex(BLOCK_125552_RAW_HASH_HEX)
        exact_target = bytes.fromhex(BLOCK_125552_DISPLAY_HASH_HEX)
        midstate, tail = hasher.midstate_from_header(header)

        for impl in hasher.available_impls():
            with self.subTest(impl=hasher.impl_name(impl)):
                self.assertEqual(hasher.sha256d_hash(header, impl=impl), expected_raw)
                hashed, found_nonce, found_digest = hasher.scan(
                    midstate, tail, BLOCK_125552_NONCE - 5, 10, 1, exact_target, impl=impl,
                )
                self.assertEqual(found_nonce, BLOCK_125552_NONCE)
                self.assertEqual(found_digest, expected_raw)
                self.assertGreaterEqual(hashed, 6)

                thashed, tnonce, tdigest = hasher.scan_threaded(
                    midstate, tail, BLOCK_125552_NONCE - 13, 24, exact_target, nthreads=4, impl=impl,
                )
                self.assertGreater(thashed, 0)
                self.assertLessEqual(thashed, 24)
                self.assertEqual(tnonce, BLOCK_125552_NONCE)
                self.assertEqual(tdigest, expected_raw)

    def test_stratum_prevhash_word_swap_genesis_and_other(self):
        cases = [
            (GENESIS_STRATUM_PREVHASH_HEX, GENESIS_DISPLAY_HASH_HEX, GENESIS_RAW_HASH_HEX),
            (OTHER_STRATUM_PREVHASH_HEX, OTHER_DISPLAY_HASH_HEX, OTHER_HEADER_PREVHASH_HEX),
        ]
        for stratum_prevhash, display_hash, expected_header_prevhash in cases:
            with self.subTest(display_hash=display_hash):
                expected_bytes = bytes.fromhex(display_hash)[::-1]
                self.assertEqual(expected_bytes.hex(), expected_header_prevhash)
                self.assertEqual(_swap_stratum_prevhash(stratum_prevhash), expected_bytes)

                snap = {
                    "job_id": "prevhash-test",
                    "prevhash": stratum_prevhash,
                    "coinb1": "",
                    "coinb2": "",
                    "extranonce1": "",
                    "extranonce2_size": 4,
                    "merkle_branch": [],
                    "version": "20000000",
                    "nbits": "1d00ffff",
                    "ntime": "495fab29",
                    "share_target": (1 << 256) - 1,
                }
                state = _JobState.from_snapshot(snap)
                self.assertIsNotNone(state)
                self.assertEqual(state.prevhash_rev, expected_bytes)

                solo_header = build_header(
                    version=0x20000000,
                    prev_hash_hex=display_hash,
                    merkle_root_hex="00" * 32,
                    timestamp=0x495FAB29,
                    bits=0x1D00FFFF,
                    nonce=0,
                )
                self.assertEqual(solo_header[4:36], expected_bytes)

    def _build_share_vector(self):
        snapshot = {
            "job_id": "vec-job-1",
            "prevhash": GENESIS_STRATUM_PREVHASH_HEX,
            "coinb1": "0100000001" + "00" * 32 + "ffffffff0403010000",
            "extranonce1": "a1b2c3d4",
            "coinb2": "ffffffff0100f2052a0100000000000000",
            "merkle_branch": [],
            "version": "20000000",
            "nbits": "1d00ffff",
            "ntime": "65f0a1b2",
            "extranonce2_size": 4,
            "share_target": (1 << 256) - 1,
        }
        extranonce2 = b"\x00\x00\x00\x00"
        coinbase = (
            bytes.fromhex(snapshot["coinb1"])
            + bytes.fromhex(snapshot["extranonce1"])
            + extranonce2
            + bytes.fromhex(snapshot["coinb2"])
        )
        merkle = _hashlib_double_sha256(coinbase)
        prevhash_header = bytes.fromhex(GENESIS_DISPLAY_HASH_HEX)[::-1]
        base_header = (
            struct.pack("<I", int(snapshot["version"], 16))
            + prevhash_header
            + merkle
            + struct.pack("<III", int(snapshot["ntime"], 16), int(snapshot["nbits"], 16), 0)
        )

        # Pick the lowest digest in nonces 0..15 so a single known nonce meets the target.
        candidates = []
        for nonce in range(16):
            hdr = base_header[:76] + struct.pack("<I", nonce)
            digest = _hashlib_double_sha256(hdr)
            candidates.append((int.from_bytes(digest[::-1], "big"), nonce, digest))
        candidates.sort(key=lambda item: item[0])
        target_int, winning_nonce, winning_digest = candidates[0]
        _, miss_nonce, miss_digest = candidates[1]

        snapshot["share_target"] = target_int
        return snapshot, extranonce2, base_header, winning_nonce, winning_digest, miss_nonce, miss_digest

    def test_constructed_share_vector_hashlib(self):
        (
            snapshot,
            extranonce2,
            expected_base_header,
            winning_nonce,
            winning_digest,
            _miss_nonce,
            miss_digest,
        ) = self._build_share_vector()

        state = _JobState.from_snapshot(snapshot)
        self.assertIsNotNone(state)
        coinbase = state.coinbase_prefix + extranonce2 + state.coinbase_suffix
        merkle = _merkle_root(coinbase, state.branch_bytes)
        worker_header = (
            struct.pack("<I", state.version_int)
            + state.prevhash_rev
            + merkle
            + struct.pack("<III", state.base_ntime, state.nbits, 0)
        )
        self.assertEqual(worker_header, expected_base_header)

        self.assertTrue(hash_meets_target(winning_digest, state.target_bytes))
        self.assertFalse(hash_meets_target(miss_digest, state.target_bytes))

        # Run pool_mining_worker over the range and check the emitted share dict.
        version, stop, total = Value("i", 0), Value("b", False), Value("Q", 0)
        shares = []

        def on_share(share):
            shares.append(share)
            stop.value = True

        with patch("lottery_miner.workers._load_worker_hasher", return_value=None):
            exc_box: list[BaseException] = []

            def runner() -> None:
                try:
                    pool_mining_worker(
                        0, 1, dict(snapshot), version, stop, total, Mock(put=on_share), batch_size=16
                    )
                except BaseException as exc:
                    exc_box.append(exc)

            thread = threading.Thread(target=runner, daemon=True)
            thread.start()
            thread.join(timeout=5.0)
            if thread.is_alive():
                stop.value = True
                thread.join(timeout=2.0)
                self.fail("pool_mining_worker did not finish within 5.0s")
            if exc_box:
                raise exc_box[0]

        self.assertEqual(len(shares), 1)
        share = shares[0]
        self.assertEqual(
            share,
            {
                "job_id": "vec-job-1",
                "extranonce2": "00000000",
                "ntime": "65f0a1b2",
                "nonce": f"{winning_nonce:08x}",
            },
        )
        self.assertEqual(len(share["nonce"]), 8)
        self.assertEqual(share["nonce"], share["nonce"].lower())

    def test_constructed_share_vector_native(self):
        try:
            hasher = load_native_hasher()
        except NativeHashUnavailable as exc:
            self.skipTest(str(exc))

        (
            snapshot,
            _extranonce2,
            base_header,
            winning_nonce,
            winning_digest,
            _miss_nonce,
            _miss_digest,
        ) = self._build_share_vector()
        target_bytes = snapshot["share_target"].to_bytes(32, "big")
        midstate, tail = hasher.midstate_from_header(base_header)
        _hashed, found_nonce, found_digest = hasher.scan(midstate, tail, 0, 16, 1, target_bytes)
        self.assertEqual(found_nonce, winning_nonce)
        self.assertEqual(found_digest, winning_digest)


if __name__ == "__main__":
    unittest.main()
