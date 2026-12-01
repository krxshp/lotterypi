import struct
import unittest
from multiprocessing import Value
from unittest.mock import Mock, call, patch

from lottery_miner.bitcoin import double_sha256
from lottery_miner.native_hash import MAX_NONCE, NativeHashUnavailable, load_native_hasher
from lottery_miner.workers import _JobState, _load_worker_hasher, _prepare_scan, _scan_batch
from lottery_miner.workers import mining_worker, pool_mining_worker


POOL_JOB = dict(
    job_id="abc", share_target=(1 << 256) - 1, coinb1="", coinb2="", extranonce1="",
    merkle_branch=[], version="20000000", nbits="1d00ffff", ntime="495fab29",
    prevhash="4128bf630f57387b00e25b419d1bb77e667e4036a7d8fee80000015600000000",
)


class HashScanTests(unittest.TestCase):
    def test_hashlib_fallback(self):
        with patch("lottery_miner.workers.load_native_hasher", side_effect=NativeHashUnavailable):
            hasher = _load_worker_hasher(0)
        self.assertIsNone(hasher)
        header = bytes(range(80))
        scan = _prepare_scan(hasher, header)
        expected = double_sha256(header[:76] + struct.pack("<I", MAX_NONCE))
        self.assertEqual(scan(MAX_NONCE, 1, 4, expected[::-1]), (1, MAX_NONCE, expected))
        self.assertEqual(scan(MAX_NONCE, 1, 4, bytes(32)), (1, None, None))

    def test_native_digest_and_max_nonce(self):
        try:
            hasher = load_native_hasher()
        except NativeHashUnavailable as exc:
            self.skipTest(str(exc))
        for size in (0, 55, 56, 63, 64, 65, 80, 129):
            data = bytes(range(size))
            self.assertEqual(hasher.sha256d_hash(data), double_sha256(data))
        header = bytes(range(80))
        scan = _prepare_scan(hasher, header)
        expected = double_sha256(header[:76] + struct.pack("<I", MAX_NONCE))
        self.assertEqual(scan(MAX_NONCE, 1, 4, expected[::-1]), (1, MAX_NONCE, expected))
        self.assertEqual(scan(MAX_NONCE, 1, 4, b"\xff" * 32), (1, MAX_NONCE, expected))
        self.assertEqual(scan(MAX_NONCE - 12, 4, 4, bytes(32)), (4, None, None))
        with self.assertRaises(ValueError):
            scan(MAX_NONCE - 12, 5, 4, bytes(32))

    def test_replay_neon_suffix_before_wrapping(self):
        start = MAX_NONCE - 12
        scan = Mock(side_effect=[
            (4, start, b"first"),
            (2, start + 8, b"second"),
            (1, MAX_NONCE, b"last"),
        ])
        target = bytes(32)
        self.assertEqual(
            _scan_batch(scan, start, 4, 4, target),
            (7, MAX_NONCE + 4, [(start, b"first"), (start + 8, b"second"), (MAX_NONCE, b"last")]),
        )
        self.assertEqual(scan.call_args_list, [
            call(start, 4, 4, target),
            call(start + 4, 3, 4, target),
            call(MAX_NONCE, 1, 4, target),
        ])

    def test_stratum_prevhash_word_order(self):
        state = _JobState.from_snapshot(POOL_JOB)
        self.assertEqual(
            state.prevhash_rev.hex(),
            "63bf28417b38570f415be2007eb71b9d36407e66e8fed8a75601000000000000",
        )
        self.assertEqual(state, _JobState.from_snapshot(dict(POOL_JOB, share_target=2)))
        self.assertNotEqual(state, _JobState.from_snapshot(dict(POOL_JOB, ntime="495fab30")))

    def test_pool_preserves_lane_on_target_update_and_wraps(self):
        job = dict(POOL_JOB)
        version, stop, total = Value("i", 0), Value("b", False), Value("Q", 0)
        shares = []

        def submit(share):
            shares.append((share["extranonce2"], share["nonce"]))
            if len(shares) == 1:
                job["share_target"] -= 1
                version.value += 1
            if len(shares) == 3:
                stop.value = True

        with patch("lottery_miner.workers._load_worker_hasher", return_value=None), \
                patch("lottery_miner.workers.MAX_NONCE", 7):
            pool_mining_worker(3, 4, job, version, stop, total, Mock(put=submit), batch_size=1)
        self.assertEqual(shares, [
            ("00000003", "00000003"), ("00000003", "00000007"), ("00000004", "00000003"),
        ])
        self.assertEqual(total.value, 3)

    def test_solo_wrap_changes_merkle_and_resets_lane(self):
        stop, total, zeros = Value("b", False), Value("Q", 0), Value("i", 0)
        tip = dict(hash="00" * 32, bits=0x1d00ffff, target=1)
        calls = []

        def prepare(hasher, header):
            def scan(nonce, count, stride, target):
                calls.append((header, nonce, count, stride))
                if len(calls) == 2:
                    stop.value = True
                return count, None, None
            return scan

        with patch("lottery_miner.workers._load_worker_hasher", return_value=None), \
                patch("lottery_miner.workers._prepare_scan", side_effect=prepare), \
                patch("lottery_miner.workers.MAX_NONCE", 7), \
                patch("lottery_miner.workers.time.time", return_value=123):
            mining_worker(3, 4, tip, stop, total, zeros)
        self.assertEqual([entry[1:] for entry in calls], [(3, 2, 4), (3, 2, 4)])
        self.assertNotEqual(calls[0][0][36:68], calls[1][0][36:68])
        self.assertEqual(total.value, 4)


if __name__ == "__main__":
    unittest.main()
