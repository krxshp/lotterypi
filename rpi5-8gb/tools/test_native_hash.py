import struct
import threading
import unittest
from multiprocessing import Value
from unittest.mock import Mock, call, patch

from lottery_miner.bitcoin import double_sha256
from lottery_miner.native_hash import (
    IMPL_NEON,
    IMPL_NEON_HYBRID,
    IMPL_SCALAR,
    MAX_NONCE,
    NativeHashUnavailable,
    NativeHasher,
    load_native_hasher,
)
from lottery_miner.workers import (
    BatchSizer,
    PoolJobChannel,
    RollingHashrate,
    _JobState,
    _load_worker_hasher,
    _prepare_scan,
    _scan_batch,
    mining_worker,
    pool_mining_worker,
)


POOL_JOB = dict(
    job_id="abc", share_target=(1 << 256) - 1, coinb1="", coinb2="", extranonce1="",
    merkle_branch=[], version="20000000", nbits="1d00ffff", ntime="495fab29",
    prevhash="4128bf630f57387b00e25b419d1bb77e667e4036a7d8fee80000015600000000",
)


class HashScanTests(unittest.TestCase):
    def _run_with_timeout(self, fn, *args, stop_fn, timeout: float = 5.0, **kwargs) -> None:
        exc_box: list[BaseException] = []

        def runner() -> None:
            try:
                fn(*args, **kwargs)
            except BaseException as exc:
                exc_box.append(exc)

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        thread.join(timeout=timeout)
        if thread.is_alive():
            stop_fn()
            thread.join(timeout=2.0)
            self.fail(f"{fn.__name__} did not finish within {timeout:.1f}s")
        if exc_box:
            raise exc_box[0]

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

    def test_replay_neon8_suffix_before_wrapping(self):
        start = MAX_NONCE - 28
        scan = Mock(side_effect=[
            (8, start + 4, b"lane1"),
            (4, start + 20, b"lane5"),
            (2, MAX_NONCE, b"lane7"),
        ])
        target = bytes(32)
        self.assertEqual(
            _scan_batch(scan, start, 8, 4, target),
            (
                14,
                MAX_NONCE + 4,
                [(start + 4, b"lane1"), (start + 20, b"lane5"), (MAX_NONCE, b"lane7")],
            ),
        )
        self.assertEqual(scan.call_args_list, [
            call(start, 8, 4, target),
            call(start + 8, 6, 4, target),
            call(start + 24, 2, 4, target),
        ])

    def test_scan_batch_collects_multiple_hits_in_group(self):
        header = bytes(range(80))
        expected = [
            (nonce, double_sha256(header[:76] + struct.pack("<I", nonce)))
            for nonce in range(16)
        ]
        ordered = sorted(expected, key=lambda item: int.from_bytes(item[1][::-1], "big"))
        # Target satisfied by the 4 lowest hashes across the 16-nonce range.
        target = ordered[3][1][::-1]
        expected_hits = [
            item for item in expected
            if int.from_bytes(item[1][::-1], "big") <= int.from_bytes(target, "big")
        ]
        self.assertEqual(len(expected_hits), 4)

        def collect_all(scan_fn):
            nonce = 0
            hits = []
            while nonce < 16:
                _, nonce, batch_hits = _scan_batch(scan_fn, nonce, 16 - nonce, 1, target)
                hits.extend(batch_hits)
            return hits

        self.assertEqual(collect_all(_prepare_scan(None, header)), expected_hits)
        try:
            hasher = load_native_hasher()
        except NativeHashUnavailable:
            return
        self.assertEqual(collect_all(_prepare_scan(hasher, header)), expected_hits)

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
            self._run_with_timeout(
                pool_mining_worker,
                3,
                4,
                job,
                version,
                stop,
                total,
                Mock(put=submit),
                stop_fn=lambda: setattr(stop, "value", True),
                batch_size=1,
            )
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
            self._run_with_timeout(
                mining_worker,
                3,
                4,
                tip,
                stop,
                total,
                zeros,
                stop_fn=lambda: setattr(stop, "value", True),
            )
        self.assertEqual([entry[1:] for entry in calls], [(3, 2, 4), (3, 2, 4)])
        self.assertNotEqual(calls[0][0][36:68], calls[1][0][36:68])
        self.assertEqual(total.value, 4)

    def test_batch_sizer_calibrates_from_measured_rate_and_respects_bounds(self):
        sizer = BatchSizer(target_seconds=1.0, min_seconds=0.5, max_seconds=2.0, align=288)
        initial = sizer.batch_size()
        self.assertGreater(initial, 0)
        # Simulated Pi 4 NEON rate: 5,000,000 H/s on calibration batch.
        updated = sizer.observe(initial, initial / 5_000_000.0)
        self.assertGreaterEqual(updated, 4_500_000)
        self.assertLessEqual(updated, 5_500_000)
        self.assertEqual(updated % 288, 0)
        # Aborted micro-batch does not disturb calibrated batch size.
        self.assertEqual(sizer.observe(100, 0.001, aborted=True), updated)

        # Simulated Pi 5 crypto rate (75 MH/s) with a small initial batch (< 5 ms elapsed)
        # must still scale up cleanly instead of stalling at initial_batch_size.
        pi5_sizer = BatchSizer(target_seconds=2.0, min_seconds=0.5, max_seconds=4.0,
                               initial_batch_size=262_144, align=288)
        pi5_updated = pi5_sizer.observe(262_144, 262_144 / 75_000_000.0)
        self.assertGreaterEqual(pi5_updated, 140_000_000)
        self.assertLessEqual(pi5_updated, 160_000_000)
        self.assertEqual(pi5_updated % 288, 0)

        # Ultra-fast sub-0.5 ms batch steps up instead of stalling.
        tiny_sizer = BatchSizer(initial_batch_size=65_536, align=288)
        self.assertGreater(tiny_sizer.observe(65_536, 0.0001), 65_536)

        fixed = BatchSizer(fixed_batch_size=123_456)
        self.assertEqual(fixed.batch_size(), 123_456)
        self.assertEqual(fixed.observe(123_456, 0.01), 123_456)

        with patch("lottery_miner.workers.MAX_NONCE", 0):
            small_fixed = BatchSizer(fixed_batch_size=1)
            self.assertEqual(small_fixed.batch_size(), 1)
            auto_sizer = BatchSizer(initial_batch_size=64, min_batch_size=1, align=1)
            self.assertGreaterEqual(auto_sizer.batch_size(), 1)
            state = _JobState.from_snapshot(dict(POOL_JOB, allow_ntime_roll=True, max_ntime_roll=10))
            assert state is not None
            _, rolled_ntime = state.build_header_for(b"\x00\x00\x00\x00", ntime_offset=1)
            self.assertEqual(rolled_ntime, "495fab2a")

    def test_resolve_impl_names_and_fallback_validation(self):
        fake = NativeHasher.__new__(NativeHasher)
        fake._impl = IMPL_NEON
        fake.available_impls = lambda: [IMPL_SCALAR, IMPL_NEON, IMPL_NEON_HYBRID]
        fake.impl_name = lambda i: {0: "scalar", 1: "NEON", 2: "crypto", 3: "NEON+scalar"}.get(i, "unknown")

        self.assertEqual(fake.resolve_impl(None), IMPL_NEON)
        self.assertEqual(fake.resolve_impl("auto"), IMPL_NEON)
        self.assertEqual(fake.resolve_impl("scalar"), IMPL_SCALAR)
        self.assertEqual(fake.resolve_impl("neon"), IMPL_NEON)
        self.assertEqual(fake.resolve_impl("neon+scalar"), IMPL_NEON_HYBRID)
        self.assertEqual(fake.resolve_impl("hybrid"), IMPL_NEON_HYBRID)
        with self.assertRaises(ValueError):
            fake.resolve_impl("crypto")
        with self.assertRaises(ValueError):
            fake.resolve_impl("bogus-backend")

    def test_crypto_variant_name_optional_symbol(self):
        fake_without = NativeHasher.__new__(NativeHasher)
        fake_without._library = object()
        self.assertIsNone(fake_without.crypto_variant_name())

        class _LibWithVariant:
            def sha256d_crypto_variant_name(self):
                return b"3way-asm-s36"

        fake_with = NativeHasher.__new__(NativeHasher)
        fake_with._library = _LibWithVariant()
        self.assertEqual(fake_with.crypto_variant_name(), "3way-asm-s36")

    def test_native_scan_threaded_multi_when_available(self):
        try:
            hasher = load_native_hasher()
        except NativeHashUnavailable as exc:
            self.skipTest(str(exc))
        header = bytes(range(80))
        midstate, tail = hasher.midstate_from_header(header)
        expected = [
            (nonce, double_sha256(header[:76] + struct.pack("<I", nonce)))
            for nonce in range(24)
        ]
        ordered = sorted(expected, key=lambda item: int.from_bytes(item[1][::-1], "big"))
        target = ordered[4][1][::-1]
        expected_hits = [
            item for item in expected
            if int.from_bytes(item[1][::-1], "big") <= int.from_bytes(target, "big")
        ]
        for impl in hasher.available_impls():
            with self.subTest(impl=hasher.impl_name(impl)):
                hashed, hits = hasher.scan_threaded_multi(
                    midstate, tail, 0, 24, target, nthreads=4, impl=impl,
                )
                self.assertEqual(hashed, 24)
                self.assertEqual(hits, expected_hits)


if __name__ == "__main__":
    unittest.main()
