"""Software-only tests for OLED rendering, NeoPixel status hooks, and status contracts."""

import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lottery_miner.config import TEMP_WARN_C
from lottery_miner.display import _draw_screen, render_oled_frame
from lottery_miner.messages import (
    OLED_DEVICE_NAME,
    OLED_HOT_PREFIX,
    OLED_PAUSED,
    OLED_SHARES_LABEL,
    OLED_THERMAL,
    OLED_TITLE,
)
from lottery_miner.miner import LotteryMiner
from lottery_miner.neopixel_ring import (
    _frame,
    _neo_live_stats,
    map_status_to_neo_stats,
    step_ring_state,
)
from lottery_miner.pool_miner import PoolMiner
from lottery_miner.status import StatusStore
from lottery_miner.stratum import StratumClient
from lottery_miner.system import PiStats


class FakeDevice:
    """Minimal in-memory OLED device stub."""

    def __init__(self, width: int = 128, height: int = 64) -> None:
        self.bounding_box = (0, 0, width - 1, height - 1)


class FakeDraw:
    """Recorder for PIL/luma draw calls used by _draw_screen."""

    def __init__(self) -> None:
        self.rectangles: list[tuple] = []
        self.texts: list[tuple[tuple[int, int], str, int]] = []

    def rectangle(self, xy, outline=0, fill=0) -> None:
        self.rectangles.append((xy, outline, fill))

    def text(self, xy, text: str, fill=255) -> None:
        self.texts.append((xy, text, fill))

    @property
    def lines(self) -> list[str]:
        return [entry[1] for entry in self.texts]


class OledDisplayTests(unittest.TestCase):
    def test_draw_screen_normal_frame(self):
        device = FakeDevice()
        draw = FakeDraw()

        _draw_screen(draw, device, hash_rate_khs=123.45, temp_c=54.2, shares=7)

        self.assertEqual(draw.rectangles, [(device.bounding_box, 0, 0)])
        self.assertEqual(draw.lines[0], OLED_TITLE)
        self.assertEqual(draw.lines[1], "54.2 C")
        self.assertNotIn(OLED_HOT_PREFIX, draw.lines[1])
        self.assertEqual(draw.lines[2], "123.45 kH/s")
        self.assertIn(f"{OLED_SHARES_LABEL} 7", draw.lines[3])
        self.assertIn(OLED_DEVICE_NAME, draw.lines[3])

    def test_draw_screen_hot_prefix_at_and_above_warn(self):
        for temp in (TEMP_WARN_C, TEMP_WARN_C + 4.5):
            device = FakeDevice()
            draw = FakeDraw()
            _draw_screen(draw, device, hash_rate_khs=88.0, temp_c=temp, shares=2)
            self.assertEqual(draw.lines[1], f"{OLED_HOT_PREFIX} {temp:.1f} C")
            self.assertEqual(draw.lines[2], "88.00 kH/s")

    def test_draw_screen_paused_line(self):
        device = FakeDevice()
        draw = FakeDraw()

        _draw_screen(
            draw,
            device,
            hash_rate_khs=99.9,
            temp_c=48.0,
            shares=3,
            paused=True,
            thermal=False,
        )

        self.assertEqual(draw.lines[1], "48.0 C")
        self.assertEqual(draw.lines[2], OLED_PAUSED)
        self.assertNotIn("kH/s", "\n".join(draw.lines))
        self.assertIn(f"{OLED_SHARES_LABEL} 3", draw.lines[3])

    def test_draw_screen_thermal_pause_line(self):
        device = FakeDevice()
        draw = FakeDraw()

        _draw_screen(
            draw,
            device,
            hash_rate_khs=0.0,
            temp_c=TEMP_WARN_C + 2.0,
            shares=4,
            paused=True,
            thermal=True,
        )

        self.assertTrue(draw.lines[1].startswith(f"{OLED_HOT_PREFIX} "))
        self.assertEqual(draw.lines[2], OLED_THERMAL)
        self.assertNotIn("kH/s", "\n".join(draw.lines))
        self.assertIn(f"{OLED_SHARES_LABEL} 4", draw.lines[3])

    def test_render_oled_frame_from_live_stats_and_temp_fallback(self):
        device = FakeDevice()
        draw = FakeDraw()

        render_oled_frame(
            draw,
            device,
            {
                "hps": 456_780.0,
                "temp_c": 61.5,
                "shares": 12,
                "paused": False,
                "thermal_pause": False,
            },
        )
        self.assertEqual(draw.lines[1], "61.5 C")
        self.assertEqual(draw.lines[2], "456.78 kH/s")
        self.assertIn(f"{OLED_SHARES_LABEL} 12", draw.lines[3])

        draw_fallback = FakeDraw()
        with patch(
            "lottery_miner.display.get_pi_stats",
            return_value=PiStats(cpu_temp_c=58.3),
        ):
            render_oled_frame(
                draw_fallback,
                device,
                {"hps": 100_000.0, "temp_c": 0.0, "shares": 1},
            )
        self.assertEqual(draw_fallback.lines[1], "58.3 C")
        self.assertEqual(draw_fallback.lines[2], "100.00 kH/s")


class NeoPixelStatusTests(unittest.TestCase):
    def test_map_status_to_neo_stats_active_and_hot(self):
        cool = map_status_to_neo_stats(
            {
                "hashes_per_second": 250_000.5,
                "cpu_temp_c": TEMP_WARN_C - 5.0,
                "mining_paused": False,
                "pool_shares_accepted": 9,
            }
        )
        self.assertEqual(cool["hps"], 250_000.5)
        self.assertEqual(cool["temp_c"], TEMP_WARN_C - 5.0)
        self.assertEqual(cool["shares"], 9)
        self.assertFalse(cool["paused"])
        self.assertFalse(cool["hot"])

        hot = map_status_to_neo_stats(
            {
                "hashes_per_second": 210_000.0,
                "cpu_temp_c": TEMP_WARN_C,
                "mining_paused": False,
                "pool_shares_accepted": 10,
            }
        )
        self.assertTrue(hot["hot"])
        self.assertEqual(hot["temp_c"], TEMP_WARN_C)
        self.assertEqual(hot["shares"], 10)

    def test_map_status_to_neo_stats_paused_zeroes_hps(self):
        paused = map_status_to_neo_stats(
            {
                "hashes_per_second": 180_000.0,
                "cpu_temp_c": 49.5,
                "mining_paused": True,
                "pool_shares_accepted": 5,
            }
        )
        self.assertEqual(paused["hps"], 0.0)
        self.assertEqual(paused["temp_c"], 49.5)
        self.assertEqual(paused["shares"], 5)
        self.assertTrue(paused["paused"])
        self.assertFalse(paused["hot"])

    def test_neo_live_stats_reads_status_json_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            status_path = Path(tmpdir) / "status.json"
            status_path.write_text(
                json.dumps(
                    {
                        "hashes_per_second": 312_500.0,
                        "cpu_temp_c": TEMP_WARN_C + 1.5,
                        "mining_paused": False,
                        "pool_shares_accepted": 4,
                    }
                ),
                encoding="utf-8",
            )
            mapped = _neo_live_stats(status_file=status_path)
            self.assertEqual(mapped["hps"], 312_500.0)
            self.assertEqual(mapped["temp_c"], TEMP_WARN_C + 1.5)
            self.assertEqual(mapped["shares"], 4)
            self.assertFalse(mapped["paused"])
            self.assertTrue(mapped["hot"])

            missing = _neo_live_stats(status_file=Path(tmpdir) / "missing.json")
            self.assertEqual(missing["hps"], 0.0)
            self.assertEqual(missing["temp_c"], 0.0)
            self.assertEqual(missing["shares"], 0)
            self.assertFalse(missing["hot"])

    def test_step_ring_state_hot_flag_and_share_pulse(self):
        hot, last_shares, pulse = step_ring_state(
            {"temp_c": TEMP_WARN_C - 10.0, "shares": 0},
            last_shares=0,
            share_pulse=0.0,
        )
        self.assertFalse(hot)
        self.assertEqual(last_shares, 0)
        self.assertEqual(pulse, 0.0)

        # Accepting a new share spikes the pulse and updates last_shares.
        hot, last_shares, pulse = step_ring_state(
            {"temp_c": TEMP_WARN_C + 1.0, "shares": 1},
            last_shares=last_shares,
            share_pulse=pulse,
        )
        self.assertTrue(hot)
        self.assertEqual(last_shares, 1)
        self.assertAlmostEqual(pulse, 0.92, places=6)

        # Next tick without a new share decays the pulse.
        hot2, last_shares2, pulse2 = step_ring_state(
            {"temp_c": TEMP_WARN_C - 2.0, "shares": 1},
            last_shares=last_shares,
            share_pulse=pulse,
        )
        self.assertFalse(hot2)
        self.assertEqual(last_shares2, 1)
        self.assertAlmostEqual(pulse2, 0.92 * 0.92, places=6)

    def test_frame_generates_valid_rgb_without_hardware(self):
        cool_frame = _frame(1.0, 16, hot=False, share_pulse=0.0)
        hot_frame = _frame(1.0, 16, hot=True, share_pulse=0.0)
        pulse_frame = _frame(1.0, 16, hot=False, share_pulse=0.9)

        for frame in (cool_frame, hot_frame, pulse_frame):
            self.assertEqual(len(frame), 16)
            for r, g, b in frame:
                self.assertTrue(0 <= r <= 255)
                self.assertTrue(0 <= g <= 255)
                self.assertTrue(0 <= b <= 255)

        self.assertNotEqual(cool_frame, hot_frame)
        self.assertNotEqual(cool_frame, pulse_frame)


class StatusContractTests(unittest.TestCase):
    def test_status_store_default_snapshot_has_display_and_ring_fields(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = StatusStore(Path(tmpdir) / "status.json")
            snap = store.snapshot()
            for field in (
                "hashes_per_second",
                "cpu_temp_c",
                "mining_paused",
                "pool_shares_accepted",
            ):
                self.assertIn(field, snap)

    def test_pool_miner_status_and_oled_contract(self):
        client = StratumClient("127.0.0.1", 0, "worker.1", "x")
        client.shares_accepted = 6

        miner = PoolMiner.__new__(PoolMiner)
        miner._running = True
        miner._hostname = "test-pi"
        miner._start_time = time.monotonic()
        miner._current_hps = 285_400.0
        miner._cpu_temp_c = 63.4
        miner._temp_throttled = False
        miner._mining_active = True
        miner._local_ipv4 = "127.0.0.1"
        miner._total_hashes = None
        miner._display_shares = 0
        miner._stratum = client
        miner._pool_stats = {
            "pool_connected": True,
            "pool_authorized": True,
            "pool_difficulty": 2.0,
            "pool_shares_accepted": 6,
            "pool_shares_rejected": 0,
            "pool_shares_stale": 0,
            "pool_error": "",
            "pool_job_id": "job-1",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            status_path = Path(tmpdir) / "status.json"
            miner._store = StatusStore(status_path)
            with patch("lottery_miner.pool_miner.is_paused", return_value=False), \
                    patch("lottery_miner.pool_miner.is_thermal_pause", return_value=False), \
                    patch("lottery_miner.pool_miner.is_oled_enabled", return_value=False), \
                    patch("lottery_miner.pool_miner.is_neo_enabled", return_value=False), \
                    patch(
                        "lottery_miner.pool_miner.get_pi_stats",
                        return_value=PiStats(cpu_temp_c=63.4),
                    ):
                miner._publish()
                snap = miner._store.snapshot()
                self.assertEqual(snap["hashes_per_second"], 285_400.0)
                self.assertEqual(snap["cpu_temp_c"], 63.4)
                self.assertEqual(snap["pool_shares_accepted"], 6)
                self.assertFalse(snap["mining_paused"])

                # NeoPixel hook reads the published status.json directly.
                neo_stats = _neo_live_stats(status_file=status_path)
                self.assertEqual(neo_stats["hps"], 285_400.0)
                self.assertEqual(neo_stats["temp_c"], 63.4)
                self.assertEqual(neo_stats["shares"], 6)
                self.assertFalse(neo_stats["hot"])

                # OLED renders from PoolMiner._get_metrics() directly.
                draw = FakeDraw()
                render_oled_frame(draw, FakeDevice(), miner._get_metrics())
                self.assertEqual(draw.lines[1], "63.4 C")
                self.assertEqual(draw.lines[2], "285.40 kH/s")
                self.assertIn(f"{OLED_SHARES_LABEL} 6", draw.lines[3])

    def test_solo_miner_status_and_oled_contract(self):
        miner = LotteryMiner.__new__(LotteryMiner)
        miner._running = True
        miner._hostname = "test-pi"
        miner._start_time = time.monotonic()
        miner._current_hps = 175_250.0
        miner._cpu_temp_c = 59.8
        miner._temp_throttled = False
        miner._total_hashes = SimpleNamespace(value=10_000)
        miner._best_hash_zeros = SimpleNamespace(value=12)

        with tempfile.TemporaryDirectory() as tmpdir:
            status_path = Path(tmpdir) / "status.json"
            miner._store = StatusStore(status_path)
            with patch("lottery_miner.miner.is_paused", return_value=False), \
                    patch(
                        "lottery_miner.miner.get_pi_stats",
                        return_value=PiStats(cpu_temp_c=59.8),
                    ):
                miner._publish()
                snap = miner._store.snapshot()
                self.assertEqual(snap["hashes_per_second"], 175_250.0)
                self.assertEqual(snap["cpu_temp_c"], 59.8)
                self.assertFalse(snap["mining_paused"])

                neo_stats = _neo_live_stats(status_file=status_path)
                self.assertEqual(neo_stats["hps"], 175_250.0)
                self.assertEqual(neo_stats["temp_c"], 59.8)
                self.assertFalse(neo_stats["hot"])

                draw = FakeDraw()
                render_oled_frame(draw, FakeDevice(), miner._get_metrics())
                self.assertEqual(draw.lines[1], "59.8 C")
                self.assertEqual(draw.lines[2], "175.25 kH/s")


if __name__ == "__main__":
    unittest.main()
