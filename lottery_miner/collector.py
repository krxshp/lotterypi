"""
The savings jar — tracks how many lottery tickets you've tried and what they'd be worth.

This is for fun and motivation, not real accounting. Pi earnings are tiny either way.
"""

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from lottery_miner.config import BTC_USD, GOAL_USD, GOAL_YEARS
from lottery_miner.messages import JAR_NOTE_POOL, JAR_NOTE_SOLO

BLOCK_REWARD_BTC = 3.125
FALLBACK_NETWORK_HASHRATE = 700e18
SATS_PER_BTC = 100_000_000


@dataclass
class CollectorState:
    lifetime_hashes: int = 0
    session_start_hashes: int = 0
    started_at: str = ""


@dataclass
class CollectorStats:
    lifetime_hashes: int = 0
    jar_sats: float = 0.0
    jar_usd: float = 0.0
    goal_usd: float = GOAL_USD
    goal_years: int = GOAL_YEARS
    goal_progress_pct: float = 0.0
    years_to_goal: float = 0.0
    hashes_per_day: float = 0.0
    usd_per_day: float = 0.0
    note: str = ""


class CollectorJar:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._state = self._load()
        self._network_hashrate = FALLBACK_NETWORK_HASHRATE

    def _load(self) -> CollectorState:
        if self._path.exists():
            try:
                raw = self._path.read_text(encoding="utf-8").strip()
                if raw:
                    data = json.loads(raw)
                    return CollectorState(**data)
            except (json.JSONDecodeError, TypeError, ValueError):
                pass
        return CollectorState(started_at=time.strftime("%Y-%m-%d"))

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(asdict(self._state), indent=2), encoding="utf-8")

    def set_network_hashrate(self, hashrate: float) -> None:
        if hashrate > 0:
            self._network_hashrate = hashrate

    def begin_session(self, session_hashes: int) -> None:
        if not self._state.started_at:
            self._state.started_at = time.strftime("%Y-%m-%d")
        self._state.session_start_hashes = session_hashes
        self._save()

    def update(self, session_hashes: int, hashes_per_second: float) -> CollectorStats:
        delta = max(session_hashes - self._state.session_start_hashes, 0)
        self._state.lifetime_hashes += delta
        self._state.session_start_hashes = session_hashes
        self._save()
        return self._compute(self._state.lifetime_hashes, hashes_per_second)

    def _compute(self, lifetime_hashes: int, hashes_per_second: float) -> CollectorStats:
        ev_per_hash = BLOCK_REWARD_BTC / self._network_hashrate
        jar_btc = lifetime_hashes * ev_per_hash
        jar_sats = jar_btc * SATS_PER_BTC
        jar_usd = jar_btc * BTC_USD
        progress = min((jar_usd / GOAL_USD) * 100, 100.0) if GOAL_USD > 0 else 0.0

        hashes_per_day = hashes_per_second * 86400
        usd_per_day = hashes_per_day * ev_per_hash * BTC_USD
        years_to_goal = 0.0
        if usd_per_day > 0 and jar_usd < GOAL_USD:
            years_to_goal = (GOAL_USD - jar_usd) / (usd_per_day * 365.25)

        return CollectorStats(
            lifetime_hashes=lifetime_hashes,
            jar_sats=jar_sats,
            jar_usd=jar_usd,
            goal_usd=GOAL_USD,
            goal_years=GOAL_YEARS,
            goal_progress_pct=progress,
            years_to_goal=years_to_goal,
            hashes_per_day=hashes_per_day,
            usd_per_day=usd_per_day,
            note=JAR_NOTE_SOLO,
        )
