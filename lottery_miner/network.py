"""Fetches the latest Bitcoin block and network speed from mempool.space."""

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional

from lottery_miner.messages import MSG_WAITING_FOR_INTERNET


MEMPOOL_API = "https://mempool.space/api"


@dataclass
class BlockTip:
    height: int
    hash: str
    timestamp: int
    bits: int


def _fetch_text(url: str, timeout: float) -> str:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.read().decode().strip()


def fetch_block_tip(timeout: float = 10.0) -> Optional[BlockTip]:
    try:
        block_hash = _fetch_text(f"{MEMPOOL_API}/blocks/tip/hash", timeout)

        with urllib.request.urlopen(f"{MEMPOOL_API}/block/{block_hash}", timeout=timeout) as resp:
            block = json.loads(resp.read().decode())

        return BlockTip(
            height=block["height"],
            hash=block["id"],
            timestamp=block["timestamp"],
            bits=block["bits"],
        )
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError, ValueError, TimeoutError):
        return None


def fetch_network_hashrate(timeout: float = 10.0) -> Optional[float]:
    """Return estimated network hashrate in hashes per second."""
    try:
        with urllib.request.urlopen(
            f"{MEMPOOL_API}/v1/mining/hashrate/1w", timeout=timeout
        ) as resp:
            payload = json.loads(resp.read().decode())

        # API returns currentHashrate in EH/s on some endpoints
        if "currentHashrate" in payload:
            return float(payload["currentHashrate"]) * 1e18
        if "avgHashrate" in payload:
            return float(payload["avgHashrate"]) * 1e18

        hashrates = payload.get("hashrates", [])
        if hashrates:
            latest = hashrates[-1]
            if "avgHashrate" in latest:
                return float(latest["avgHashrate"]) * 1e18
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError, ValueError, TypeError):
        return None
    return None


def wait_for_network(poll_seconds: float = 15.0) -> BlockTip:
    printed = False
    while True:
        tip = fetch_block_tip()
        if tip is not None:
            return tip
        if not printed:
            print(MSG_WAITING_FOR_INTERNET)
            printed = True
        time.sleep(poll_seconds)
