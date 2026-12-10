"""Talks to the mining pool over Stratum — hands out jobs and submits shares."""

import json
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from queue import Empty, Queue
from typing import Any, Callable, Optional

from lottery_miner.messages import MSG_POOL_DISCONNECTED

DIFF1_TARGET = 0x00000000FFFF0000000000000000000000000000000000000000000000000000


def difficulty_to_target(difficulty: float) -> int:
    if difficulty <= 0:
        return DIFF1_TARGET
    return int(DIFF1_TARGET / difficulty)


def backoff_seconds(attempt: int, base: float = 2.0, cap: float = 32.0) -> float:
    return min(cap, base * (2 ** max(0, attempt)))


@dataclass
class StratumJob:
    job_id: str = ""
    prevhash: str = ""
    coinb1: str = ""
    coinb2: str = ""
    merkle_branch: list = field(default_factory=list)
    version: str = ""
    nbits: str = ""
    ntime: str = ""
    clean_jobs: bool = False
    extranonce1: str = ""
    extranonce2_size: int = 4
    share_target: int = DIFF1_TARGET
    allow_ntime_roll: bool = False
    max_ntime_roll: int = 0


class StratumClient:
    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        on_update: Optional[Callable[[dict], None]] = None,
        suggest_difficulty: Optional[float] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.on_update = on_update
        self.suggest_difficulty = suggest_difficulty
        self._socket: Optional[socket.socket] = None
        self._reader: Optional[threading.Thread] = None
        self._running = False
        self._msg_id = 1
        self._subscribe_id: Optional[int] = None
        self._authorize_id: Optional[int] = None
        self._submit_ids: set[int] = set()
        self._job = StratumJob()
        self._job_lock = threading.Lock()
        self._share_queue: Queue = Queue()
        self._authorized = False
        self._subscribe_ready = False
        self._difficulty = 1.0
        self.shares_accepted = 0
        self.shares_rejected = 0
        self.shares_stale = 0
        self.last_error = ""
        self.connected = False

    @property
    def is_authorized(self) -> bool:
        return self._authorized

    def get_job_snapshot(self) -> dict:
        with self._job_lock:
            return {
                "job_id": self._job.job_id,
                "prevhash": self._job.prevhash,
                "coinb1": self._job.coinb1,
                "coinb2": self._job.coinb2,
                "merkle_branch": list(self._job.merkle_branch),
                "version": self._job.version,
                "nbits": self._job.nbits,
                "ntime": self._job.ntime,
                "extranonce1": self._job.extranonce1,
                "extranonce2_size": self._job.extranonce2_size,
                "share_target": self._job.share_target,
                "allow_ntime_roll": self._job.allow_ntime_roll,
                "max_ntime_roll": self._job.max_ntime_roll,
            }

    def _emit(self, **kwargs) -> None:
        if self.on_update:
            self.on_update(kwargs)

    def _send(self, method: str, params: list) -> int:
        msg_id = self._msg_id
        self._msg_id += 1
        payload = json.dumps({"id": msg_id, "method": method, "params": params}) + "\n"
        assert self._socket is not None
        self._socket.sendall(payload.encode())
        return msg_id

    def _handle_notify(self, params: list) -> None:
        clean_jobs = bool(params[8]) if len(params) > 8 else False
        with self._job_lock:
            self._job.job_id = params[0]
            self._job.prevhash = params[1]
            self._job.coinb1 = params[2]
            self._job.coinb2 = params[3]
            self._job.merkle_branch = params[4]
            self._job.version = params[5]
            self._job.nbits = params[6]
            self._job.ntime = params[7]
            self._job.clean_jobs = clean_jobs
            self._job.share_target = difficulty_to_target(self._difficulty)
        if clean_jobs:
            self.discard_stale_shares(self._share_queue, drop_all=True)

    def _handle_set_difficulty(self, params: list) -> None:
        self._difficulty = float(params[0])
        with self._job_lock:
            self._job.share_target = difficulty_to_target(self._difficulty)
        self._emit(pool_difficulty=self._difficulty)

    def _reader_loop(self) -> None:
        buffer = ""
        while self._running and self._socket:
            try:
                chunk = self._socket.recv(4096)
                if not chunk:
                    break
                buffer += chunk.decode(errors="ignore")
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    self._handle_line(line)
            except OSError as exc:
                self.last_error = str(exc)
                break
        self.connected = False
        self._emit(pool_connected=False, pool_error=self.last_error or MSG_POOL_DISCONNECTED)

    def _handle_line(self, line: str) -> None:
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            return

        if message.get("method") == "mining.notify":
            params = message.get("params", [])
            self._handle_notify(params)
            clean_jobs = bool(params[8]) if len(params) > 8 else False
            self._emit(pool_job_id=self._job.job_id, pool_clean_jobs=clean_jobs)
            return

        if message.get("method") == "mining.set_difficulty":
            self._handle_set_difficulty(message.get("params", []))
            return

        if message.get("method") == "mining.set_ntime_roll":
            params = message.get("params", [])
            allow = bool(params[0]) if params else False
            max_roll = int(params[1]) if len(params) > 1 else (7000 if allow else 0)
            with self._job_lock:
                self._job.allow_ntime_roll = allow
                self._job.max_ntime_roll = max(0, max_roll) if allow else 0
            self._emit(pool_allow_ntime_roll=allow)
            return

        result = message.get("result")
        msg_id = message.get("id")
        error = message.get("error")
        sub_id = 1 if self._subscribe_id is None else self._subscribe_id
        auth_id = 2 if self._authorize_id is None else self._authorize_id
        is_submit = msg_id in self._submit_ids
        if is_submit:
            self._submit_ids.discard(msg_id)

        if error:
            if is_submit:
                self.shares_rejected += 1
                self.last_error = str(error)
                self._emit(pool_shares_rejected=self.shares_rejected, pool_error=self.last_error)
            elif msg_id == auth_id:
                self.last_error = f"Pool rejected login: {error}"
                self._emit(pool_authorized=False, pool_error=self.last_error)
            elif msg_id == sub_id or msg_id is None:
                self.last_error = str(error)
                self._emit(pool_error=self.last_error)
            return

        if msg_id == sub_id and isinstance(result, list) and len(result) >= 3:
            allow_ntime = False
            max_ntime = 0
            if isinstance(result[0], list):
                for entry in result[0]:
                    if isinstance(entry, list) and entry and entry[0] == "mining.roll_ntime":
                        allow_ntime = True
                        if len(entry) > 1 and isinstance(entry[1], int):
                            max_ntime = max(0, entry[1])
                        else:
                            max_ntime = 7000
            with self._job_lock:
                self._job.extranonce1 = result[1]
                self._job.extranonce2_size = int(result[2])
                if allow_ntime:
                    self._job.allow_ntime_roll = True
                    self._job.max_ntime_roll = max_ntime
            self._subscribe_ready = True
            self._emit(pool_subscribed=True)
            return

        if msg_id == auth_id and result is True:
            self._authorized = True
            self._emit(pool_authorized=True)
            return
        if msg_id == auth_id and result is False:
            self.last_error = f"Pool rejected login for {self.username}"
            self._emit(pool_authorized=False, pool_error=self.last_error)
            return

        if is_submit:
            if result is True:
                self.shares_accepted += 1
                self._emit(pool_shares_accepted=self.shares_accepted)
            elif result is False:
                self.shares_rejected += 1
                self._emit(pool_shares_rejected=self.shares_rejected)

    def wait_for_job(self, timeout: float = 20) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.get_job_snapshot().get("job_id"):
                return True
            time.sleep(0.1)
        return False

    def connect(self) -> None:
        self._authorized = False
        self._subscribe_ready = False
        self._subscribe_id = None
        self._authorize_id = None
        self._submit_ids.clear()
        self._socket = socket.create_connection((self.host, self.port), timeout=20)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        self._socket.settimeout(None)
        self._running = True
        self.connected = True
        self._emit(pool_connected=True, pool_error="")

        self._reader = threading.Thread(target=self._reader_loop, daemon=True)
        self._reader.start()

        self._subscribe_id = self._send("mining.subscribe", ["lottery-miner/1.0"])

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            # Braiins (and some pools) return extranonce1 as "" — still valid.
            if self._subscribe_ready:
                break
            if not self.connected:
                raise OSError(self.last_error or "Pool disconnected before mining.subscribe")
            time.sleep(0.1)
        else:
            raise OSError("Pool did not respond to mining.subscribe")

        self._authorize_id = self._send("mining.authorize", [self.username, self.password])

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if self._authorized:
                break
            if self.last_error and "rejected login" in self.last_error:
                raise OSError(self.last_error)
            if not self.connected:
                raise OSError(self.last_error or "Pool disconnected before mining.authorize")
            time.sleep(0.1)
        if not self._authorized:
            raise OSError(self.last_error or "Pool did not authorize miner login")

        if self.suggest_difficulty is not None and self.suggest_difficulty > 0:
            self._send("mining.suggest_difficulty", [self.suggest_difficulty])

    def disconnect(self) -> None:
        self._running = False
        if self._socket:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None
        if self._reader and self._reader.is_alive():
            self._reader.join(timeout=2)
        self._reader = None
        self.connected = False
        self._authorized = False
        self._subscribe_ready = False
        with self._job_lock:
            self._job = StratumJob()
            self._job.share_target = difficulty_to_target(self._difficulty)

    def reconnect(self, delay: float | None = None) -> None:
        self.disconnect()
        wait = 2.0 if delay is None else delay
        if wait > 0:
            time.sleep(wait)
        self._msg_id = 1
        self.connect()

    def discard_stale_shares(
        self, share_queue: Optional[Queue] = None, drop_all: bool = False
    ) -> int:
        queue = self._share_queue if share_queue is None else share_queue
        current_job = self.get_job_snapshot().get("job_id")
        dropped = 0
        kept = []
        while True:
            try:
                share = queue.get_nowait()
            except Empty:
                break
            if drop_all or not current_job or share.get("job_id") != current_job:
                dropped += 1
            else:
                kept.append(share)
        for share in kept:
            queue.put(share)
        if dropped:
            self.record_stale_shares(dropped)
        return dropped

    def record_stale_shares(self, count: int) -> int:
        if count <= 0:
            return self.shares_stale
        with self._job_lock:
            self.shares_stale += count
            stale = self.shares_stale
        self._emit(pool_shares_stale=stale)
        return stale

    def submit_share(self, job_id: str, extranonce2: str, ntime: str, nonce: str) -> bool:
        if not self.connected or not self._authorized:
            return False
        with self._job_lock:
            current_job = self._job.job_id
            if not current_job or job_id != current_job:
                self.shares_stale += 1
                stale = self.shares_stale
                is_stale = True
            else:
                is_stale = False
        if is_stale:
            self._emit(pool_shares_stale=stale)
            return False
        msg_id = self._send(
            "mining.submit",
            [self.username, job_id, extranonce2, ntime, nonce],
        )
        self._submit_ids.add(msg_id)
        return True

    def drain_share_queue(self, share_queue: Optional[Queue] = None) -> None:
        queue = self._share_queue if share_queue is None else share_queue
        while True:
            try:
                share = queue.get_nowait()
            except Empty:
                break
            self.submit_share(
                share["job_id"],
                share["extranonce2"],
                share["ntime"],
                share["nonce"],
            )
