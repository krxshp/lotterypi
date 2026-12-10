"""Mock Stratum server tests for handshake, errors, reconnect stress, and backoff."""

import ctypes as ct
import json
import socket
import struct
import tempfile
import threading
import time
import unittest
from multiprocessing import Value
from pathlib import Path
from queue import Queue
from unittest.mock import patch

from lottery_miner.bitcoin import double_sha256, hash_meets_target
from lottery_miner.pool_miner import PoolMiner
from lottery_miner.status import StatusStore
from lottery_miner.stratum import StratumClient, backoff_seconds, difficulty_to_target
from lottery_miner.workers import (
    BatchSizer,
    PoolJobChannel,
    RollingHashrate,
    _JobState,
    native_pool_mining_loop,
    pool_mining_worker,
)

SAMPLE_NOTIFY_PARAMS = [
    "job-1",
    "0a8ce26f72b3f1b646a2a6c14ff763ae65831e939c085ae10019d66800000000",
    "0100000001" + "00" * 32 + "ffffffff0403010000",
    "ffffffff0100f2052a0100000000000000",
    [],
    "20000000",
    "1d00ffff",
    "65f0a1b2",
    True,
]


def _send_json(conn: socket.socket, payload: dict) -> None:
    conn.sendall((json.dumps(payload) + "\n").encode("utf-8"))


class MockStratumServer:
    """Minimal JSON-lines Stratum server on 127.0.0.1 with scripted connections."""

    def __init__(self, handlers: list) -> None:
        self._handlers = list(handlers)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._clients: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self.received: list[list[dict]] = []

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(8)
        self._sock.settimeout(0.1)

        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        conn_index = 0
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with self._lock:
                self._clients.append(conn)
                messages: list[dict] = []
                self.received.append(messages)
                handler = (
                    self._handlers[conn_index]
                    if conn_index < len(self._handlers)
                    else self._handlers[-1]
                )
                conn_index += 1

            thread = threading.Thread(
                target=self._serve_client,
                args=(conn, handler, messages),
                daemon=True,
            )
            with self._lock:
                self._threads.append(thread)
            thread.start()

    def _serve_client(self, conn: socket.socket, handler, messages: list[dict]) -> None:
        conn.settimeout(0.2)
        try:
            handler(conn, messages, self._stop)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        with self._lock:
            clients = list(self._clients)
            threads = list(self._threads)
        for conn in clients:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        self._accept_thread.join(timeout=2)
        for thread in threads:
            thread.join(timeout=2)


def _iter_messages(conn: socket.socket, messages: list[dict], stop: threading.Event):
    buf = ""
    while not stop.is_set():
        try:
            chunk = conn.recv(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        if not chunk:
            break
        buf += chunk.decode("utf-8", errors="ignore")
        while "\n" in buf:
            line, buf = buf.split("\n", 1)
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            messages.append(msg)
            yield msg


def _make_happy_handler(job_id: str = "job-1", difficulty: float = 2.0, drop_after: threading.Event | None = None):
    def handler(conn: socket.socket, messages: list[dict], stop: threading.Event) -> None:
        for msg in _iter_messages(conn, messages, stop):
            method = msg.get("method")
            msg_id = msg.get("id")
            if method == "mining.subscribe":
                _send_json(conn, {
                    "id": msg_id,
                    "result": [[["mining.notify", "sub1"]], "deadbeef", 4],
                    "error": None,
                })
            elif method == "mining.authorize":
                _send_json(conn, {"id": msg_id, "result": True, "error": None})
                _send_json(conn, {"id": None, "method": "mining.set_difficulty", "params": [difficulty]})
                params = list(SAMPLE_NOTIFY_PARAMS)
                params[0] = job_id
                _send_json(conn, {"id": None, "method": "mining.notify", "params": params})
                if drop_after is not None:
                    drop_after.wait(timeout=5)
                    return
            elif method == "mining.submit":
                _send_json(conn, {"id": msg_id, "result": True, "error": None})
    return handler


def _make_reject_handler(return_error: bool = False):
    def handler(conn: socket.socket, messages: list[dict], stop: threading.Event) -> None:
        for msg in _iter_messages(conn, messages, stop):
            method = msg.get("method")
            msg_id = msg.get("id")
            if method == "mining.subscribe":
                _send_json(conn, {
                    "id": msg_id,
                    "result": [[["mining.notify", "sub1"]], "deadbeef", 4],
                    "error": None,
                })
            elif method == "mining.authorize":
                if return_error:
                    _send_json(conn, {
                        "id": msg_id,
                        "result": None,
                        "error": [24, "Unauthorized worker", None],
                    })
                else:
                    _send_json(conn, {"id": msg_id, "result": False, "error": None})
                return
    return handler


def _drop_immediately(conn: socket.socket, _messages: list[dict], _stop: threading.Event) -> None:
    return


def _wait_until(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


class BackoffTests(unittest.TestCase):
    def test_backoff_sequence(self):
        self.assertEqual(
            [backoff_seconds(i) for i in range(6)],
            [2.0, 4.0, 8.0, 16.0, 32.0, 32.0],
        )
        self.assertEqual(backoff_seconds(-3), 2.0)
        self.assertEqual(backoff_seconds(10), 32.0)


class StratumClientTests(unittest.TestCase):
    def setUp(self):
        self._servers: list[MockStratumServer] = []
        self._clients: list[StratumClient] = []

    def tearDown(self):
        for client in self._clients:
            client.disconnect()
        for server in self._servers:
            server.stop()

    def _start_server(self, handlers: list) -> MockStratumServer:
        server = MockStratumServer(handlers)
        self._servers.append(server)
        return server

    def _make_client(self, port: int, on_update=None) -> StratumClient:
        client = StratumClient("127.0.0.1", port, "worker.1", "x", on_update=on_update)
        self._clients.append(client)
        return client

    def test_happy_path_subscribe_authorize_job_and_submit(self):
        updates = []
        server = self._start_server([_make_happy_handler(job_id="job-happy", difficulty=4.0)])
        client = self._make_client(server.port, on_update=updates.append)

        client.connect()
        self.assertTrue(client.connected)
        self.assertTrue(client.is_authorized)
        self.assertTrue(client.wait_for_job(timeout=3))

        snap = client.get_job_snapshot()
        self.assertEqual(snap["job_id"], "job-happy")
        self.assertEqual(snap["extranonce1"], "deadbeef")
        self.assertEqual(snap["extranonce2_size"], 4)

        client.submit_share("job-happy", "00000001", "65f0a1b2", "0000000a")
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 1))
        self.assertEqual(client.shares_rejected, 0)

        methods_and_ids = [(m["method"], m["id"]) for m in server.received[0]]
        self.assertEqual(
            methods_and_ids,
            [("mining.subscribe", 1), ("mining.authorize", 2), ("mining.submit", 3)],
        )

    def test_login_rejected_false(self):
        server = self._start_server([_make_reject_handler(return_error=False)])
        client = self._make_client(server.port)
        with self.assertRaises(OSError) as ctx:
            client.connect()
        self.assertIn("rejected login", str(ctx.exception))
        self.assertFalse(client.is_authorized)

    def test_login_rejected_error(self):
        server = self._start_server([_make_reject_handler(return_error=True)])
        client = self._make_client(server.port)
        with self.assertRaises(OSError) as ctx:
            client.connect()
        self.assertIn("rejected login", str(ctx.exception))
        self.assertFalse(client.is_authorized)

    def test_reconnect_stress(self):
        drop_first = threading.Event()
        server = self._start_server([
            _make_happy_handler(job_id="job-initial", drop_after=drop_first),
            _drop_immediately,
            _drop_immediately,
            _make_happy_handler(job_id="job-recovered"),
        ])
        client = self._make_client(server.port)

        client.connect()
        self.assertTrue(client.wait_for_job(timeout=3))
        self.assertEqual(client.get_job_snapshot()["job_id"], "job-initial")

        # Trigger disconnect on the first connection and wait for reader to notice.
        drop_first.set()
        self.assertTrue(_wait_until(lambda: not client.connected))

        # Two immediate hangup attempts should fail, third reconnect succeeds.
        for _ in range(2):
            with self.assertRaises(OSError):
                client.reconnect(delay=0)

        client.reconnect(delay=0)
        self.assertTrue(client.connected)
        self.assertTrue(client.is_authorized)
        self.assertTrue(client.wait_for_job(timeout=3))
        self.assertEqual(client.get_job_snapshot()["job_id"], "job-recovered")

        client.submit_share("job-recovered", "00000002", "65f0a1b2", "000000ff")
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 1))

        # Final stable connection must restart message IDs at 1.
        final_msgs = server.received[-1]
        self.assertEqual(final_msgs[0]["method"], "mining.subscribe")
        self.assertEqual(final_msgs[0]["id"], 1)
        self.assertEqual(final_msgs[1]["method"], "mining.authorize")
        self.assertEqual(final_msgs[1]["id"], 2)
        self.assertEqual(final_msgs[2]["method"], "mining.submit")
        self.assertEqual(final_msgs[2]["id"], 3)

    def test_pool_miner_reconnect_backoff_counter(self):
        server = self._start_server([
            _drop_immediately,
            _drop_immediately,
            _make_happy_handler(job_id="job-after-backoff"),
            _drop_immediately,
        ])
        client = self._make_client(server.port)

        miner = PoolMiner.__new__(PoolMiner)
        miner._stratum = client
        miner._reconnect_attempts = 0
        miner._sync_job = lambda force=False: None
        miner._publish = lambda **kwargs: None

        recorded_delays: list[float | None] = []
        real_reconnect = client.reconnect

        def spy_reconnect(delay: float | None = None) -> None:
            recorded_delays.append(delay)
            real_reconnect(delay=0)

        with patch.object(client, "reconnect", side_effect=spy_reconnect), \
                patch("lottery_miner.pool_miner.time.sleep"):
            self.assertFalse(miner._reconnect_once())
            self.assertEqual(miner._reconnect_attempts, 1)

            self.assertFalse(miner._reconnect_once())
            self.assertEqual(miner._reconnect_attempts, 2)

            self.assertTrue(miner._reconnect_once())
            self.assertEqual(miner._reconnect_attempts, 0)
            self.assertTrue(client.is_authorized)
            self.assertEqual(client.get_job_snapshot()["job_id"], "job-after-backoff")

            # After a successful recovery, the next reconnect starts at 2.0s again.
            self.assertFalse(miner._reconnect_once())
            self.assertEqual(miner._reconnect_attempts, 1)

        self.assertEqual(recorded_delays, [2.0, 4.0, 8.0, 2.0])

    def test_reconnect_delay_behavior(self):
        client = self._make_client(0)
        with patch.object(client, "disconnect"), \
                patch.object(client, "connect"), \
                patch("lottery_miner.stratum.time.sleep") as mock_sleep:
            client._msg_id = 9
            client.reconnect()
            mock_sleep.assert_called_once_with(2.0)
            self.assertEqual(client._msg_id, 1)

            mock_sleep.reset_mock()
            client._msg_id = 7
            client.reconnect(delay=0)
            mock_sleep.assert_not_called()
            self.assertEqual(client._msg_id, 1)

            mock_sleep.reset_mock()
            client.reconnect(delay=4.0)
            mock_sleep.assert_called_once_with(4.0)

    def test_stale_job_id_submit_dropped_and_counted(self):
        updates = []
        server = self._start_server([_make_happy_handler(job_id="job-current", difficulty=2.0)])
        client = self._make_client(server.port, on_update=updates.append)

        client.connect()
        self.assertTrue(client.wait_for_job(timeout=3))

        submitted = client.submit_share("job-old", "00000001", "65f0a1b2", "0000000a")
        self.assertFalse(submitted)
        self.assertEqual(client.shares_stale, 1)
        self.assertEqual(client.shares_accepted, 0)
        self.assertEqual(client.shares_rejected, 0)
        self.assertIn({"pool_shares_stale": 1}, updates)

        submitted_valid = client.submit_share("job-current", "00000002", "65f0a1b2", "0000000b")
        self.assertTrue(submitted_valid)
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 1))
        self.assertEqual(client.shares_stale, 1)
        self.assertEqual(client.shares_rejected, 0)

        submits = [m for m in server.received[0] if m.get("method") == "mining.submit"]
        self.assertEqual(len(submits), 1)
        self.assertEqual(submits[0]["params"][1], "job-current")

    def test_clean_jobs_discards_queued_shares(self):
        send_clean_job = threading.Event()

        def handler(conn: socket.socket, messages: list[dict], stop: threading.Event) -> None:
            def notify_clean() -> None:
                if send_clean_job.wait(timeout=5) and not stop.is_set():
                    params = list(SAMPLE_NOTIFY_PARAMS)
                    params[0] = "job-2"
                    params[8] = True
                    try:
                        _send_json(conn, {"id": None, "method": "mining.notify", "params": params})
                    except OSError:
                        pass

            for msg in _iter_messages(conn, messages, stop):
                method = msg.get("method")
                msg_id = msg.get("id")
                if method == "mining.subscribe":
                    _send_json(conn, {
                        "id": msg_id,
                        "result": [[["mining.notify", "sub1"]], "deadbeef", 4],
                        "error": None,
                    })
                elif method == "mining.authorize":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})
                    _send_json(conn, {"id": None, "method": "mining.set_difficulty", "params": [2.0]})
                    params = list(SAMPLE_NOTIFY_PARAMS)
                    params[0] = "job-1"
                    params[8] = False
                    _send_json(conn, {"id": None, "method": "mining.notify", "params": params})
                    threading.Thread(target=notify_clean, daemon=True).start()
                elif method == "mining.submit":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})

        server = self._start_server([handler])
        client = self._make_client(server.port)
        client.connect()
        self.assertTrue(client.wait_for_job(timeout=3))
        self.assertEqual(client.get_job_snapshot()["job_id"], "job-1")

        # Queue a share on client._share_queue and one on an external worker queue.
        client._share_queue.put({
            "job_id": "job-1",
            "extranonce2": "00000001",
            "ntime": "65f0a1b2",
            "nonce": "00000011",
        })
        external_queue: Queue = Queue()
        external_queue.put({
            "job_id": "job-1",
            "extranonce2": "00000002",
            "ntime": "65f0a1b2",
            "nonce": "00000022",
        })

        send_clean_job.set()
        self.assertTrue(_wait_until(lambda: client.get_job_snapshot()["job_id"] == "job-2"))
        # Client's internal queue should already have dropped the stale share on clean_jobs=True.
        self.assertEqual(client.shares_stale, 1)
        self.assertTrue(client._share_queue.empty())

        # Draining the external queue drops the old share and submits a new-job share.
        external_queue.put({
            "job_id": "job-2",
            "extranonce2": "00000003",
            "ntime": "65f0a1b2",
            "nonce": "00000033",
        })
        client.drain_share_queue(external_queue)
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 1))
        self.assertEqual(client.shares_stale, 2)
        self.assertEqual(client.shares_rejected, 0)

        submits = [m for m in server.received[0] if m.get("method") == "mining.submit"]
        self.assertEqual(len(submits), 1)
        self.assertEqual(submits[0]["params"][1], "job-2")

    def test_difficulty_change_updates_target_and_submits_share(self):
        trigger_diff = threading.Event()
        trigger_new_job = threading.Event()

        def handler(conn: socket.socket, messages: list[dict], stop: threading.Event) -> None:
            def push_updates() -> None:
                if trigger_diff.wait(timeout=5) and not stop.is_set():
                    try:
                        _send_json(conn, {
                            "id": None,
                            "method": "mining.set_difficulty",
                            "params": [8.0],
                        })
                    except OSError:
                        return
                if trigger_new_job.wait(timeout=5) and not stop.is_set():
                    params = list(SAMPLE_NOTIFY_PARAMS)
                    params[0] = "job-2"
                    params[8] = False
                    try:
                        _send_json(conn, {"id": None, "method": "mining.notify", "params": params})
                    except OSError:
                        return

            for msg in _iter_messages(conn, messages, stop):
                method = msg.get("method")
                msg_id = msg.get("id")
                if method == "mining.subscribe":
                    _send_json(conn, {
                        "id": msg_id,
                        "result": [[["mining.notify", "sub1"]], "deadbeef", 4],
                        "error": None,
                    })
                elif method == "mining.authorize":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})
                    _send_json(conn, {"id": None, "method": "mining.set_difficulty", "params": [2.0]})
                    params = list(SAMPLE_NOTIFY_PARAMS)
                    params[0] = "job-1"
                    params[8] = True
                    _send_json(conn, {"id": None, "method": "mining.notify", "params": params})
                    threading.Thread(target=push_updates, daemon=True).start()
                elif method == "mining.submit":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})

        server = self._start_server([handler])
        client = self._make_client(server.port)
        client.connect()
        self.assertTrue(client.wait_for_job(timeout=3))
        self.assertEqual(client.get_job_snapshot()["share_target"], difficulty_to_target(2.0))

        # Queue a share for job-1 before difficulty changes; it should still submit for job-1.
        share_q: Queue = Queue()
        share_q.put({
            "job_id": "job-1",
            "extranonce2": "00000001",
            "ntime": "65f0a1b2",
            "nonce": "00000010",
        })

        trigger_diff.set()
        self.assertTrue(
            _wait_until(lambda: client.get_job_snapshot()["share_target"] == difficulty_to_target(8.0))
        )
        self.assertEqual(client.get_job_snapshot()["job_id"], "job-1")

        client.drain_share_queue(share_q)
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 1))
        self.assertEqual(client.shares_stale, 0)

        # A new job inherits the updated difficulty target and accepts shares.
        trigger_new_job.set()
        self.assertTrue(_wait_until(lambda: client.get_job_snapshot()["job_id"] == "job-2"))
        self.assertEqual(client.get_job_snapshot()["share_target"], difficulty_to_target(8.0))

        self.assertTrue(client.submit_share("job-2", "00000002", "65f0a1b2", "00000020"))
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 2))
        self.assertEqual(client.shares_stale, 0)
        self.assertEqual(client.shares_rejected, 0)

        submits = [m for m in server.received[0] if m.get("method") == "mining.submit"]
        self.assertEqual([m["params"][1] for m in submits], ["job-1", "job-2"])

    def test_pool_miner_status_exposes_stale_shares(self):
        client = self._make_client(0)
        with client._job_lock:
            client._job.job_id = "job-2"

        miner = PoolMiner.__new__(PoolMiner)
        miner._running = True
        miner._hostname = "test-host"
        miner._start_time = time.monotonic()
        miner._current_hps = 1234.5
        miner._cpu_temp_c = 45.0
        miner._temp_throttled = False
        miner._mining_active = True
        miner._local_ipv4 = "127.0.0.1"
        miner._total_hashes = None
        miner._job = None
        miner._job_version = None
        miner._stratum = client
        miner._share_queue = Queue()
        miner._pool_stats = {
            "pool_connected": True,
            "pool_authorized": True,
            "pool_difficulty": 4.0,
            "pool_shares_accepted": 0,
            "pool_shares_rejected": 0,
            "pool_shares_stale": 0,
            "pool_error": "",
            "pool_job_id": "job-1",
        }

        miner._share_queue.put({
            "job_id": "job-1",
            "extranonce2": "00000001",
            "ntime": "65f0a1b2",
            "nonce": "00000001",
        })
        miner._on_pool_update({"pool_job_id": "job-2", "pool_clean_jobs": True})
        self.assertEqual(client.shares_stale, 1)
        self.assertTrue(miner._share_queue.empty())

        with tempfile.TemporaryDirectory() as tmpdir:
            status_path = Path(tmpdir) / "status.json"
            miner._store = StatusStore(status_path)
            miner._publish()
            snap = miner._store.snapshot()
            self.assertEqual(snap["pool_shares_stale"], 1)
            self.assertEqual(snap["pool_shares_accepted"], 0)
            self.assertEqual(snap["pool_shares_rejected"], 0)
            written = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(written["pool_shares_stale"], 1)

    def test_suggest_difficulty_sent_and_not_counted_as_share(self):
        def handler(conn: socket.socket, messages: list[dict], stop: threading.Event) -> None:
            for msg in _iter_messages(conn, messages, stop):
                method = msg.get("method")
                msg_id = msg.get("id")
                if method == "mining.subscribe":
                    _send_json(conn, {
                        "id": msg_id,
                        "result": [[["mining.notify", "sub1"]], "deadbeef", 8],
                        "error": None,
                    })
                elif method == "mining.authorize":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})
                    _send_json(conn, {"id": None, "method": "mining.set_difficulty", "params": [100000]})
                    params = list(SAMPLE_NOTIFY_PARAMS)
                    params[0] = "job-solo"
                    _send_json(conn, {"id": None, "method": "mining.notify", "params": params})
                elif method == "mining.suggest_difficulty":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})
                    _send_json(conn, {"id": None, "method": "mining.set_difficulty", "params": [1.0]})
                elif method == "mining.submit":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})

        server = self._start_server([handler])
        client = StratumClient(
            "127.0.0.1", server.port, "bc1qtest.lotterypi", "x", suggest_difficulty=1.0
        )
        self._clients.append(client)
        client.connect()
        self.assertTrue(client.wait_for_job(timeout=3))
        self.assertTrue(
            _wait_until(lambda: client.get_job_snapshot()["share_target"] == difficulty_to_target(1.0))
        )
        # Response to mining.suggest_difficulty must never increment accepted/rejected shares.
        self.assertEqual(client.shares_accepted, 0)
        self.assertEqual(client.shares_rejected, 0)

        self.assertTrue(client.submit_share("job-solo", "0000000000000001", "65f0a1b2", "0000000a"))
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 1))
        self.assertEqual(client.shares_rejected, 0)
        methods = [m["method"] for m in server.received[0]]
        self.assertEqual(
            methods,
            ["mining.subscribe", "mining.authorize", "mining.suggest_difficulty", "mining.submit"],
        )


class _FakeNativeHasher:
    """In-memory NativeHasher stand-in backed by double_sha256 for mock-pool tests."""

    best_impl = 1
    best_impl_name = "NEON"
    supports_multi_scan = True

    def __init__(self, *, scan_hook=None) -> None:
        self._scan_hook = scan_hook
        self.midstate_calls = 0
        self.scan_calls = 0

    def impl_name(self, _impl: int) -> str:
        return "NEON"

    def midstate_from_header(self, header: bytes):
        self.midstate_calls += 1
        return header[:64], header[64:80]

    def scan_threaded_multi(
        self,
        midstate,
        tail: bytes,
        nonce_start: int,
        count: int,
        target_be: bytes,
        nthreads: int = 4,
        impl: int | None = None,
        abort_flag: ct.c_int | None = None,
        max_hits: int = 256,
    ):
        self.scan_calls += 1
        if self._scan_hook is not None:
            hook_result = self._scan_hook(
                midstate, tail, nonce_start, count, target_be, nthreads, abort_flag, max_hits
            )
            if hook_result is not None:
                return hook_result

        header = bytearray(midstate + tail)
        hits: list[tuple[int, bytes]] = []
        done = 0
        for offset in range(count):
            if abort_flag is not None and abort_flag.value:
                break
            nonce = (nonce_start + offset) & 0xFFFFFFFF
            struct.pack_into("<I", header, 76, nonce)
            digest = double_sha256(header)
            done += 1
            if hash_meets_target(digest, target_be):
                hits.append((nonce, digest))
                if len(hits) >= max_hits:
                    break
        return done, hits


def _reconstruct_share_digest(
    notify_params: list,
    extranonce1: str,
    extranonce2_hex: str,
    ntime_hex: str,
    nonce_hex: str,
) -> bytes:
    snap = {
        "job_id": notify_params[0],
        "prevhash": notify_params[1],
        "coinb1": notify_params[2],
        "coinb2": notify_params[3],
        "merkle_branch": notify_params[4],
        "version": notify_params[5],
        "nbits": notify_params[6],
        "ntime": ntime_hex,
        "extranonce1": extranonce1,
        "extranonce2_size": len(extranonce2_hex) // 2,
        "share_target": (1 << 256) - 1,
    }
    state = _JobState.from_snapshot(snap)
    assert state is not None
    header, _ = state.build_header_for(bytes.fromhex(extranonce2_hex), 0)
    full_header = header[:76] + struct.pack("<I", int(nonce_hex, 16))
    return double_sha256(full_header)


class PoolLoopMockTests(unittest.TestCase):
    def setUp(self):
        self._servers: list[MockStratumServer] = []
        self._clients: list[StratumClient] = []

    def tearDown(self):
        for client in self._clients:
            client.disconnect()
        for server in self._servers:
            server.stop()

    def _start_server(self, handlers: list) -> MockStratumServer:
        server = MockStratumServer(handlers)
        self._servers.append(server)
        return server

    def _make_client(self, port: int, on_update=None) -> StratumClient:
        client = StratumClient("127.0.0.1", port, "worker.1", "x", on_update=on_update)
        self._clients.append(client)
        return client

    def _difficulty_for_target(self, target_int: int) -> float:
        from lottery_miner.stratum import DIFF1_TARGET

        # Choose difficulty so int(DIFF1_TARGET / diff) >= target_int closely.
        return DIFF1_TARGET / float(target_int)

    def _run_with_timeout(
        self,
        fn,
        *args,
        stop_fn,
        timeout: float = 5.0,
        **kwargs,
    ) -> None:
        """Run a blocking worker loop in a daemon thread with a hard timeout."""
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

    def test_constructed_job_known_nonce_accepted_by_mock_pool(self):
        extranonce1 = "deadbeef"
        params = list(SAMPLE_NOTIFY_PARAMS)
        params[0] = "job-known"

        # Find the lowest hash among nonces 0..63 for extranonce2=00000000.
        candidates = []
        for nonce in range(64):
            digest = _reconstruct_share_digest(
                params, extranonce1, "00000000", params[7], f"{nonce:08x}"
            )
            candidates.append((int.from_bytes(digest[::-1], "big"), nonce, digest))
        candidates.sort(key=lambda item: item[0])
        win_target_int, winning_nonce, _ = candidates[0]
        next_target_int = candidates[1][0]
        # Pick a target strictly between best and second-best so ONLY winning_nonce qualifies.
        target_int = (win_target_int + next_target_int) // 2
        self.assertGreaterEqual(target_int, win_target_int)
        self.assertLess(target_int, next_target_int)
        target_bytes = target_int.to_bytes(32, "big")
        diff = self._difficulty_for_target(target_int)

        accepted_submits: list[list] = []

        def handler(conn: socket.socket, messages: list[dict], stop: threading.Event) -> None:
            for msg in _iter_messages(conn, messages, stop):
                method = msg.get("method")
                msg_id = msg.get("id")
                if method == "mining.subscribe":
                    _send_json(conn, {
                        "id": msg_id,
                        "result": [[["mining.notify", "sub1"]], extranonce1, 4],
                        "error": None,
                    })
                elif method == "mining.authorize":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})
                    _send_json(conn, {"id": None, "method": "mining.set_difficulty", "params": [diff]})
                    _send_json(conn, {"id": None, "method": "mining.notify", "params": params})
                elif method == "mining.submit":
                    sub_params = msg["params"]
                    digest = _reconstruct_share_digest(
                        params, extranonce1, sub_params[2], sub_params[3], sub_params[4]
                    )
                    valid = (
                        sub_params[1] == "job-known"
                        and hash_meets_target(digest, target_bytes)
                    )
                    if valid:
                        accepted_submits.append(sub_params)
                    _send_json(conn, {"id": msg_id, "result": valid, "error": None})

        server = self._start_server([handler])
        client = self._make_client(server.port)
        client.connect()
        self.assertTrue(client.wait_for_job(timeout=3))

        # Patch exact target on snapshot to avoid float rounding edge between diff and 256-bit int.
        with client._job_lock:
            client._job.share_target = target_int

        # 1. Native pool loop path.
        channel = PoolJobChannel(client.get_job_snapshot())
        hasher = _FakeNativeHasher()
        share_q: Queue = Queue()
        hashed_total = 0

        def on_hashes(n: int) -> None:
            nonlocal hashed_total
            hashed_total += n

        def on_share(share: dict) -> None:
            share_q.put(share)
            channel.request_stop()

        self._run_with_timeout(
            native_pool_mining_loop,
            hasher,
            4,
            channel,
            on_hashes,
            on_share,
            stop_fn=channel.request_stop,
            batch_sizer=BatchSizer(fixed_batch_size=64),
        )
        client.drain_share_queue(share_q)
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 1))
        self.assertEqual(client.shares_rejected, 0)
        self.assertEqual(client.shares_stale, 0)
        self.assertGreaterEqual(hashed_total, 64)
        self.assertEqual(
            accepted_submits[0],
            ["worker.1", "job-known", "00000000", params[7], f"{winning_nonce:08x}"],
        )

        # 2. Hashlib fallback path finds and submits the exact same nonce.
        job_snap = client.get_job_snapshot()
        version, stop_flag, total = Value("i", 1), Value("b", False), Value("Q", 0)
        fb_queue: Queue = Queue()

        class _StopAfterOne:
            def put(self, share: dict) -> None:
                fb_queue.put(share)
                stop_flag.value = True

        with patch("lottery_miner.workers._load_worker_hasher", return_value=None):
            self._run_with_timeout(
                pool_mining_worker,
                0,
                1,
                job_snap,
                version,
                stop_flag,
                total,
                _StopAfterOne(),
                stop_fn=lambda: setattr(stop_flag, "value", True),
                batch_size=64,
            )

        client.drain_share_queue(fb_queue)
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 2))
        self.assertEqual(accepted_submits[1], accepted_submits[0])

    def test_extranonce2_rolling_and_ntime_policy(self):
        extranonce1 = "aabbccdd"
        params = list(SAMPLE_NOTIFY_PARAMS)
        params[0] = "job-roll"
        base_ntime = int(params[7], 16)

        # Part A: default pool (ntime rolling NOT allowed), extranonce2_size=1.
        def make_handler(allow_ntime: bool):
            def handler(conn: socket.socket, messages: list[dict], stop: threading.Event) -> None:
                for msg in _iter_messages(conn, messages, stop):
                    method = msg.get("method")
                    msg_id = msg.get("id")
                    if method == "mining.subscribe":
                        _send_json(conn, {
                            "id": msg_id,
                            "result": [[["mining.notify", "sub1"]], extranonce1, 1],
                            "error": None,
                        })
                    elif method == "mining.authorize":
                        _send_json(conn, {"id": msg_id, "result": True, "error": None})
                        if allow_ntime:
                            _send_json(conn, {
                                "id": None,
                                "method": "mining.set_ntime_roll",
                                "params": [True, 60],
                            })
                        _send_json(conn, {"id": None, "method": "mining.notify", "params": params})
                    elif method == "mining.submit":
                        _send_json(conn, {"id": msg_id, "result": True, "error": None})
            return handler

        # Sub-test 1: standard pool -> extranonce2 rolls, midstate built once per roll, ntime fixed.
        server_a = self._start_server([make_handler(allow_ntime=False)])
        client_a = self._make_client(server_a.port)
        client_a.connect()
        self.assertTrue(client_a.wait_for_job(timeout=3))
        with client_a._job_lock:
            client_a._job.share_target = (1 << 256) - 1  # every nonce hits

        channel_a = PoolJobChannel(client_a.get_job_snapshot())
        hasher_a = _FakeNativeHasher()
        shares_a: list[dict] = []

        def on_share_a(share: dict) -> None:
            shares_a.append(share)
            # With MAX_NONCE=7 (8 nonces per roll) and batch_size=4 (2 batches per roll):
            # 24 shares = 3 complete rolls (extranonce2 = 00, 01, 02) across 6 batches.
            if len(shares_a) >= 24:
                channel_a.request_stop()

        with patch("lottery_miner.workers.MAX_NONCE", 7):
            self._run_with_timeout(
                native_pool_mining_loop,
                hasher_a,
                4,
                channel_a,
                lambda _n: None,
                on_share_a,
                stop_fn=channel_a.request_stop,
                batch_sizer=BatchSizer(fixed_batch_size=4),
            )

        self.assertEqual(hasher_a.scan_calls, 6)
        # Coinbase/merkle/midstate built ONCE per extranonce2 roll (3 times, not 6).
        self.assertEqual(hasher_a.midstate_calls, 3)
        self.assertEqual(
            [shares_a[0]["extranonce2"], shares_a[8]["extranonce2"], shares_a[16]["extranonce2"]],
            ["00", "01", "02"],
        )
        self.assertTrue(all(s["ntime"] == params[7] for s in shares_a))

        # Also verify ntime does NOT roll even after wrapping all 256 1-byte extranonce2 values.
        channel_wrap_no = PoolJobChannel(client_a.get_job_snapshot())
        hasher_wrap_no = _FakeNativeHasher()
        wrap_shares_no: list[dict] = []

        def on_share_wrap_no(share: dict) -> None:
            wrap_shares_no.append(share)
            if len(wrap_shares_no) >= 257:
                channel_wrap_no.request_stop()

        with patch("lottery_miner.workers.MAX_NONCE", 0):
            self._run_with_timeout(
                native_pool_mining_loop,
                hasher_wrap_no,
                4,
                channel_wrap_no,
                lambda _n: None,
                on_share_wrap_no,
                stop_fn=channel_wrap_no.request_stop,
                batch_sizer=BatchSizer(fixed_batch_size=1),
            )
        self.assertEqual(wrap_shares_no[255]["extranonce2"], "ff")
        self.assertEqual(wrap_shares_no[256]["extranonce2"], "00")
        self.assertEqual(wrap_shares_no[256]["ntime"], params[7])

        # Sub-test 2: pool permits ntime rolling -> ntime increments after full extranonce2 wrap.
        server_b = self._start_server([make_handler(allow_ntime=True)])
        client_b = self._make_client(server_b.port)
        client_b.connect()
        self.assertTrue(client_b.wait_for_job(timeout=3))
        self.assertTrue(client_b.get_job_snapshot()["allow_ntime_roll"])
        with client_b._job_lock:
            client_b._job.share_target = (1 << 256) - 1

        channel_b = PoolJobChannel(client_b.get_job_snapshot())
        hasher_b = _FakeNativeHasher()
        shares_b: list[dict] = []

        def on_share_b(share: dict) -> None:
            shares_b.append(share)
            if len(shares_b) >= 257:
                channel_b.request_stop()

        with patch("lottery_miner.workers.MAX_NONCE", 0):
            self._run_with_timeout(
                native_pool_mining_loop,
                hasher_b,
                4,
                channel_b,
                lambda _n: None,
                on_share_b,
                stop_fn=channel_b.request_stop,
                batch_sizer=BatchSizer(fixed_batch_size=1),
            )

        self.assertEqual(shares_b[0]["extranonce2"], "00")
        self.assertEqual(shares_b[0]["ntime"], params[7])
        self.assertEqual(shares_b[255]["extranonce2"], "ff")
        self.assertEqual(shares_b[255]["ntime"], params[7])
        self.assertEqual(shares_b[256]["extranonce2"], "00")
        self.assertEqual(shares_b[256]["ntime"], f"{base_ntime + 1:08x}")

        # Submit the rolled-ntime share to mock pool and verify acceptance.
        q_b: Queue = Queue()
        q_b.put(shares_b[256])
        client_b.drain_share_queue(q_b)
        self.assertTrue(_wait_until(lambda: client_b.shares_accepted == 1))

    def test_multi_hit_submission_verifies_target_and_submits_all(self):
        extranonce1 = "11223344"
        params = list(SAMPLE_NOTIFY_PARAMS)
        params[0] = "job-multi"

        # Compute digests for nonces 0..31 and pick target satisfied by exactly 4 nonces.
        digests = []
        for nonce in range(32):
            digest = _reconstruct_share_digest(
                params, extranonce1, "00000000", params[7], f"{nonce:08x}"
            )
            digests.append((int.from_bytes(digest[::-1], "big"), nonce, digest))
        digests.sort(key=lambda item: item[0])
        target_int = digests[3][0]
        target_bytes = target_int.to_bytes(32, "big")
        expected_nonces = sorted(item[1] for item in digests[:4])
        bogus_nonce = digests[-1][1]
        bogus_digest = digests[-1][2]
        self.assertFalse(hash_meets_target(bogus_digest, target_bytes))

        submitted_nonces: list[str] = []

        def handler(conn: socket.socket, messages: list[dict], stop: threading.Event) -> None:
            for msg in _iter_messages(conn, messages, stop):
                method = msg.get("method")
                msg_id = msg.get("id")
                if method == "mining.subscribe":
                    _send_json(conn, {
                        "id": msg_id,
                        "result": [[["mining.notify", "sub1"]], extranonce1, 4],
                        "error": None,
                    })
                elif method == "mining.authorize":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})
                    _send_json(conn, {"id": None, "method": "mining.notify", "params": params})
                elif method == "mining.submit":
                    sub = msg["params"]
                    digest = _reconstruct_share_digest(params, extranonce1, sub[2], sub[3], sub[4])
                    ok = hash_meets_target(digest, target_bytes)
                    if ok:
                        submitted_nonces.append(sub[4])
                    _send_json(conn, {"id": msg_id, "result": ok, "error": None})

        server = self._start_server([handler])
        client = self._make_client(server.port)
        client.connect()
        self.assertTrue(client.wait_for_job(timeout=3))
        with client._job_lock:
            client._job.share_target = target_int

        channel = PoolJobChannel(client.get_job_snapshot())
        share_q: Queue = Queue()

        # Return all 4 real hits PLUS 1 bogus above-target hit in a single batch.
        def inject_multi_and_bogus(midstate, tail, nonce_start, count, target_be, _nt, _ab, _mh):
            real_hits = [(n, d) for _, n, d in sorted(digests[:4], key=lambda item: item[1])]
            real_hits.insert(2, (bogus_nonce, bogus_digest))
            return count, real_hits

        hasher = _FakeNativeHasher(scan_hook=inject_multi_and_bogus)

        def on_share(share: dict) -> None:
            share_q.put(share)
            if share_q.qsize() >= 4:
                channel.request_stop()

        self._run_with_timeout(
            native_pool_mining_loop,
            hasher,
            4,
            channel,
            lambda _n: None,
            on_share,
            stop_fn=channel.request_stop,
            batch_sizer=BatchSizer(fixed_batch_size=32),
        )

        self.assertEqual(hasher.scan_calls, 1)
        client.drain_share_queue(share_q)
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 4))
        self.assertEqual(client.shares_rejected, 0)
        self.assertEqual(client.shares_stale, 0)
        self.assertEqual(submitted_nonces, [f"{n:08x}" for n in expected_nonces])

    def test_clean_jobs_aborts_running_batch_promptly_and_counts_stale(self):
        extranonce1 = "cafebabe"
        send_clean_job = threading.Event()
        batch1_started = threading.Event()
        batch1_aborted = threading.Event()

        params1 = list(SAMPLE_NOTIFY_PARAMS)
        params1[0] = "job-1"
        params1[8] = False

        params2 = list(SAMPLE_NOTIFY_PARAMS)
        params2[0] = "job-2"
        params2[7] = "65f0a1b9"
        params2[8] = True

        def handler(conn: socket.socket, messages: list[dict], stop: threading.Event) -> None:
            def push_clean() -> None:
                if send_clean_job.wait(timeout=5) and not stop.is_set():
                    try:
                        _send_json(conn, {"id": None, "method": "mining.notify", "params": params2})
                    except OSError:
                        pass

            for msg in _iter_messages(conn, messages, stop):
                method = msg.get("method")
                msg_id = msg.get("id")
                if method == "mining.subscribe":
                    _send_json(conn, {
                        "id": msg_id,
                        "result": [[["mining.notify", "sub1"]], extranonce1, 4],
                        "error": None,
                    })
                elif method == "mining.authorize":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})
                    _send_json(conn, {"id": None, "method": "mining.notify", "params": params1})
                    threading.Thread(target=push_clean, daemon=True).start()
                elif method == "mining.submit":
                    _send_json(conn, {"id": msg_id, "result": True, "error": None})

        server = self._start_server([handler])
        channel: PoolJobChannel | None = None
        share_q: Queue = Queue()

        def on_update(data: dict) -> None:
            if channel is None:
                return
            clean = bool(data.get("pool_clean_jobs"))
            if clean:
                channel.update_job(client.get_job_snapshot(), clean_jobs=True)
                client.discard_stale_shares(share_q, drop_all=True)
            elif "pool_job_id" in data or "pool_difficulty" in data:
                channel.update_job(client.get_job_snapshot(), clean_jobs=False)

        client = self._make_client(server.port, on_update=on_update)
        client.connect()
        self.assertTrue(client.wait_for_job(timeout=3))
        with client._job_lock:
            client._job.share_target = (1 << 256) - 1

        channel = PoolJobChannel(client.get_job_snapshot())
        job1_ntime_bytes = struct.pack("<I", int(params1[7], 16))
        stale_digest = bytes(32)  # meets any target

        def scan_hook(_midstate, tail, nonce_start, count, _target, _nt, abort_flag, _mh):
            if tail[4:8] == job1_ntime_bytes:
                batch1_started.set()
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if abort_flag is not None and abort_flag.value:
                        batch1_aborted.set()
                        # Return a hit discovered just before abort; must NOT be submitted!
                        return 1024, [(nonce_start + 7, stale_digest)]
                    time.sleep(0.005)
                return count, []
            # On job-2, immediately return 1 valid hit.
            return 16, [(nonce_start + 3, stale_digest)]

        hasher = _FakeNativeHasher(scan_hook=scan_hook)

        def on_share(share: dict) -> None:
            share_q.put(share)
            if share["job_id"] == "job-2":
                channel.request_stop()

        worker = threading.Thread(
            target=native_pool_mining_loop,
            args=(hasher, 4, channel, lambda _n: None, on_share),
            kwargs={
                "batch_sizer": BatchSizer(fixed_batch_size=1_000_000),
                "on_stale_hits": client.record_stale_shares,
            },
            daemon=True,
        )
        worker.start()
        try:
            self.assertTrue(batch1_started.wait(timeout=3.0))
            t_clean = time.monotonic()
            send_clean_job.set()
            self.assertTrue(batch1_aborted.wait(timeout=1.0))
            abort_latency = time.monotonic() - t_clean
            self.assertLess(abort_latency, 0.5)

            worker.join(timeout=3.0)
            self.assertFalse(worker.is_alive())
        finally:
            channel.request_stop()
            worker.join(timeout=2.0)

        client.drain_share_queue(share_q)
        self.assertTrue(_wait_until(lambda: client.shares_accepted == 1))
        self.assertEqual(client.shares_stale, 1)
        self.assertEqual(client.shares_rejected, 0)

        submits = [m for m in server.received[0] if m.get("method") == "mining.submit"]
        self.assertEqual(len(submits), 1)
        self.assertEqual(submits[0]["params"][1], "job-2")

    def test_rolling_hashrate_and_status_json_publish(self):
        hr = RollingHashrate(window_seconds=10.0)
        hr.reset(now=0.0, total_hashes=0)

        # Simulate bursty 1.2s batches at 5 MH/s while status samples every 1.0s.
        total = 0
        next_batch_at = 1.2
        rates = []
        for sec in range(1, 16):
            now = float(sec)
            while next_batch_at <= now:
                total += 6_000_000  # 5 MH/s * 1.2s
                hr.record(total, now=next_batch_at)
                next_batch_at += 1.2
            rates.append(hr.record(total, now=now))

        # Never drops to 0.0 once batches start completing, and stays near 5 MH/s.
        self.assertTrue(all(r > 2_000_000 for r in rates[1:]))
        self.assertAlmostEqual(rates[-1], 5_000_000.0, delta=600_000.0)

        # Publish into PoolMiner status.json and verify OLED/NeoPixel fields stay valid.
        client = self._make_client(0)
        miner = PoolMiner.__new__(PoolMiner)
        miner._running = True
        miner._hostname = "test-pi"
        miner._start_time = time.monotonic()
        miner._hashrate = hr
        miner._native_hashes = total
        miner._total_hashes = None
        miner._last_total = 0
        miner._last_sample = time.monotonic()
        miner._current_hps = hr.rate()
        miner._cpu_temp_c = 55.0
        miner._temp_throttled = False
        miner._mining_active = True
        miner._local_ipv4 = "127.0.0.1"
        miner._stratum = client
        miner._pool_stats = {"pool_difficulty": 1.0, "pool_error": "", "pool_job_id": "job-1"}

        with tempfile.TemporaryDirectory() as tmpdir:
            status_path = Path(tmpdir) / "status.json"
            miner._store = StatusStore(status_path)
            miner._publish()
            written = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertGreater(written["hashes_per_second"], 4_000_000.0)
            self.assertEqual(written["total_hashes"], total)


if __name__ == "__main__":
    unittest.main()
