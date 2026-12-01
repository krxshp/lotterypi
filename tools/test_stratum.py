"""Mock Stratum server tests for handshake, errors, reconnect stress, and backoff."""

import json
import socket
import threading
import time
import unittest
from unittest.mock import patch

from lottery_miner.pool_miner import PoolMiner
from lottery_miner.stratum import StratumClient, backoff_seconds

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


if __name__ == "__main__":
    unittest.main()
