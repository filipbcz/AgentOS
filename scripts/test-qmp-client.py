"""Real local socket protocol tests; not a QEMU/guest acceptance result."""
import contextlib
import importlib.util
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest

spec = importlib.util.spec_from_file_location("qmp_client", Path(__file__).with_name("qmp-client.py"))
qmp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qmp)
GREETING = {"QMP": {"version": {"qemu": {"major": 8, "minor": 2, "micro": 2},
                               "package": ""}, "capabilities": ["oob"]}}


def send(peer, value):
    peer.sendall(json.dumps(value).encode("ascii") + b"\r\n")


@contextlib.contextmanager
def monitor(handler):
    with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as listener:
        path = Path(directory) / "qmp.sock"
        listener.bind(str(path))
        listener.listen(1)
        listener.settimeout(3)
        failures = []

        def serve():
            try:
                with listener.accept()[0] as peer:
                    peer.settimeout(3)
                    handler(peer)
            except BaseException as error:
                failures.append(error)

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        try:
            yield path
        finally:
            worker.join(4)
            if worker.is_alive():
                raise AssertionError("Test QMP server did not finish")
            if failures:
                raise failures[0]


class QmpTests(unittest.TestCase):
    def test_negotiation_and_real_command_ids(self):
        def handler(peer):
            send(peer, GREETING)
            with peer.makefile("rb") as incoming:
                self.assertEqual(json.loads(incoming.readline()), {"execute": "qmp_capabilities", "id": 1})
                send(peer, {"return": {}, "id": 1})
                self.assertEqual(json.loads(incoming.readline()), {"execute": "query-status", "id": 2})
                send(peer, {"event": "STOP", "timestamp": {"seconds": 1, "microseconds": 0}})
                send(peer, {"return": {"running": False}, "id": 2})
                self.assertEqual(incoming.read(), b"")
        with monitor(handler) as path:
            client = qmp.Qmp(path)
            try:
                self.assertEqual(client.greeting, GREETING)
                self.assertEqual(client.execute("query-status"), {"running": False})
            finally:
                client.close()

    def test_wrong_first_message_is_diagnosed_and_connection_closed(self):
        for first in ({"event": "STOP"}, {"return": {}}, {"QMP": {}}, ["QMP"], None):
            def handler(peer):
                send(peer, first)
                self.assertEqual(peer.recv(1), b"")
            with self.subTest(first=first), monitor(handler) as path:
                with self.assertRaisesRegex(RuntimeError, "QMP greeting:|Non-object QMP message:"):
                    qmp.Qmp(path)

    def test_bad_negotiation_never_becomes_ready(self):
        for reply in ({"return": {}, "id": 2}, {"return": {"unexpected": True}, "id": 1},
                      {"error": {"class": "GenericError", "desc": "failed"}, "id": 1}):
            def handler(peer):
                send(peer, GREETING)
                with peer.makefile("rb") as incoming:
                    self.assertEqual(json.loads(incoming.readline()), {"execute": "qmp_capabilities", "id": 1})
                    send(peer, reply)
                    self.assertEqual(incoming.read(), b"")
            with self.subTest(reply=reply), monitor(handler) as path:
                with self.assertRaises(RuntimeError):
                    qmp.Qmp(path)


if __name__ == "__main__":
    unittest.main()
