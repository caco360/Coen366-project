"""Regression checks for the bonus protocol and dashboard."""

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from shutil import which
from unittest.mock import patch

from client.client import Client
from common.protocol import build_message
from common.security import Accounts, sign
from dashboard.__main__ import snapshot
from server.priority import PriorityWorkers
from server.server import EmergencyServer
from setup_bonus_demo import setup


class BonusTests(unittest.TestCase):
    def test_authentication_rejects_replay_and_role_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "accounts.json"
            key = "01" * 32
            path.write_text(json.dumps({"Alice": {"role": "SUBSCRIBER", "key": key}}))
            accounts = Accounts(path)
            request = build_message("REGISTER", name="Alice", role="SUBSCRIBER",
                                    ip="127.0.0.1", udp_port=5011, tcp_port=6011)
            signed = sign(request, key)
            self.assertTrue(accounts.verify(signed, "Alice"))
            self.assertFalse(accounts.verify(signed, "Alice"))
            self.assertFalse(accounts.verify(sign(dict(request, role="BOTH"), key), "Alice"))
            self.assertFalse(accounts.verify(sign(request, "02" * 32), "Alice"))

    def test_urgent_work_overtakes_waiting_normal_work(self):
        workers = PriorityWorkers(1)
        wait = threading.Event()
        order = []
        try:
            workers.submit(wait.wait, 2)
            workers.submit(order.append, "ordinary")
            workers.submit(order.append, "critical", priority=0)
        finally:
            wait.set()
            workers.shutdown()
        self.assertEqual(order, ["critical", "ordinary"])

    @unittest.skipUnless(which("openssl"), "OpenSSL is needed to generate test certificates")
    def test_authenticated_tls_sync_and_gzip_attachment(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            demo = root / "credentials"
            accounts = setup(demo)
            path = root / "state.json"
            env = {"CENRS_ACCOUNTS": str(demo / "accounts.json"),
                   "CENRS_TLS_CA": str(demo / "ca.pem"), "CENRS_GZIP": "1"}
            with patch.dict(os.environ, env | {
                    "CENRS_TLS_CERT": str(demo / "server.pem"),
                    "CENRS_TLS_KEY": str(demo / "server-key.pem")}):
                server = EmergencyServer(host="127.0.0.1", port=0, data_file=path)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def client(name, role, key):
                with patch.dict(os.environ, env | {
                        "CENRS_AUTH_KEY": key, "CENRS_TLS_CERT": str(demo / "publisher.pem"),
                        "CENRS_TLS_KEY": str(demo / "publisher-key.pem")}):
                    peer = Client(name, role, udp_port=0,
                                  tcp_port=0 if role == "PUBLISHER" else 7999, data_dir=root,
                                  server=server.socket.getsockname(),
                                  server_tcp_port=server.tcp.getsockname()[1])
                peer.start()
                self.addCleanup(peer.stop)
                return peer

            pub = client("CampusSecurity", "PUBLISHER", accounts["CampusSecurity"]["key"])
            rejected = client("Alice", "SUBSCRIBER", "00" * 32)
            sub = client("Alice", "SUBSCRIBER", accounts["Alice"]["key"])
            try:
                self.assertEqual(rejected.register()["reason"], "Authentication_Failed")
                self.assertEqual(pub.register()["type"], "REGISTERED")
                self.assertEqual(sub.register()["type"], "REGISTERED")
                data = b"Use the nearest exit.\n" * 3000
                (pub.shared / "instructions.txt").write_bytes(data)
                incident = pub.publish("FIRE", "HALL", "INFO", "Drill", "Stay calm", "instructions.txt")
                self.assertEqual(incident["type"], "ALERT_ACCEPTED")
                sub.subscribe("HALL", "FIRE")
                self.assertIn("1 active alert(s)", sub.get_active_alerts())
                with patch.dict(os.environ, env), self.assertLogs(pub.log, "INFO") as log:
                    result = sub.attach(incident["incident_id"], "instructions.txt")
                self.assertTrue(result.startswith("saved "), result)
                self.assertTrue(any(", gzip" in line for line in log.output))
                self.assertEqual((sub.downloads / "instructions.txt").read_bytes(), data)
                self.assertEqual(snapshot(path)["incidents"][0]["title"], "Drill")
            finally:
                pub.stop()
                sub.stop()
                rejected.stop()
                server.timers.shutdown()
                server.workers.shutdown()
                server.tcp.close()
                server.tcp_workers.shutdown()
                server.socket.close()


if __name__ == "__main__":
    unittest.main()
