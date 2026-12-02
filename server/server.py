
"""CENRS Phase 1 UDP server."""

import json
import os
from queue import Full

from common import security
from server.priority import PriorityWorkers
import logging
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from common import config
from common.net import disable_udp_connreset
from common.protocol import (
    VALID_CATEGORIES,
    VALID_LOCATIONS,
    MalformedMessage,
    build_message,
    decode_message,
    encode_message,
)
from server.handlers.acks import AckHandler
from server.handlers.attachments import AttachmentHandler
from server.handlers.incidents import IncidentHandlers
from server.handlers.status import StatusHandler
from server.handlers.sync import SyncHandler
from server.reliability import TimerManager
from server.storage import Storage


# Server configuration
HOST = "127.0.0.1"
PORT = 5000
DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "server_state.json"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(message)s"
)
log = logging.getLogger("CENRS")


# These error responses already exist in protocol.py
DENIAL_TYPES = {
    "REGISTER": "REGISTER-DENIED",
    "SUBSCRIBE": "SUBSCRIPTION-DENIED",
    "UNSUBSCRIBE": "SUBSCRIPTION-DENIED",
    # Phase 2
    "PUBLISH_ALERT": "ALERT_DENIED",
    "UPDATE_ALERT": "ALERT_DENIED",
    "CLOSE_ALERT": "ALERT_DENIED",
    "STATUS_REPORT": "STATUS_REJECTED",
}


class EmergencyServer:

    def __init__(self, host=HOST, port=PORT, data_file=DATA_FILE, tcp_port=None):

        accounts_path = os.getenv("CENRS_ACCOUNTS")
        self.accounts = security.Accounts(accounts_path) if accounts_path else None
        self.tls = security.listener_context()
        self.storage = Storage(data_file)

        # Create the UDP socket
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        disable_udp_connreset(self.socket)   # a client that quit must not crash the loop
        self.socket.bind((host, port))

        # Allow multiple requests to be processed simultaneously
        self.workers = PriorityWorkers(8)

        # Connect message types to their functions
        self.handlers = {
            "REGISTER": self.register,
            "SUBSCRIBE": self.subscribe,
            "UNSUBSCRIBE": self.unsubscribe,
            "DE-REGISTER": self.deregister,
        }

        # Phase 2: ACK timers and the handlers that use them
        self.timers = TimerManager(self.storage, self.socket.sendto)
        incidents = IncidentHandlers(self.storage, self.timers, self.send)
        acks = AckHandler(self.timers)
        status = StatusHandler(self.storage)

        self.handlers.update({
            "PUBLISH_ALERT": incidents.handle_publish,
            "UPDATE_ALERT": incidents.handle_update,
            "CLOSE_ALERT": incidents.handle_close,
            "ALERT_ACK": acks.handle_ack,
            "STATUS_REPORT": status.handle_status,
            # Phase 3
            "ATTACH_REQ": AttachmentHandler(self.storage).handle_attach_req,
        })

        # Phase 3 (2.10): TCP socket for GET_ACTIVE_ALERTS.
        # tcp_port=None -> config.SERVER_TCP_PORT, or 0 (any free port) when port is 0 (tests).
        if tcp_port is None:
            tcp_port = 0 if port == 0 else config.SERVER_TCP_PORT
        self.tcp = socket.create_server((host, tcp_port))      # bind + listen
        self.tcp_workers = ThreadPoolExecutor(max_workers=4, thread_name_prefix="tcp-sync")
        self.sync = SyncHandler(self.storage, self.accounts)

    # -----------------------------------
    # Send a response to a client
    # -----------------------------------
    def send(self, address, message):

        data = encode_message(message)
        self.socket.sendto(data, address)

        log.info("SEND %s -> %s", message["type"], address)

    # -----------------------------------
    # Process received messages
    # -----------------------------------
    def handle(self, data, address):

        try:
            message = decode_message(data)

        except MalformedMessage as error:
            log.warning("BAD MESSAGE %s: %s", address, error)
            self.reject_malformed(data, address, str(error))
            return

        kind = message["type"]
        log.info("RECV %s <- %s", kind, address)

        # Find the function responsible for this message
        handler = self.handlers.get(kind)

        if handler is None:
            log.info("%s belongs to a later phase", kind)
            return

        try:
            if self.accounts:
                self.authenticate(message, address)
            response = handler(message, address)

        except ValueError as error:
            if kind == "ATTACH_REQ":
                self.send(address, build_message("ATTACH_DENIED", rq=message["rq"],
                          incident_id=message["incident_id"], reason=str(error)))
            else:
                self.reject(kind, message["rq"], address, str(error))
            return

        except Exception:
            log.exception("Unexpected error while handling %s", kind)
            return

        # Only send a response when one is defined
        if response is not None:
            self.send(address, response)

    def authenticate(self, message, address):
        kind = message["type"]
        name = message["name"] if kind == "REGISTER" else self.storage.online_name(address)
        if name is None:
            raise ValueError("Not_Registered")
        if (kind in ("ALERT_ACK", "DE-REGISTER") and message["name"] != name
                or not self.accounts.verify(message, name)):
            raise ValueError("Authentication_Failed")

    # -----------------------------------
    # Reject an invalid request
    # -----------------------------------
    def reject(self, kind, rq, address, reason):

        reply_type = DENIAL_TYPES.get(kind)

        if reply_type is None:
            log.warning("REJECT %s: %s", kind, reason)
            return

        response = build_message(
            reply_type,
            rq=rq,
            reason=reason
        )

        self.send(address, response)

    # -----------------------------------
    # Handle malformed JSON messages
    # -----------------------------------
    def reject_malformed(self, data, address, reason):

        try:
            raw = json.loads(data)

            if isinstance(raw, dict) and type(raw.get("rq")) is int:
                self.reject(
                    raw.get("type"),
                    raw["rq"],
                    address,
                    reason
                )

        except (ValueError, TypeError, UnicodeError):
            pass

    # -----------------------------------
    # Registration
    # -----------------------------------
    def register(self, message, address):

        self.storage.register(message, address)

        return build_message(
            "REGISTERED",
            rq=message["rq"],
            locations=sorted(VALID_LOCATIONS),
            categories=sorted(VALID_CATEGORIES),
        )

    # -----------------------------------
    # Subscription
    # -----------------------------------
    def subscribe(self, message, address):

        self.storage.subscribe(
            address,
            message["location"],
            message["category"]
        )

        return build_message(
            "SUBSCRIBED",
            rq=message["rq"]
        )

    # -----------------------------------
    # Unsubscribe
    # -----------------------------------
    def unsubscribe(self, message, address):

        self.storage.unsubscribe(
            address,
            message["location"],
            message["category"]
        )

        log.info("Removed subscription for %s", address)

    # -----------------------------------
    # Deregistration
    # -----------------------------------
    def deregister(self, message, address):

        self.storage.deregister(
            address,
            message["name"]
        )

        log.info("Processed DE-REGISTER for %s", message["name"])

    # -----------------------------------
    # TCP accept loop (its own thread, so UDP never waits for TCP)
    # -----------------------------------
    def tcp_accept_loop(self):

        while True:
            try:
                conn, address = self.tcp.accept()
            except OSError:
                break                       # socket closed at shutdown
            self.tcp_workers.submit(security.serve_tls, self.sync.handle_connection,
                                    conn, self.tls, config.TCP_IO_TIMEOUT, address)
    
    # -----------------------------------
    # Start the server
    # -----------------------------------
    def serve_forever(self):
        threading.Thread(target=self.tcp_accept_loop, name="tcp-listen", daemon=True).start()

        log.info("UDP server listening at %s", self.socket.getsockname())
        log.info("TCP server listening at %s (GET_ACTIVE_ALERTS)", self.tcp.getsockname())

        try:
            while True:
                try:
                    data, address = self.socket.recvfrom(65535)
                except ConnectionResetError:
                    continue   # stale ICMP error from an earlier send; UDP keeps going
                try:
                    message = decode_message(data)
                    urgent = (message["type"] in ("CLOSE_ALERT", "ALERT_ACK") or
                              (message["type"] in ("PUBLISH_ALERT", "UPDATE_ALERT")
                               and message["severity"] == "CRITICAL"))
                except MalformedMessage:
                    urgent = False
                try:
                    self.workers.submit(self.handle, data, address, priority=0 if urgent else 1)
                except Full:
                    log.warning("UDP queue full, dropped request from %s", address)

        except KeyboardInterrupt:
            log.info("Server shutting down")

        finally:
            self.timers.shutdown()
            self.tcp.close()
            self.tcp_workers.shutdown(wait=False)
            self.workers.shutdown(wait=True)
            self.socket.close()


if __name__ == "__main__":
    EmergencyServer().serve_forever()
