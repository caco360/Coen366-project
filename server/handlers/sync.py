"""Phase 3 (spec 2.10): GET_ACTIVE_ALERTS over TCP.

A client opens a TCP connection to the server's TCP port and sends ONE line:

    {"type": "GET_ACTIVE_ALERTS", "rq": 22, "name": "Alice"}\\n

The server answers on the same connection, then closes it:

    {"type": "ACTIVE_ALERTS", "rq": 22, "number_alerts": 2}\\n
    {"type": "INCIDENT_RECORD", "rq": 22, "incident_id": "INC001", ...}\\n     <- 1st record
    {"type": "INCIDENT_RECORD", "rq": 22, "incident_id": "INC003", ...}\\n     <- 2nd record

or, if the name is unknown:

    {"type": "ACTIVE_ALERTS_DENIED", "rq": 22, "reason": "Not_Registered"}\\n

Framing is the same as for attachments: one JSON object per line. The client knows
how many record lines to read because number_alerts comes first.
"""

import logging

from common import config
from common.protocol import MalformedMessage, build_message, decode_message, encode_message
from server.handlers.incidents import matches

log = logging.getLogger("CENRS")

MAX_LINE = 64 * 1024          # a request line longer than this is rejected as malformed


class SyncHandler:

    def __init__(self, storage, accounts=None):
        self.storage = storage
        self.accounts = accounts

    # -----------------------------------
    # Which incidents does this user get?
    # -----------------------------------
    def active_incidents_for(self, name):
        """ACTIVE incidents matching at least one of the user's subscriptions, sorted by ID.

        Raises ValueError("Not_Registered") if the name is not in the (persisted) user table.
        We check the saved profile, not the current UDP session, so a client can resync
        right after a server restart, before it has re-registered.
        """

        user = self.storage.get_user(name)

        if user is None:
            raise ValueError("Not_Registered")

        result = []

        for incident in self.storage.list_incidents().values():

            if incident["status"] != "ACTIVE":
                continue

            if any(matches(location, category, incident)
                   for location, category in user["subscriptions"]):
                result.append(incident)

        return sorted(result, key=lambda incident: incident["incident_id"])

    # -----------------------------------
    # One TCP connection (runs on a tcp-sync worker thread)
    # -----------------------------------
    def handle_connection(self, conn, address):

        with conn:
            try:
                conn.settimeout(config.TCP_IO_TIMEOUT)
                stream = conn.makefile("rb")

                request = decode_message(stream.readline(MAX_LINE))

                if request["type"] != "GET_ACTIVE_ALERTS":
                    raise MalformedMessage("Expected_GET_ACTIVE_ALERTS")

                rq, name = request["rq"], request["name"]
                log.info("[TCP RECV] GET_ACTIVE_ALERTS rq=%d name=%s from %s", rq, name, address)

                try:
                    if self.accounts and not self.accounts.verify(request, name):
                        raise ValueError("Authentication_Failed")
                    incidents = self.active_incidents_for(name)
                except ValueError as error:
                    self._send(conn, address, build_message(
                        "ACTIVE_ALERTS_DENIED", rq=rq, reason=str(error)))
                    return

                # Header first (tells the client how many lines follow), then one line per record.
                self._send(conn, address, build_message(
                    "ACTIVE_ALERTS", rq=rq, number_alerts=len(incidents)))

                for incident in incidents:
                    self._send(conn, address, self._record(rq, incident))

            except (MalformedMessage, OSError) as error:
                # Bad/missing request line, timeout, or client disconnected: just close.
                log.warning("[TCP] sync connection from %s aborted: %s", address, error)

    # -----------------------------------
    # Helpers
    # -----------------------------------
    @staticmethod
    def _record(rq, incident):
        """Everything a client needs to rebuild the current state of one incident."""

        return build_message(
            "INCIDENT_RECORD", rq=rq,
            incident_id=incident["incident_id"], version=incident["version"],
            category=incident["category"], location=incident["location"],
            severity=incident["severity"], status=incident["status"],
            title=incident["title"], description=incident["description"],
            attachment=incident["attachment"],
        )

    @staticmethod
    def _send(conn, address, message):
        conn.sendall(encode_message(message) + b"\n")

        if message["type"] == "INCIDENT_RECORD":
            log.info("[TCP SEND]   record %s v%d to %s",
                     message["incident_id"], message["version"], address)
        else:
            log.info("[TCP SEND] %s rq=%d to %s %s", message["type"], message["rq"], address,
                     message.get("number_alerts", message.get("reason", "")))
