"""Phase 3 (spec 2.10): the `sync` command, GET_ACTIVE_ALERTS over TCP.

Used when a client starts late (an incident already started) or comes back after being
offline or after a server restart. UDP alerts sent while we were away are lost; this
asks the server for the current state over a reliable TCP connection.

    client --TCP connect--> server (SERVER_TCP_PORT)
           -- GET_ACTIVE_ALERTS rq name -->
           <-- ACTIVE_ALERTS rq N --              (or ACTIVE_ALERTS_DENIED rq reason)
           <-- INCIDENT_RECORD ... --  x N        (one JSON line each)
    server closes the connection.
"""

import json

from client.transfer import send_line
from common import config, security
from common.protocol import MalformedMessage, build_message, decode_message


def read_line(client, stream):
    """Read one JSON line. An empty read means the server closed the connection early."""

    line = stream.readline()
    if not line:
        raise MalformedMessage("Connection_Closed_Early")

    message = decode_message(line)
    client.log.info("TCP RECV %s", json.dumps(message, ensure_ascii=False))
    return message


def get_active_alerts(client):
    """Run one GET_ACTIVE_ALERTS exchange and merge the records. Returns a one-line result."""

    rq = client.rq.next()

    try:
        with security.connect(client.server_tcp, config.TCP_CONNECT_TIMEOUT, client.tls_client) as conn:
            conn.settimeout(config.TCP_IO_TIMEOUT)
            request = build_message("GET_ACTIVE_ALERTS", rq=rq, name=client.name)
            send_line(client, conn, security.sign(request, client.auth_key))

            stream = conn.makefile("rb")
            header = read_line(client, stream)

            if header["type"] == "ACTIVE_ALERTS_DENIED":
                return f"ACTIVE_ALERTS_DENIED {header['reason']}"
            if header["type"] != "ACTIVE_ALERTS" or header["rq"] != rq:
                return f"unexpected reply {header['type']} rq={header['rq']}"

            # The header tells us exactly how many record lines follow.
            records = []
            for _ in range(header["number_alerts"]):
                record = read_line(client, stream)
                if record["type"] != "INCIDENT_RECORD" or record["rq"] != rq:
                    raise MalformedMessage("Expected_INCIDENT_RECORD")
                records.append(record)

    except (OSError, MalformedMessage) as error:
        # Server down, connection refused, timeout, or a broken reply: nothing is merged.
        return f"sync failed: {type(error).__name__}: {error}"

    new = client.merge_records(records)
    return f"{len(records)} active alert(s) on the server, {new} new or newer than what we had"
