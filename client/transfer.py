"""Phase 3: peer-to-peer attachment transfer over TCP (spec section 2.9).

Every function takes the Client as its first argument and uses its folders
(client.shared, client.downloads), its publisher notes (client.published), its lock,
its log and its RQ counter.

    Subscriber side:  attach() -> ATTACH_REQ to the server (UDP), then download() from
                      the publisher (TCP), retrying only transfer errors.
    Publisher side:   start_listener() starts the tcp-listen thread (accept_loop), which
                      hands each connection to a pool of TCP_WORKERS threads (serve).

TCP framing: one newline-terminated JSON header, then exactly file_size raw bytes.
"""

import gzip
import json
import os
import tempfile
import zlib
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from common import config, security
from common.protocol import FileChecksum, MalformedMessage, build_message, decode_message, encode_message

CHUNK_SIZE = 64 * 1024       # files are read and written in 64 KiB pieces


def send_line(client, conn, message):
    """TCP framing: one JSON message per line."""

    conn.sendall(encode_message(message) + b"\n")
    client.log.info("TCP SEND %s", json.dumps(security.redact(message), ensure_ascii=False))


# =========================================================
# Subscriber side: the `attach` command
# =========================================================
def attach(client, incident_id, file_name):
    """ATTACH_REQ to the server (UDP), then download from the publisher (TCP).

    Only transfer errors are retried (up to TRANSFER_ATTEMPTS); refusals are reported as-is.
    Returns one line describing the result.
    """

    if Path(file_name).name != file_name:
        return f"invalid file name {file_name}"

    info = client.request("ATTACH_REQ", incident_id=incident_id, file_name=file_name)

    if info is None:
        return "no reply from server (timeout)"
    if info["type"] != "ATTACH_INFO":
        return f"{info['type']} {info['reason']}"          # ATTACH_DENIED: not retried

    attempts = config.TRANSFER_ATTEMPTS
    for attempt in range(1, attempts + 1):
        status, detail = download(client, info)
        if status != "retry":
            return detail
        client.log.info("Attempt %d/%d failed: %s", attempt, attempts, detail)

    return f"failed after {attempts} attempts: {detail}"


def download(client, info):
    """One TCP attempt. Returns ("ok" | "refused" | "retry", detail)."""

    incident_id, file_name = info["incident_id"], info["file_name"]
    if Path(file_name).name != file_name or file_name in ("", ".", ".."):
        return "refused", "invalid file name"
    part = None
    wire = None

    try:
        with security.connect((info["ip"], info["tcp_port"]), config.TCP_CONNECT_TIMEOUT,
                              client.tls_client) as conn:
            conn.settimeout(config.TCP_IO_TIMEOUT)
            rq = client.rq.next()
            compression = {"accept_gzip": True} if os.getenv("CENRS_GZIP") == "1" else {}
            send_line(client, conn, build_message("GET_ATTACHMENT", rq=rq, subscriber_name=client.name,
                                                  incident_id=incident_id, file_name=file_name,
                                                  **compression))

            stream = conn.makefile("rb")
            header = decode_message(stream.readline())
            client.log.info("TCP RECV %s", json.dumps(header, ensure_ascii=False))

            if any(header.get(key) != value for key, value in
                   (("rq", rq), ("incident_id", incident_id), ("file_name", file_name))):
                return "retry", "Attachment_Reply_Mismatch"
            if header["type"] == "ATTACH_ERROR":
                return "refused", f"ATTACH_ERROR {header['reason']}"   # publisher said no
            if header["type"] != "ATTACH_DATA":
                return "retry", f"unexpected reply {header['type']}"

            # Read exactly file_size bytes, computing the CRC as we go.
            remaining = header["file_size"]
            with tempfile.NamedTemporaryFile(dir=client.downloads, suffix=".part", delete=False) as f:
                wire = Path(f.name)
                while remaining:
                    chunk = stream.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        break                                    # publisher closed early
                    f.write(chunk)
                    remaining -= len(chunk)

            if remaining:
                error = "Incomplete_Transfer"
            else:
                try:
                    part, checksum = restore_payload(wire, header)
                    error = None if checksum.hexdigest() == header["checksum"] else "Checksum_Mismatch"
                except (OSError, EOFError, zlib.error, ValueError):
                    error = "Invalid_Compressed_Payload"

            if error:
                send_line(client, conn, build_message("ATTACH_ERROR", rq=rq, incident_id=incident_id,
                                                      file_name=file_name, reason=error))
                return "retry", error

            send_line(client, conn, build_message("ATTACH_OK", rq=rq, incident_id=incident_id,
                                                  file_name=file_name))
            path = client.downloads / file_name
            part.replace(path)
            return "ok", f"saved {path} (CRC {checksum.hexdigest()})"

    except (OSError, MalformedMessage) as error:
        return "retry", f"{type(error).__name__}: {error}"     # connect failure, timeout, ...

    finally:
        for temporary in {part, wire} - {None}:
            temporary.unlink(missing_ok=True)


def restore_payload(wire, header):
    compressed = header.get("encoding") == "gzip"
    checksum = FileChecksum()
    if not compressed:
        with wire.open("rb") as f:
            for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
                checksum.update(chunk)
        return wire, checksum

    remaining = header["original_size"]
    restored = None
    try:
        with gzip.open(wire, "rb") as source, tempfile.NamedTemporaryFile(
                dir=wire.parent, suffix=".part", delete=False) as target:
            restored = Path(target.name)
            for chunk in iter(lambda: source.read(min(CHUNK_SIZE, remaining + 1)), b""):
                remaining -= len(chunk)
                if remaining < 0:
                    raise ValueError("Decompressed size exceeds header")
                checksum.update(chunk)
                target.write(chunk)
            if remaining:
                raise ValueError("Decompressed size is below header")
        return restored, checksum
    except BaseException:
        if restored is not None:
            restored.unlink(missing_ok=True)
        raise


# =========================================================
# Publisher side (tcp-listen + tcp-worker threads)
# =========================================================
def start_listener(client):
    """Open the TCP listening socket and start the tcp-listen thread.

    One thread accepts connections, a pool of TCP_WORKERS threads serves them
    (same model as the server's UDP workers).
    """

    # create_server = bind + listen, with SO_REUSEADDR on Linux/macOS so a restarted
    # publisher can reuse its port immediately (old connections may be in TIME_WAIT).
    client.tcp = socket.create_server((client.ip, client.tcp_port))
    client.tcp_port = client.tcp.getsockname()[1]       # real port if 0 was given (tests)
    client.tcp_workers = ThreadPoolExecutor(config.TCP_WORKERS, thread_name_prefix="tcp-worker")
    client.tcp.settimeout(0.25)
    client.tcp_listener = threading.Thread(target=accept_loop, args=(client,), name="tcp-listen", daemon=True)
    client.tcp_listener.start()


def accept_loop(client):

    while client.running:
        try:
            conn, _ = client.tcp.accept()
        except socket.timeout:
            continue
        except OSError:
            break                                       # socket closed by client.stop()
        client.tcp_workers.submit(security.serve_tls, lambda peer: serve(client, peer),
                                  conn, client.tls_listener, config.TCP_IO_TIMEOUT)


def serve(client, conn):
    """Answer one GET_ATTACHMENT: ATTACH_DATA line + exactly file_size bytes, or ATTACH_ERROR."""

    with conn:
        try:
            conn.settimeout(config.TCP_IO_TIMEOUT)
            stream = conn.makefile("rb")

            request = decode_message(stream.readline())
            if request["type"] != "GET_ATTACHMENT":
                raise MalformedMessage("Expected_GET_ATTACHMENT")
            client.log.info("TCP RECV %s", json.dumps(request, ensure_ascii=False))

            rq, incident_id, file_name = request["rq"], request["incident_id"], request["file_name"]
            reason = check_request(client, incident_id, file_name)

            if reason:
                send_line(client, conn, build_message("ATTACH_ERROR", rq=rq, incident_id=incident_id,
                                                      file_name=file_name, reason=reason))
                return

            path = client.shared / file_name
            with path.open("rb") as source, tempfile.TemporaryFile() as packed:
                checksum = FileChecksum()
                size = 0
                compress = request.get("accept_gzip", False)
                if compress:
                    with gzip.GzipFile(fileobj=packed, mode="wb", mtime=0) as compressor:
                        for chunk in iter(lambda: source.read(CHUNK_SIZE), b""):
                            checksum.update(chunk)
                            size += len(chunk)
                            compressor.write(chunk)
                else:
                    for chunk in iter(lambda: source.read(CHUNK_SIZE), b""):
                        checksum.update(chunk)
                        size += len(chunk)

                packed_size = packed.tell()
                use_gzip = compress and packed_size < size
                payload = packed if use_gzip else source
                length = packed_size if use_gzip else size
                fields = {"encoding": "gzip", "original_size": size} if use_gzip else {}
                client.log.info("Serving %s to %s (%s): %d of %d bytes, %s", file_name,
                                request["subscriber_name"], incident_id, length, size,
                                fields.get("encoding", "raw"))
                send_line(client, conn, build_message(
                    "ATTACH_DATA", rq=rq, incident_id=incident_id, file_name=file_name,
                    file_size=length, checksum=checksum.hexdigest(), **fields))

                if length:
                    payload.seek(0)
                    conn.sendfile(payload, count=length)

            answer = stream.readline()                  # ATTACH_OK or ATTACH_ERROR
            client.log.info("TCP RECV %s", answer.decode("utf-8", "replace").strip() or "(closed)")

        except (MalformedMessage, OSError) as error:
            client.log.warning("TCP transfer aborted: %s", error)


def check_request(client, incident_id, file_name):
    """Publisher-side checks before sending a file. Returns the ATTACH_ERROR reason or None."""

    with client.lock:
        entry = client.published.get(incident_id)

    if entry is None:
        return "Unknown_Incident"
    if entry["status"] != "ACTIVE":
        return "Incident_Closed"
    if entry["file_name"] != file_name:
        return "File_Not_For_Incident"      # also blocks names like ../x: only our own names match
    if not (client.shared / file_name).is_file():
        return "File_Not_Available"
    return None
