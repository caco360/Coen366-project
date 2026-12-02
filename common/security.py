"""Optional authenticated requests and verified TLS for CENRS."""

import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import threading
import time
from pathlib import Path

PROOF_FIELDS = {"auth_nonce", "auth_time", "auth_tag"}
AUTH_WINDOW = 60


def tag(message, key):
    payload = {field: value for field, value in message.items() if field != "auth_tag"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(bytes.fromhex(key), canonical, hashlib.sha256).hexdigest()


def sign(message, key):
    if not key:
        return message
    signed = dict(message, auth_nonce=secrets.token_hex(16), auth_time=int(time.time()))
    signed["auth_tag"] = tag(signed, key)
    return signed


def redact(message):
    return {field: value for field, value in message.items() if field not in PROOF_FIELDS}


class Accounts:
    def __init__(self, path):
        self.entries = json.loads(Path(path).read_text(encoding="utf-8"))
        for account in self.entries.values():
            if (account["role"] not in {"SUBSCRIBER", "PUBLISHER", "BOTH"}
                    or len(bytes.fromhex(account["key"])) != 32):
                raise ValueError("Each account needs a valid role and a 32-byte hex key")
        self.seen = {}
        self.lock = threading.Lock()

    def verify(self, message, name):
        account = self.entries.get(name)
        if account is None or message.get("role", account["role"]) != account["role"]:
            return False

        stamp, nonce, proof = (message.get(field) for field in
                               ("auth_time", "auth_nonce", "auth_tag"))
        now = time.time()
        if (type(stamp) is not int or abs(now - stamp) > AUTH_WINDOW
                or not isinstance(nonce, str) or len(nonce) != 32
                or not isinstance(proof, str) or len(proof) != 64 or not proof.isascii()):
            return False
        if not hmac.compare_digest(proof, tag(message, account["key"])):
            return False

        with self.lock:
            self.seen = {key: expiry for key, expiry in self.seen.items() if expiry >= now}
            pair = (name, nonce)
            if pair in self.seen:
                return False
            self.seen[pair] = stamp + AUTH_WINDOW
            return True


def listener_context():
    cert, key = os.getenv("CENRS_TLS_CERT"), os.getenv("CENRS_TLS_KEY")
    if not cert and not key:
        return None
    if not cert or not key:
        raise ValueError("Set both CENRS_TLS_CERT and CENRS_TLS_KEY")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context


def client_context():
    ca = os.getenv("CENRS_TLS_CA")
    if not ca:
        return None
    context = ssl.create_default_context(cafile=ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def connect(address, timeout, context):
    raw = socket.create_connection(address, timeout=timeout)
    if context is None:
        return raw
    try:
        return context.wrap_socket(raw, server_hostname=address[0])
    except BaseException:
        raw.close()
        raise


def serve_tls(handler, conn, context, timeout, *args):
    with conn:
        conn.settimeout(timeout)
        if context is None:
            handler(conn, *args)
            return
        try:
            with context.wrap_socket(conn, server_side=True) as secure:
                handler(secure, *args)
        except OSError as error:
            import logging
            logging.getLogger("CENRS").warning("TLS session ended: %s", error)
