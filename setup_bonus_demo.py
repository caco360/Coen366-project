"""Generate throwaway accounts and separate TLS certificates for a localhost demo."""

import json
import os
import secrets
import subprocess
from pathlib import Path


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.PIPE)


def setup(folder):
    folder.mkdir(mode=0o700, parents=True)
    accounts = {
        name: {"role": role, "key": secrets.token_hex(32)}
        for name, role in [("CampusSecurity", "PUBLISHER"), ("Alice", "SUBSCRIBER")]
    }
    settings = folder / "accounts.json"
    fd = os.open(settings, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as file:
        json.dump(accounts, file, indent=2)

    ca, ca_key = folder / "ca.pem", folder / "ca-key.pem"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
            "-subj", "/CN=CENRS Local Demo CA", "-keyout", ca_key, "-out", ca,
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    extensions = folder / "endpoint.cnf"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )
    for name in ("server", "publisher"):
        key, csr, cert = (folder / f"{name}{suffix}" for suffix in ("-key.pem", ".csr", ".pem"))
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
                f"/CN=CENRS {name}", "-keyout", key, "-out", csr)
        openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
                "-CAcreateserial", "-days", "30", "-extfile", extensions, "-out", cert)
        csr.unlink()
    extensions.unlink()
    ca_key.unlink()
    (folder / "ca.srl").unlink(missing_ok=True)
    return accounts


if __name__ == "__main__":
    directory = Path("data/bonus")
    try:
        setup(directory)
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.stderr.decode(errors="replace"))
    except OSError as error:
        raise SystemExit(f"Could not create demo credentials: {error}")
    print(f"Demo credentials created in {directory}")
