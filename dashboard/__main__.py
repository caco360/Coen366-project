"""Read-only local CENRS incident and delivery dashboard."""

import argparse
import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def snapshot(path):
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        state = {}
    incidents = sorted(state.get("incidents", {}).values(),
                       key=lambda incident: incident["incident_id"], reverse=True)
    public_fields = ("incident_id", "version", "location", "category", "severity",
                     "status", "title", "description")
    return {
        "incidents": [{field: incident[field] for field in public_fields} for incident in incidents],
        "deliveries": Counter(state.get("deliveries", {}).values()),
        "stats": state.get("delivery_stats", {}),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=Path("data/server_state.json"))
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    homepage = Path(__file__).with_name("index.html").read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.reply(200, "text/html", homepage)
            elif self.path == "/api/state":
                try:
                    self.reply(200, "application/json", json.dumps(snapshot(args.state)).encode())
                except (ValueError, OSError, KeyError):
                    self.reply(503, "application/json", b'{"error":"State unavailable"}')
            else:
                self.send_error(404)

        def reply(self, status, media_type, body):
            self.send_response(status)
            self.send_header("Content-Type", media_type + "; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"Open http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
