#!/usr/bin/env python3
import argparse
import json
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


class Handler(SimpleHTTPRequestHandler):
    server_version = "APPLEWORMWebKitVictim/1.0"

    def _record_mark(self, body=None):
        parsed = urlparse(self.path)
        fields = {key: values[-1] for key, values in parse_qs(parsed.query).items()}
        record = {
            "ts": time.time(),
            "remote": self.client_address[0],
            "method": self.command,
            "path": parsed.path,
            "fields": fields,
            "user_agent": self.headers.get("User-Agent", ""),
        }
        if body:
            record["body"] = body.decode("utf-8", "replace")
        with self.server.mark_log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        payload = b"OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if urlparse(self.path).path == "/mark":
            self._record_mark()
            return
        return super().do_GET()

    def do_POST(self):
        if urlparse(self.path).path == "/mark":
            length = int(self.headers.get("Content-Length", "0") or "0")
            self._record_mark(self.rfile.read(length) if length else b"")
            return
        return super().do_POST()

    def log_message(self, fmt, *args):
        with self.server.access_log.open("a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), fmt % args))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--port", required=True, type=int)
    args = parser.parse_args()

    root = Path(args.root).resolve()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    class RootedHandler(Handler):
        def __init__(self, *handler_args, **handler_kwargs):
            super().__init__(*handler_args, directory=str(root), **handler_kwargs)

    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), RootedHandler)
    httpd.mark_log = out / "marks.jsonl"
    httpd.access_log = out / "access.log"
    httpd.serve_forever()


if __name__ == "__main__":
    main()

