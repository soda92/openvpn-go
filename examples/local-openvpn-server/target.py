#!/usr/bin/env python3
"""Tiny raw HTTP/1.1 target for the local OpenVPN test harness.

Logs every accepted TCP connection and raw HTTP request bytes as JSON lines so
the control-plane test can compare OpenVPN C/curl vs openpvn-go requests
byte-for-byte. Returns a fixed 302 response similar to the hospital target.
"""
from __future__ import annotations

import argparse
import json
import socket
import threading
import time
from pathlib import Path

RESPONSE_BODY = b""
RESPONSE_HEAD = (
    b"HTTP/1.1 302 Found\r\n"
    b"Location: http://10.8.0.1:8080/redirect/\r\n"
    b"Server: demo-target\r\n"
    b"Content-Length: 0\r\n"
)


def recv_request(conn: socket.socket) -> bytes | None:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            return None if not data else data
        data += chunk
        if len(data) > 1 << 20:
            return data
    return data


def handle(conn: socket.socket, peer: tuple, conn_id: int, log_path: Path, lock: threading.Lock, forbid: list[str]) -> None:
    try:
        conn.settimeout(30)
        while True:
            req = recv_request(conn)
            if not req:
                break
            lower = req.lower()
            close = b"connection: close" in lower or b"connection:close" in lower
            violations = [item for item in forbid if item in lower]
            if violations:
                body = b"forbidden by simulated server restriction\n"
                conn.sendall(
                    b"HTTP/1.1 400 Bad Request\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                    b"Connection: close\r\n\r\n" + body
                )
                close = True
            else:
                head = RESPONSE_HEAD
                if close:
                    head = head + b"Connection: close\r\n"
                conn.sendall(head + b"\r\n" + RESPONSE_BODY)
            record = {
                "ts": time.time(),
                "conn": conn_id,
                "peer": f"{peer[0]}:{peer[1]}",
                "request": req.decode("latin1"),
                "close": close,
                "violations": [item.decode("latin1") for item in violations],
            }
            with lock:
                with log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            if close:
                break
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--log", required=True)
    ap.add_argument(
        "--forbid",
        default="",
        help="comma-separated lowercase request substrings that simulate a gateway/server restriction (returns 400)",
    )
    args = ap.parse_args()

    forbid = [
        item.strip().lower().encode("latin1")
        for item in args.forbid.split(",")
        if item.strip()
    ]
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("", encoding="utf-8")
    lock = threading.Lock()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.bind, args.port))
    srv.listen(64)
    print(f"target listening on {args.bind}:{args.port} -> {log_path}", flush=True)
    conn_id = 0
    while True:
        conn, peer = srv.accept()
        conn_id += 1
        threading.Thread(
            target=handle,
            args=(conn, peer, conn_id, log_path, lock, forbid),
            daemon=True,
        ).start()


if __name__ == "__main__":
    main()
