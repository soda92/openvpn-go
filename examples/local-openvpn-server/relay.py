#!/usr/bin/env python3
"""Bridge an OpenVPN UDP peer between network namespaces via filesystem Unix sockets.

Modes:
  server --unix SOCK --target 127.0.0.1:12000
      Listen on a Unix datagram socket (path accessible from other netns).
      Each Unix peer gets its own ephemeral UDP socket to the OpenVPN server so
      the server sees distinct client source ports.
  client --listen 127.0.0.1:11941 --unix CLIENT_SOCK --server SERVER_SOCK
      Listen for local OpenVPN client UDP packets and forward them through the
      Unix datagram socket to the server-side relay.
"""
from __future__ import annotations

import argparse
import os
import select
import socket


def _unlink(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def run_server(unix_path: str, target_host: str, target_port: int) -> None:
    _unlink(unix_path)
    ux = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    ux.bind(unix_path)
    os.chmod(unix_path, 0o777)
    target = (target_host, target_port)
    unix_peers: dict[tuple, socket.socket] = {}
    fd_kind: dict[socket.socket, tuple[str, object]] = {ux: ("unix", None)}

    while True:
        ready, _, _ = select.select(list(fd_kind), [], [])
        for sock in ready:
            kind, key = fd_kind[sock]
            if kind == "unix":
                data, peer = ux.recvfrom(65535)
                udp = unix_peers.get(peer)
                if udp is None:
                    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    udp.bind(("127.0.0.1", 0))
                    unix_peers[peer] = udp
                    fd_kind[udp] = ("udp", peer)
                udp.sendto(data, target)
            else:
                data, _ = sock.recvfrom(65535)
                ux.sendto(data, key)


def run_client(listen_host: str, listen_port: int, unix_path: str, server_sock_path: str) -> None:
    _unlink(unix_path)
    ux = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    ux.bind(unix_path)
    os.chmod(unix_path, 0o777)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp.bind((listen_host, listen_port))
    last_client_addr = None
    while True:
        ready, _, _ = select.select([udp, ux], [], [])
        if udp in ready:
            data, addr = udp.recvfrom(65535)
            last_client_addr = addr
            ux.sendto(data, server_sock_path)
        if ux in ready:
            data, _ = ux.recvfrom(65535)
            if last_client_addr is not None:
                udp.sendto(data, last_client_addr)


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    srv = sub.add_parser("server")
    srv.add_argument("--unix", required=True)
    srv.add_argument("--target", required=True, help="host:port")
    cli = sub.add_parser("client")
    cli.add_argument("--listen", default="127.0.0.1:11941")
    cli.add_argument("--unix", required=True)
    cli.add_argument("--server-sock", required=True)
    args = ap.parse_args()

    if args.mode == "server":
        host, port = args.target.rsplit(":", 1)
        run_server(args.unix, host, int(port))
    else:
        host, port = args.listen.rsplit(":", 1)
        run_client(host, int(port), args.unix, args.server_sock)


if __name__ == "__main__":
    main()
