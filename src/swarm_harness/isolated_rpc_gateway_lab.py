"""Disposable TCP bridge from an isolated worker network to a host controller.

This service holds no account secret, database DSN, artifact key, or Docker
socket. The host controller owns the lease RPC and scoped egress relay; the
bridge only exposes those two fixed ports to workers on ``worker_net``.
"""

from __future__ import annotations

import os
import socket
import socketserver
from threading import Thread


_HOST = "host.docker.internal"


def _port(name: str) -> int:
    value = os.environ.get(name, "")
    if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 65535:
        raise ValueError(f"{name} must be a bounded port")
    return int(value)


def _forward(source: socket.socket, destination: socket.socket) -> None:
    try:
        while chunk := source.recv(65536):
            destination.sendall(chunk)
    except OSError:
        pass
    try:
        destination.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _bridge(upstream_port: int) -> type[socketserver.BaseRequestHandler]:
    class Bridge(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            # The bridge must outlive the worker's 20-second HTTP/RPC client.
            self.request.settimeout(25)
            try:
                with socket.create_connection((_HOST, upstream_port), timeout=25) as upstream:
                    upstream.settimeout(25)
                    request_thread = Thread(
                        target=_forward, args=(self.request, upstream), daemon=True,
                    )
                    request_thread.start()
                    _forward(upstream, self.request)
                    request_thread.join(timeout=2)
            except OSError:
                pass

    return Bridge


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    relay_port = _port("ISOLATED_HOST_RELAY_PORT")
    rpc_port = _port("ISOLATED_HOST_RPC_PORT")
    servers = (
        _Server(("0.0.0.0", 8081), _bridge(relay_port)),
        _Server(("0.0.0.0", 8082), _bridge(rpc_port)),
    )
    thread = Thread(target=servers[0].serve_forever, daemon=True)
    thread.start()
    print("ISOLATED_RPC_GATEWAY_READY", flush=True)
    try:
        servers[1].serve_forever()
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        thread.join(timeout=3)


if __name__ == "__main__":
    main()
