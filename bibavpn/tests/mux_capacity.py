#!/usr/bin/env python3
"""Local regression: new proxy requests survive a full mux session.

Run after cargo build -p bibavpn --bins:
    python3 bibavpn/tests/mux_capacity.py target/debug
"""
import argparse
import contextlib
import http.client
import http.server
import os
import re
import secrets
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request
from pathlib import Path


def receive(sock, count):
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        assert part, f"connection closed after {len(data)}/{count} bytes"
        data += part
    return data


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while data := self.request.recv(65536):
                self.request.sendall(data)
        except OSError:
            pass


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = f"{self.server.server_port} {self.headers.get('Host')} {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def start_origin(stack, ipv6=False):
    class Server(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ipv6 else socket.AF_INET

    server = stack.enter_context(Server(("::1" if ipv6 else "127.0.0.1", 0), Origin))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server.server_port


def check_forward(http_port, destinations):
    with socket.create_connection(("127.0.0.1", http_port), 5) as sock:
        # Send both heads together. A read may return bytes for the next origin.
        sock.sendall(b"".join(
            f"GET http://{host}:{port}/x?q={i} HTTP/1.1\r\nHost: stale.test\r\n\r\n".encode()
            for i, (host, port) in enumerate(destinations)))
        with sock.makefile("rb") as reader:
            for i, (host, port) in enumerate(destinations):
                status = reader.readline()
                assert status.startswith(b"HTTP/1.1 200 "), status
                headers = http.client.parse_headers(reader)
                body = reader.read(int(headers["Content-Length"]))
                assert body == f"{port} {host}:{port} /x?q={i}".encode(), body


def check_refusal(http_port, socks_port, host):
    # Reserve the target without listening so no other test can take the port.
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        with socket.create_connection(("127.0.0.1", http_port), 5) as sock:
            sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
            assert receive(sock, 13) == b"HTTP/1.1 502 "
        with socket.create_connection(("127.0.0.1", socks_port), 5) as sock:
            sock.sendall(b"\x05\x01\x00")
            assert receive(sock, 2) == b"\x05\x00"
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + struct.pack("!H", port))
            reply = receive(sock, 10)
            assert reply[0] == 5 and reply[1] != 0, reply


@contextlib.contextmanager
def process(args, log):
    with log.open("wb") as output:
        child = subprocess.Popen(args, stdout=output, stderr=output,
                                 env={**os.environ, "RUST_LOG": "info", "NO_COLOR": "1"})
        try:
            yield child
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def ready(port, child):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        assert child.poll() is None, "test process exited before listening"
        try:
            with socket.create_connection(("127.0.0.1", port), 0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError("test listener did not start")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    args = parser.parse_args()
    binaries = args.binaries.resolve()
    # One 64 MiB session fits 32 small streams at the initial 2 MiB window.
    check_capacity(binaries, [], 32)
    check_capacity(binaries, ["--mux-window-mib", "1"], 64)


def check_capacity(binaries, window_args, capacity):
    with tempfile.TemporaryDirectory(prefix="biba-capacity-test-") as temporary:
        logs = Path(temporary)
        with contextlib.ExitStack() as stack:
            echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo)
            echo.daemon_threads = True
            stack.callback(echo.server_close)
            threading.Thread(target=echo.serve_forever, daemon=True).start()
            stack.callback(echo.shutdown)
            server_port, socks_port, http_port, metrics_port = (free_port() for _ in range(4))
            token, psk = secrets.token_hex(32), secrets.token_hex(32)
            server = stack.enter_context(process([
                str(binaries / "bibavpn-server"), "--listen", f"127.0.0.1:{server_port}",
                "--self-signed-san", "localhost", "--token", token, "--psk", psk,
                "--max-concurrent-sessions", "4",
                *window_args,
                "--metrics-listen", f"127.0.0.1:{metrics_port}",
            ], logs / "server.log"))
            ready(server_port, server)
            client = stack.enter_context(process([
                str(binaries / "bibavpn-client"), "--server", f"127.0.0.1:{server_port}",
                "--sni", "localhost", "--insecure", "--token", token, "--psk", psk,
                "--socks5", f"127.0.0.1:{socks_port}",
                "--http-proxy", f"127.0.0.1:{http_port}", "--ws-parallel", "1",
                *window_args,
            ], logs / "client.log"))
            ready(socks_port, client)
            # libc resolves this abbreviated IPv4 locally; the proxy sees a domain,
            # avoiding its intentional direct bypass for literal private addresses.
            target = "127.1"
            target_port = echo.server_address[1]
            for host in ("127.0.0.1", target):
                check_refusal(http_port, socks_port, host)
            first, second = start_origin(stack), start_origin(stack)
            check_forward(http_port, [("127.0.0.1", first), (target, second)])
            if socket.has_ipv6:
                check_forward(http_port, [("[::1]", start_origin(stack, ipv6=True))])
            print("Refused direct and mux connects, per-request HTTP routing OK", flush=True)

            # Bypass environment proxies: this test only talks to local processes.
            metrics_http = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def expect_sessions(expected):
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    with metrics_http.open(f"http://127.0.0.1:{metrics_port}/metrics", timeout=1) as response:
                        metrics = response.read().decode()
                    active = int(re.search(r"^bibavpn_active_sessions (\d+)$", metrics, re.M)[1])
                    busy = int(re.search(r"^bibavpn_sessions_rejected_busy_total (\d+)$", metrics, re.M)[1])
                    assert busy == 0, "closed fallback sessions exhausted the server limit"
                    if active == expected:
                        return
                    time.sleep(0.05)
                raise AssertionError(f"expected {expected} active sessions, got {active}")

            def connect_socks():
                sock = stack.enter_context(socket.create_connection(("127.0.0.1", socks_port), 5))
                sock.sendall(b"\x05\x01\x00")
                assert receive(sock, 2) == b"\x05\x00"
                host = target.encode()
                sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", target_port))
                assert receive(sock, 10)[1] == 0
                return sock

            held = []
            for index in range(capacity):
                sock = connect_socks()
                sock.sendall(b"held")
                assert receive(sock, 4) == b"held", f"stream {index + 1}"
                held.append(sock)
            client_log = re.sub(r"\x1b\[[0-9;]*m", "", (logs / "client.log").read_text())
            assert "credit_negotiated=true" in client_log, client_log[-2000:]
            expect_sessions(1)
            print(f"{capacity} mux streams held open", flush=True)
            # More requests than the server limit, with mux kept full throughout.
            for kind in ("HTTP CONNECT", "SOCKS") * 4:
                if kind == "SOCKS":
                    sock = connect_socks()
                else:
                    sock = stack.enter_context(socket.create_connection(("127.0.0.1", http_port), 5))
                    sock.sendall(f"CONNECT {target}:{target_port} HTTP/1.1\r\nHost: {target}:{target_port}\r\n\r\n".encode())
                    header = b""
                    while not header.endswith(b"\r\n\r\n"):
                        header += receive(sock, 1)
                    assert b"200" in header.split(b"\r\n")[0]
                sock.sendall(b"overflow")
                assert receive(sock, 8) == b"overflow", kind
                expect_sessions(2)
                sock.close()
                expect_sessions(1)
                print(f"{kind} overflow request succeeded", flush=True)
            check_forward(http_port, [(target, first)])
            expect_sessions(1)
            print("HTTP forward overflow request reached the origin", flush=True)
            for sock in held:
                sock.sendall(b"still alive")
                assert receive(sock, 11) == b"still alive"
            print(f"Original {capacity} streams remain usable", flush=True)


if __name__ == "__main__":
    main()
