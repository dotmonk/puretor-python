"""A local SOCKS5 proxy that tunnels TCP connections through Tor.

Point any SOCKS5-aware application (curl --socks5-hostname, browsers, etc.) at
this proxy and its connections are routed over the Tor network.  Each inbound
connection gets its own fresh circuit, so connections are isolated from one
another.
"""

from __future__ import annotations

import socket
import struct
import threading

from .circuit import StreamClosed, TorError
from .client import TorClient

SOCKS_VERSION = 0x05


class SocksProxy:
    def __init__(self, tor: TorClient, host: str = "127.0.0.1", port: int = 9050):
        self.tor = tor
        self.host = host
        self.port = port
        self._srv = None

    def serve_forever(self) -> None:
        if not self.tor.relays:
            self.tor.bootstrap()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind((self.host, self.port))
        self._srv.listen(64)
        print(f"[puretor] SOCKS5 proxy listening on {self.host}:{self.port}")
        try:
            while True:
                conn, addr = self._srv.accept()
                threading.Thread(target=self._handle, args=(conn,), daemon=True).start()
        except KeyboardInterrupt:
            pass
        finally:
            self._srv.close()

    # -- per-connection handling --------------------------------------------
    def _handle(self, conn: socket.socket) -> None:
        try:
            target = self._negotiate(conn)
            if target is None:
                conn.close()
                return
            host, port = target
            circ = self.tor.new_circuit(exit_port=port)
            stream = circ.open_stream(host, port, timeout=self.tor.timeout)
            # success reply (bind addr/port are irrelevant; send zeros)
            conn.sendall(struct.pack(">BBBB", SOCKS_VERSION, 0x00, 0x00, 0x01)
                         + b"\x00\x00\x00\x00" + b"\x00\x00")
            self._relay(conn, circ, stream)
        except StreamClosed:
            self._fail(conn, 0x05)  # connection refused
        except (TorError, ConnectionError, OSError):
            self._fail(conn, 0x01)  # general failure
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _negotiate(self, conn: socket.socket):
        """Run the SOCKS5 greeting + CONNECT request; return (host, port)."""
        ver, nmethods = self._recvn(conn, 2)
        self._recvn(conn, nmethods)  # discard offered methods
        conn.sendall(struct.pack(">BB", SOCKS_VERSION, 0x00))  # no auth

        ver, cmd, _rsv, atyp = self._recvn(conn, 4)
        if cmd != 0x01:  # only CONNECT
            self._fail(conn, 0x07)  # command not supported
            return None
        if atyp == 0x01:      # IPv4
            host = socket.inet_ntoa(self._recvn(conn, 4))
        elif atyp == 0x03:    # domain name
            ln = self._recvn(conn, 1)[0]
            host = self._recvn(conn, ln).decode("ascii", "replace")
        elif atyp == 0x04:    # IPv6
            host = socket.inet_ntop(socket.AF_INET6, self._recvn(conn, 16))
        else:
            self._fail(conn, 0x08)  # address type not supported
            return None
        port = struct.unpack(">H", self._recvn(conn, 2))[0]
        return host, port

    @staticmethod
    def _recvn(conn: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("client closed during SOCKS negotiation")
            buf += chunk
        return buf

    @staticmethod
    def _fail(conn: socket.socket, code: int) -> None:
        try:
            conn.sendall(struct.pack(">BBBB", SOCKS_VERSION, code, 0x00, 0x01)
                         + b"\x00\x00\x00\x00" + b"\x00\x00")
        except OSError:
            pass

    # -- bidirectional piping -----------------------------------------------
    def _relay(self, conn: socket.socket, circ, stream) -> None:
        done = threading.Event()

        def local_to_tor():
            try:
                while not done.is_set():
                    data = conn.recv(MAX := 4096)
                    if not data:
                        break
                    stream.send(data)
            except (OSError, TorError):
                pass
            finally:
                done.set()

        t = threading.Thread(target=local_to_tor, daemon=True)
        t.start()
        try:
            while not done.is_set():
                data = stream.recv()
                if not data:
                    break
                conn.sendall(data)
        except (OSError, TorError, StreamClosed):
            pass
        finally:
            done.set()
            try:
                stream.close()
            except (OSError, TorError):
                pass
            try:
                circ.destroy()
                circ.link.close()
            except (OSError, TorError):
                pass
