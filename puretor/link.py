"""The Tor link layer: a TLS connection to a guard relay plus the in-protocol
version handshake (tor-spec.txt sections 2-4).

A normal client does not authenticate itself to the relay, so the handshake is
simply:

    (TLS) -> VERSIONS ->
            <- VERSIONS, CERTS, AUTH_CHALLENGE, NETINFO
         -> NETINFO

Relay TLS certificates are self-signed; the relay's true identity is bound
later by the ntor handshake (whose keys come from the signed consensus), so we
deliberately do not validate the TLS certificate chain here.
"""

from __future__ import annotations

import socket
import ssl
import struct

from . import cells

OUR_VERSIONS = (3, 4, 5)


class LinkConnection:
    def __init__(self, sock: ssl.SSLSocket):
        self.sock = sock
        self.link_version = 2  # until negotiated
        self.reader = cells.CellReader(sock, link_version=2)

    # -- construction --------------------------------------------------------
    @classmethod
    def connect(cls, ip: str, port: int, timeout: float = 30.0,
                connect_timeout: float | None = None) -> "LinkConnection":
        # A short TCP-connect timeout lets us skip unreachable relays quickly
        # (many relays' ORPorts are filtered from a given network); the longer
        # `timeout` then applies to the handshake and subsequent cell I/O.
        raw = socket.create_connection((ip, port), timeout=connect_timeout or timeout)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        tls = ctx.wrap_socket(raw, server_hostname=None)
        tls.settimeout(timeout)
        link = cls(tls)
        link._handshake(ip)
        return link

    # -- handshake -----------------------------------------------------------
    def _handshake(self, peer_ip: str) -> None:
        # 1. Send our VERSIONS.
        payload = b"".join(struct.pack(">H", v) for v in OUR_VERSIONS)
        self._send(cells.Cell(0, cells.VERSIONS, payload))

        # 2. Read their VERSIONS and negotiate.
        their = self.reader.read_versions()
        their_versions = {
            struct.unpack(">H", their.payload[i:i + 2])[0]
            for i in range(0, len(their.payload), 2)
        }
        common = set(OUR_VERSIONS) & their_versions
        if not common:
            raise ConnectionError(f"no common link version (peer: {sorted(their_versions)})")
        self.link_version = max(common)
        self.reader.link_version = self.link_version

        # 3. Read cells until the relay's NETINFO (CERTS, AUTH_CHALLENGE, ...).
        while True:
            cell = self.reader.read_cell()
            if cell.command == cells.NETINFO:
                break

        # 4. Send our NETINFO: TIME=0, OTHER_ADDR=peer ip, no own addresses.
        try:
            addr = socket.inet_aton(peer_ip)
            other = bytes([0x04, 0x04]) + addr
        except OSError:
            other = b""  # IPv6 peer; omit (relays tolerate this)
        netinfo = struct.pack(">I", 0) + other + b"\x00"
        self._send(cells.Cell(0, cells.NETINFO, netinfo))

    # -- io ------------------------------------------------------------------
    def _send(self, cell: cells.Cell) -> None:
        self.sock.sendall(cell.encode(self.link_version))

    def send_cell(self, cell: cells.Cell) -> None:
        self._send(cell)

    def recv_cell(self) -> cells.Cell:
        return self.reader.read_cell()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass
