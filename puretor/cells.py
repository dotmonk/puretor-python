"""Tor cell framing (tor-spec.txt section 3).

A *cell* is the fixed unit of communication on a Tor link.  For link
protocol versions >= 4 a fixed-length cell is::

    CircID   [4 bytes]
    Command  [1 byte]
    Payload  [509 bytes]            -> total 514 bytes

For versions < 4 the CircID is 2 bytes (total 512).  A handful of commands
carry *variable-length* payloads::

    CircID   [2 or 4 bytes]
    Command  [1 byte]
    Length   [2 bytes]
    Payload  [Length bytes]

The VERSIONS cell is special: it is always parsed with a 2-byte CircID and a
2-byte length, because the link version (and therefore the CircID width) has
not been negotiated yet.
"""

from __future__ import annotations

import struct

# --- Cell commands -----------------------------------------------------------
PADDING = 0
CREATE = 1
CREATED = 2
RELAY = 3
DESTROY = 4
CREATE_FAST = 5
CREATED_FAST = 6
VERSIONS = 7
NETINFO = 8
RELAY_EARLY = 9
CREATE2 = 10
CREATED2 = 11
# Variable-length commands (>= 128)
VPADDING = 128
CERTS = 129
AUTH_CHALLENGE = 130
AUTHENTICATE = 131
AUTHORIZE = 132

PAYLOAD_LEN = 509

# Commands whose cells are variable-length.
VAR_COMMANDS = {VERSIONS, VPADDING, CERTS, AUTH_CHALLENGE, AUTHENTICATE, AUTHORIZE}


def is_var_cell(command: int) -> bool:
    return command in VAR_COMMANDS or command >= 128


class Cell:
    """A single decoded cell: circuit id, command, and raw payload bytes."""

    __slots__ = ("circ_id", "command", "payload")

    def __init__(self, circ_id: int, command: int, payload: bytes = b""):
        self.circ_id = circ_id
        self.command = command
        self.payload = payload

    def __repr__(self) -> str:
        return f"Cell(circ_id={self.circ_id:#x}, command={self.command}, len={len(self.payload)})"

    def encode(self, link_version: int) -> bytes:
        """Serialise this cell for the wire."""
        if self.command == VERSIONS:
            # VERSIONS always: 2-byte circ id, 2-byte length.
            return struct.pack(">HBH", self.circ_id, self.command, len(self.payload)) + self.payload

        if is_var_cell(self.command):
            if link_version >= 4:
                head = struct.pack(">IBH", self.circ_id, self.command, len(self.payload))
            else:
                head = struct.pack(">HBH", self.circ_id, self.command, len(self.payload))
            return head + self.payload

        # Fixed-length cell: payload is padded/truncated to PAYLOAD_LEN.
        body = self.payload[:PAYLOAD_LEN].ljust(PAYLOAD_LEN, b"\x00")
        if link_version >= 4:
            return struct.pack(">IB", self.circ_id, self.command) + body
        return struct.pack(">HB", self.circ_id, self.command) + body


class CellReader:
    """Reads cells from a blocking socket using a known link version.

    The link version controls the CircID width.  Pass ``link_version=2`` while
    negotiating (only VERSIONS/var cells are exchanged before negotiation
    completes), then update ``link_version`` once negotiated.
    """

    def __init__(self, sock, link_version: int = 2):
        self.sock = sock
        self.link_version = link_version
        self._buf = bytearray()

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("link closed by peer")
            self._buf += chunk
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def read_cell(self) -> Cell:
        # Peek the header to learn the command, which tells us the framing.
        # During negotiation everything is variable with a 2-byte circ id; once
        # negotiated, fixed cells use the link-version circ id width.
        circ_len = 4 if self.link_version >= 4 else 2
        header = self._recv_exact(circ_len + 1)
        if circ_len == 4:
            circ_id = struct.unpack(">I", header[:4])[0]
        else:
            circ_id = struct.unpack(">H", header[:2])[0]
        command = header[circ_len]

        if is_var_cell(command):
            length = struct.unpack(">H", self._recv_exact(2))[0]
            payload = self._recv_exact(length) if length else b""
            return Cell(circ_id, command, payload)

        payload = self._recv_exact(PAYLOAD_LEN)
        return Cell(circ_id, command, payload)

    def read_versions(self) -> Cell:
        """Read the initial VERSIONS cell (2-byte circ id, 2-byte length)."""
        header = self._recv_exact(3)  # circ_id(2) + command(1)
        circ_id, command = struct.unpack(">HB", header)
        assert command == VERSIONS, f"expected VERSIONS, got {command}"
        length = struct.unpack(">H", self._recv_exact(2))[0]
        payload = self._recv_exact(length)
        return Cell(circ_id, command, payload)
