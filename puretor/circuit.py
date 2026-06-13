"""Circuits, relay cells, and streams (tor-spec.txt sections 5-7).

A :class:`Circuit` is built hop-by-hop over a :class:`~puretor.link.LinkConnection`
using CREATE2 (first hop) and EXTEND2 (later hops), each carrying an ntor
handshake.  Once built, application data flows over :class:`Stream` objects
which multiplex onto the circuit via RELAY_BEGIN / RELAY_DATA / RELAY_END.
"""

from __future__ import annotations

import hashlib
import socket
import struct
import threading

from . import cells
from .crypto import HopCrypto, NtorClient, rand_circ_id

# Relay commands (inside a RELAY/RELAY_EARLY cell).
RELAY_BEGIN = 1
RELAY_DATA = 2
RELAY_END = 3
RELAY_CONNECTED = 4
RELAY_SENDME = 5
RELAY_EXTEND = 6
RELAY_EXTENDED = 7
RELAY_TRUNCATE = 8
RELAY_TRUNCATED = 9
RELAY_DROP = 10
RELAY_RESOLVE = 11
RELAY_RESOLVED = 12
RELAY_BEGIN_DIR = 13
RELAY_EXTEND2 = 14
RELAY_EXTENDED2 = 15
# Onion-service (rendezvous) relay commands.
RELAY_ESTABLISH_RENDEZVOUS = 33
RELAY_INTRODUCE1 = 34
RELAY_RENDEZVOUS2 = 37
RELAY_RENDEZVOUS_ESTABLISHED = 39
RELAY_INTRODUCE_ACK = 40

MAX_RELAY_DATA = cells.PAYLOAD_LEN - 11  # 498 bytes per RELAY_DATA cell

CIRCWINDOW_START = 1000
CIRCWINDOW_INCREMENT = 100
STREAMWINDOW_START = 500
STREAMWINDOW_INCREMENT = 50

# RELAY_END reason codes -> human text (subset).
END_REASONS = {
    1: "MISC", 2: "RESOLVEFAILED", 3: "CONNECTREFUSED", 4: "EXITPOLICY",
    5: "DESTROY", 6: "DONE", 7: "TIMEOUT", 8: "NOROUTE", 9: "HIBERNATING",
    10: "INTERNAL", 11: "RESOURCELIMIT", 12: "CONNRESET", 13: "TORPROTOCOL",
    14: "NOTDIRECTORY",
}


class TorError(Exception):
    pass


class StreamClosed(Exception):
    def __init__(self, reason_code: int):
        self.reason_code = reason_code
        super().__init__(END_REASONS.get(reason_code, f"reason {reason_code}"))


class Circuit:
    def __init__(self, link):
        self.link = link
        self.circ_id = rand_circ_id(link.link_version)
        self.hops: list[HopCrypto] = []
        self.path = []  # the Relay objects, for reference
        self._streams: dict[int, "Stream"] = {}
        self._next_sid = 1
        self._send_lock = threading.Lock()
        # circuit-level deliver flow control. sendme_inc is 100 for ordinary
        # circuits but a negotiated value (e.g. 31) for onion rendezvous
        # circuits, set by the caller after the handshake.
        self._deliver_window = CIRCWINDOW_START
        self._delivered_since = 0
        self._last_data_digest = b"\x00" * 20
        self.closed = False

    # === building ==========================================================
    def build(self, path) -> "Circuit":
        """Build the circuit through *path* (a list of Relay objects)."""
        self.path = list(path)
        self._create(path[0])
        for relay in path[1:]:
            self._extend(relay)
        return self

    def _create(self, relay) -> None:
        ntor = NtorClient.create(relay.fingerprint, relay.ntor_onion_key)
        skin = ntor.onion_skin()
        payload = struct.pack(">HH", 2, len(skin)) + skin  # HTYPE=2 (ntor), HLEN
        self.link.send_cell(cells.Cell(self.circ_id, cells.CREATE2, payload))
        cell = self._recv_circuit_cell()
        if cell.command != cells.CREATED2:
            raise TorError(f"expected CREATED2, got cell command {cell.command}")
        hlen = struct.unpack(">H", cell.payload[:2])[0]
        reply = cell.payload[2:2 + hlen]
        self.hops.append(HopCrypto(ntor.complete(reply)))

    def _extend(self, relay) -> None:
        ntor = NtorClient.create(relay.fingerprint, relay.ntor_onion_key)
        skin = ntor.onion_skin()
        # Link specifiers describing the relay we want to reach.
        specs = b""
        nspec = 0
        specs += bytes([0x00, 0x06]) + socket.inet_aton(relay.ip) + struct.pack(">H", relay.or_port)
        nspec += 1
        specs += bytes([0x02, 0x14]) + relay.fingerprint
        nspec += 1
        if relay.ed25519_id:
            specs += bytes([0x03, 0x20]) + relay.ed25519_id
            nspec += 1
        data = bytes([nspec]) + specs + struct.pack(">HH", 2, len(skin)) + skin
        self._send_relay(RELAY_EXTEND2, 0, data, target=len(self.hops) - 1, early=True)

        rcmd, sid, rdata = self._recv_relay_for(expect={RELAY_EXTENDED2})
        hlen = struct.unpack(">H", rdata[:2])[0]
        reply = rdata[2:2 + hlen]
        self.hops.append(HopCrypto(ntor.complete(reply)))

    # === relay cell framing =================================================
    def _send_relay(self, relay_command: int, stream_id: int, data: bytes,
                    target: int | None = None, early: bool = False) -> None:
        if target is None:
            target = len(self.hops) - 1
        if len(data) > MAX_RELAY_DATA:
            raise ValueError("relay data too long for one cell")
        body = (
            bytes([relay_command])
            + b"\x00\x00"                      # recognized
            + struct.pack(">H", stream_id)
            + b"\x00\x00\x00\x00"              # digest (filled below)
            + struct.pack(">H", len(data))
            + data
        )
        body = body.ljust(cells.PAYLOAD_LEN, b"\x00")
        command = cells.RELAY_EARLY if early else cells.RELAY
        # The forward digest/cipher state and the link socket are shared, so all
        # outbound relay cells must be serialised (the SOCKS proxy sends from a
        # different thread than it receives).
        with self._send_lock:
            # Digest + onion encryption against the target hop and inward.
            body = self.hops[target].set_forward_digest(body)
            for hop in reversed(self.hops[:target + 1]):
                body = hop.encrypt(body)
            self.link.send_cell(cells.Cell(self.circ_id, command, body))

    def _decrypt_relay(self, payload: bytes):
        """Peel onion layers; return (hop_index, relay_command, stream_id, data)."""
        for idx, hop in enumerate(self.hops):
            payload = hop.decrypt(payload)
            recognised = hop.recognize(payload)
            if recognised is not None:
                relay_command = recognised[0]
                stream_id = struct.unpack(">H", recognised[3:5])[0]
                length = struct.unpack(">H", recognised[9:11])[0]
                data = recognised[11:11 + length]
                return idx, relay_command, stream_id, data
        raise TorError("received unrecognised relay cell (digest mismatch at every hop)")

    # === receive pump =======================================================
    def _recv_circuit_cell(self) -> cells.Cell:
        """Read the next link cell for this circuit (skip others / handle DESTROY)."""
        while True:
            cell = self.link.recv_cell()
            if cell.circ_id != self.circ_id:
                continue  # not ours (we only run one circuit per link here)
            if cell.command == cells.DESTROY:
                self.closed = True
                reason = cell.payload[0] if cell.payload else 0
                raise TorError(f"circuit destroyed by relay (reason {reason})")
            return cell

    def _pump(self):
        """Read one relay cell, dispatch flow control, and return the parsed
        (hop_index, relay_command, stream_id, data)."""
        cell = self._recv_circuit_cell()
        if cell.command not in (cells.RELAY, cells.RELAY_EARLY):
            # Unexpected fixed cell; ignore (e.g. PADDING).
            return None
        hop_idx, rcmd, sid, data = self._decrypt_relay(cell.payload)

        if rcmd == RELAY_DATA:
            self._account_circuit_data(hop_idx)
        elif rcmd == RELAY_SENDME:
            return None  # peer granting us more send window; nothing to deliver
        return hop_idx, rcmd, sid, data

    def _recv_relay_for(self, expect: set, stream_id: int = 0):
        """Pump cells until one matching *expect* (and stream) arrives."""
        while True:
            got = self._pump()
            if got is None:
                continue
            hop_idx, rcmd, sid, data = got
            if rcmd == RELAY_TRUNCATED:
                self.closed = True
                raise TorError("circuit truncated by relay")
            if sid == stream_id and rcmd in expect:
                return rcmd, sid, data
            # route data to the right stream, else drop
            self._route(rcmd, sid, data)

    def _route(self, rcmd: int, sid: int, data: bytes) -> None:
        stream = self._streams.get(sid)
        if stream is None:
            return
        if rcmd == RELAY_DATA:
            stream._inbox.extend(data)
            stream._account_data()
        elif rcmd == RELAY_END:
            stream._end_reason = data[0] if data else 6
            stream._closed = True
        elif rcmd == RELAY_CONNECTED:
            stream._connected = True

    # === flow control =======================================================
    def _account_circuit_data(self, hop_idx: int) -> None:
        self._last_data_digest = self.hops[hop_idx].b_digest.digest()
        self._deliver_window -= 1
        self._delivered_since += 1
        if self._delivered_since >= CIRCWINDOW_INCREMENT:
            self._delivered_since = 0
            self._deliver_window += CIRCWINDOW_INCREMENT
            self._send_circuit_sendme()

    def _send_circuit_sendme(self) -> None:
        # Authenticated (v1) circuit SENDME carrying the digest of the data cell
        # that triggered it. The digest is always truncated to 20 bytes, even on
        # SHA3-256 onion rendezvous circuits (tor-spec flow control).
        digest = self._last_data_digest[:20]
        payload = bytes([0x01]) + struct.pack(">H", len(digest)) + digest
        self._send_relay(RELAY_SENDME, 0, payload)

    # === streams ============================================================
    def open_stream(self, host: str, port: int, timeout: float = 30.0) -> "Stream":
        addrport = f"{host}:{port}".encode() + b"\x00"
        return self._open_stream(RELAY_BEGIN, addrport)

    def open_dir_stream(self) -> "Stream":
        """Open a directory stream (BEGIN_DIR) to the circuit's last hop."""
        return self._open_stream(RELAY_BEGIN_DIR, b"")

    def _open_stream(self, begin_command: int, payload: bytes) -> "Stream":
        sid = self._next_sid
        self._next_sid += 1
        stream = Stream(self, sid)
        self._streams[sid] = stream
        self._send_relay(begin_command, sid, payload)
        # Wait for RELAY_CONNECTED (or RELAY_END).
        while True:
            got = self._pump()
            if got is None:
                continue
            hop_idx, rcmd, rsid, data = got
            if rsid != sid:
                self._route(rcmd, rsid, data)
                continue
            if rcmd == RELAY_CONNECTED:
                stream._connected = True
                return stream
            if rcmd == RELAY_END:
                del self._streams[sid]
                raise StreamClosed(data[0] if data else 6)

    # === onion-service helpers =============================================
    def send_relay(self, relay_command: int, data: bytes, stream_id: int = 0,
                   target: int | None = None, early: bool = False) -> None:
        """Send an arbitrary relay command (used by the rendezvous protocol)."""
        self._send_relay(relay_command, stream_id, data, target=target, early=early)

    def recv_relay(self, expect: set, stream_id: int = 0):
        """Pump until a relay cell whose command is in *expect* arrives;
        returns (relay_command, stream_id, data)."""
        return self._recv_relay_for(expect, stream_id=stream_id)

    def add_hop(self, key_material, digest=hashlib.sha1) -> None:
        """Append a hop (e.g. the rendezvous 'virtual' hop with the onion
        service) from already-derived key material. The rendezvous hop uses
        SHA3-256 (pass ``digest=hashlib.sha3_256``) and AES-256."""
        self.hops.append(HopCrypto(key_material, digest=digest))

    def destroy(self) -> None:
        if self.closed:
            return
        try:
            self.link.send_cell(cells.Cell(self.circ_id, cells.DESTROY, bytes([0])))
        except OSError:
            pass
        self.closed = True


class Stream:
    """A TCP-like stream exiting the Tor network at the last hop."""

    def __init__(self, circuit: Circuit, stream_id: int):
        self.circuit = circuit
        self.stream_id = stream_id
        self._inbox = bytearray()
        self._closed = False
        self._connected = False
        self._end_reason = 6
        self._deliver_window = STREAMWINDOW_START
        self._delivered_since = 0

    def _account_data(self) -> None:
        self._deliver_window -= 1
        self._delivered_since += 1
        if self._delivered_since >= STREAMWINDOW_INCREMENT:
            self._delivered_since = 0
            self._deliver_window += STREAMWINDOW_INCREMENT
            # Stream-level SENDMEs are unauthenticated (empty payload).
            self.circuit._send_relay(RELAY_SENDME, self.stream_id, b"")

    def send(self, data: bytes) -> None:
        if self._closed:
            raise TorError("stream is closed")
        mv = memoryview(data)
        for i in range(0, len(mv), MAX_RELAY_DATA):
            self.circuit._send_relay(RELAY_DATA, self.stream_id, bytes(mv[i:i + MAX_RELAY_DATA]))

    def recv(self, max_bytes: int = 65536) -> bytes:
        """Return up to *max_bytes* of stream data, b'' at clean end-of-stream."""
        while not self._inbox and not self._closed:
            got = self.circuit._pump()
            if got is None:
                continue
            hop_idx, rcmd, sid, data = got
            if sid == self.stream_id:
                if rcmd == RELAY_DATA:
                    self._inbox.extend(data)
                    self._account_data()
                elif rcmd == RELAY_END:
                    self._end_reason = data[0] if data else 6
                    self._closed = True
                elif rcmd == RELAY_CONNECTED:
                    self._connected = True
            else:
                self.circuit._route(rcmd, sid, data)
        if self._inbox:
            out = bytes(self._inbox[:max_bytes])
            del self._inbox[:max_bytes]
            return out
        return b""  # closed and drained

    def recv_all(self) -> bytes:
        chunks = []
        while True:
            b = self.recv()
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks)

    def close(self) -> None:
        if not self._closed:
            try:
                self.circuit._send_relay(RELAY_END, self.stream_id, bytes([6]))  # DONE
            except (OSError, TorError):
                pass
            self._closed = True
        self.circuit._streams.pop(self.stream_id, None)
