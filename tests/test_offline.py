"""Offline, deterministic unit tests (no network required)."""

import struct

from puretor import cells, onion
from puretor.crypto import HopCrypto, KeyMaterial
from puretor.directory import _policy_allows, parse_consensus
from puretor.ed25519 import blind_public_key, _decodepoint, _encodepoint, B


def test_cell_fixed_roundtrip():
    c = cells.Cell(0x80001234, cells.RELAY, b"hello")
    wire = c.encode(link_version=4)
    assert len(wire) == 4 + 1 + cells.PAYLOAD_LEN  # 514
    circ, cmd = struct.unpack(">IB", wire[:5])
    assert circ == 0x80001234 and cmd == cells.RELAY
    assert wire[5:10] == b"hello"


def test_versions_cell_framing():
    payload = b"".join(struct.pack(">H", v) for v in (3, 4, 5))
    c = cells.Cell(0, cells.VERSIONS, payload)
    wire = c.encode(link_version=2)
    # VERSIONS always 2-byte circ id + 1-byte cmd + 2-byte len
    circ, cmd, ln = struct.unpack(">HBH", wire[:5])
    assert (circ, cmd, ln) == (0, cells.VERSIONS, 6)
    assert wire[5:] == payload


def test_policy_allows():
    assert _policy_allows("accept 80,443", 80)
    assert _policy_allows("accept 80,443", 443)
    assert not _policy_allows("accept 80,443", 22)
    assert _policy_allows("reject 25,119,135-139", 80)
    assert not _policy_allows("reject 25,119,135-139", 137)
    assert not _policy_allows("", 80)


def test_relay_crypto_recognize_roundtrip():
    """A cell encrypted with the forward keystream/digest must be recognised
    when decrypted with the matching backward state — model two ends sharing
    keys (forward of one == backward of the other)."""
    km_a = KeyMaterial(df=b"\x01" * 20, db=b"\x02" * 20, kf=b"\x03" * 16, kb=b"\x04" * 16)
    # The "receiver" uses backward state seeded from the sender's forward state.
    km_b = KeyMaterial(df=b"\x00" * 20, db=b"\x01" * 20, kf=b"\x00" * 16, kb=b"\x03" * 16)
    sender = HopCrypto(km_a)
    receiver = HopCrypto(km_b)

    plain = (bytes([cells.RELAY]) + b"\x00\x00" + b"\x00\x07"
             + b"\x00\x00\x00\x00" + struct.pack(">H", 3) + b"abc")
    plain = plain.ljust(cells.PAYLOAD_LEN, b"\x00")

    with_digest = sender.set_forward_digest(plain)
    onwire = sender.encrypt(with_digest)

    decrypted = receiver.decrypt(onwire)
    recognised = receiver.recognize(decrypted)
    assert recognised is not None
    assert recognised[0] == cells.RELAY
    length = struct.unpack(">H", recognised[9:11])[0]
    assert recognised[11:11 + length] == b"abc"


SAMPLE_CONSENSUS = """\
network-status-version 3
r Alice AAAAAAAAAAAAAAAAAAAAAAAAAAA Bxxxxxxxxxxxxxxxxxxxxxxxxxxx 2026-06-12 13:00:00 1.2.3.4 443 0
s Fast Guard Running Stable Valid
w Bandwidth=12000
p reject 1-65535
r Bob BBBBBBBBBBBBBBBBBBBBBBBBBBB Cxxxxxxxxxxxxxxxxxxxxxxxxxxx 2026-06-12 13:00:00 5.6.7.8 9001 0
s Exit Fast Running Valid
w Bandwidth=8000
p accept 80,443
"""


def test_parse_consensus():
    relays = parse_consensus(SAMPLE_CONSENSUS)
    assert len(relays) == 2
    alice, bob = relays
    assert alice.nickname == "Alice"
    assert alice.ip == "1.2.3.4" and alice.or_port == 443
    assert alice.has("Guard") and alice.bandwidth == 12000
    assert bob.has("Exit") and bob.allows_port(443) and not bob.allows_port(22)


# --- onion services (deterministic, offline) -------------------------------
DDG = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
DDG_PUBKEY = bytes.fromhex(
    "1d04a1d04a338c6e6ae970bfabee49049d6702250984ca950c01673f4ec034ad")


def test_ed25519_basepoint():
    # Canonical Ed25519 basepoint compresses to 0x5866...66.
    assert _encodepoint(B).hex() == "58" + "66" * 31


def test_ed25519_roundtrip_and_blind():
    P = _decodepoint(DDG_PUBKEY)
    assert _encodepoint(P) == DDG_PUBKEY
    param = bytes(range(32))
    b1 = blind_public_key(DDG_PUBKEY, param)
    b2 = blind_public_key(DDG_PUBKEY, param)
    assert b1 == b2 and len(b1) == 32 and b1 != DDG_PUBKEY


def test_parse_onion_address():
    assert onion.parse_onion_address(DDG) == DDG_PUBKEY
    assert onion.parse_onion_address(DDG[:-6]) == DDG_PUBKEY  # without .onion
    try:
        onion.parse_onion_address("a" * 56 + ".onion")  # bad checksum
        raise AssertionError("expected ValueError for bad checksum")
    except ValueError:
        pass


def test_blinding_and_ring_determinism():
    blinded = onion.blinded_key(DDG_PUBKEY, 20000, 1440)
    assert len(blinded) == 32
    assert onion.blinded_key(DDG_PUBKEY, 20000, 1440) == blinded
    assert onion.blinded_key(DDG_PUBKEY, 20001, 1440) != blinded  # period matters
    sub = onion.subcredential(DDG_PUBKEY, blinded)
    assert len(sub) == 32
    srv = bytes(range(32))
    idx = onion.hsdir_index(b"\x11" * 32, srv, 20000, 1440)
    assert len(idx) == 32 and idx == onion.hsdir_index(b"\x11" * 32, srv, 20000, 1440)
    hi = onion.hs_index(blinded, 1, 1440, 20000)
    assert len(hi) == 32 and hi != onion.hs_index(blinded, 2, 1440, 20000)


def test_sha3_rendezvous_hop_crypto():
    """The onion rendezvous hop uses AES-256 + SHA3-256; a cell digested with
    one side's forward state must be recognised by the matching backward state."""
    import hashlib
    km_a = KeyMaterial(df=b"\x01" * 32, db=b"\x02" * 32, kf=b"\x03" * 32, kb=b"\x04" * 32)
    km_b = KeyMaterial(df=b"\x00" * 32, db=b"\x01" * 32, kf=b"\x00" * 32, kb=b"\x03" * 32)
    sender = HopCrypto(km_a, digest=hashlib.sha3_256)
    receiver = HopCrypto(km_b, digest=hashlib.sha3_256)
    plain = (bytes([cells.RELAY]) + b"\x00\x00" + b"\x00\x05"
             + b"\x00\x00\x00\x00" + struct.pack(">H", 2) + b"hi").ljust(cells.PAYLOAD_LEN, b"\x00")
    onwire = sender.encrypt(sender.set_forward_digest(plain))
    got = receiver.recognize(receiver.decrypt(onwire))
    assert got is not None and got[11:13] == b"hi"


def test_link_specifier_roundtrip():
    import socket
    raw = (bytes([2])
           + bytes([0x00, 0x06]) + socket.inet_aton("1.2.3.4") + struct.pack(">H", 9001)
           + bytes([0x02, 0x14]) + b"\xaa" * 20)
    ls = onion.parse_link_specifiers(raw)
    assert ls["ipv4"] == "1.2.3.4" and ls["port"] == 9001
    assert ls["rsa_id"] == b"\xaa" * 20
