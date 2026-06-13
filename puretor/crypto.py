"""Cryptography for the Tor relay protocol.

Implements:

* the **ntor** circuit-extension handshake (tor-spec.txt section 5.1.4), and
* the per-hop **relay cell** crypto state — AES-128-CTR onion layers plus the
  running SHA-1 digests used to recognise cells (section 6).

All primitives come from ``cryptography``; nothing here is hand-rolled crypto.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PROTOID = b"ntor-curve25519-sha256-1"
T_MAC = PROTOID + b":mac"
T_KEY = PROTOID + b":key_extract"
T_VERIFY = PROTOID + b":verify"
M_EXPAND = PROTOID + b":key_expand"

DIGEST_LEN = 20  # SHA-1
KEY_LEN = 16     # AES-128


def _hmac256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


@dataclass
class NtorClient:
    """Client state for one ntor handshake."""

    node_id: bytes        # 20-byte relay identity (RSA-id SHA-1 fingerprint)
    onion_key: bytes      # 32-byte ntor onion public key (B)
    _priv: X25519PrivateKey
    _pub: bytes

    @classmethod
    def create(cls, node_id: bytes, onion_key: bytes) -> "NtorClient":
        assert len(node_id) == 20, "node_id must be 20 bytes"
        assert len(onion_key) == 32, "onion_key must be 32 bytes"
        priv = X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return cls(node_id, onion_key, priv, pub)

    def onion_skin(self) -> bytes:
        """The CREATE2/EXTEND2 handshake data: NODEID | KEYID(B) | CLIENT_PK(X)."""
        return self.node_id + self.onion_key + self._pub

    def complete(self, reply: bytes) -> "KeyMaterial":
        """Process the server's CREATED2/EXTENDED2 reply (SERVER_PK | AUTH).

        Returns the derived key material, or raises on authentication failure.
        """
        if len(reply) < 64:
            raise ValueError("ntor reply too short")
        server_pk = reply[:32]      # Y
        auth_recv = reply[32:64]    # AUTH

        Y = X25519PublicKey.from_public_bytes(server_pk)
        B = X25519PublicKey.from_public_bytes(self.onion_key)
        xy = self._priv.exchange(Y)
        xb = self._priv.exchange(B)

        secret_input = (
            xy + xb + self.node_id + self.onion_key
            + self._pub + server_pk + PROTOID
        )
        key_seed = _hmac256(T_KEY, secret_input)
        verify = _hmac256(T_VERIFY, secret_input)
        auth_input = (
            verify + self.node_id + self.onion_key
            + server_pk + self._pub + PROTOID + b"Server"
        )
        auth_expected = _hmac256(T_MAC, auth_input)
        if not hmac.compare_digest(auth_expected, auth_recv):
            raise ValueError("ntor handshake authentication failed")

        # HKDF-Expand(PRK=key_seed, info=m_expand) -> Df|Db|Kf|Kb
        material = HKDFExpand(
            algorithm=SHA256(),
            length=2 * DIGEST_LEN + 2 * KEY_LEN,
            info=M_EXPAND,
        ).derive(key_seed)
        return KeyMaterial(
            df=material[0:20],
            db=material[20:40],
            kf=material[40:56],
            kb=material[56:72],
        )


@dataclass
class KeyMaterial:
    df: bytes  # forward digest seed
    db: bytes  # backward digest seed
    kf: bytes  # forward AES key
    kb: bytes  # backward AES key


class HopCrypto:
    """Onion-crypto state for one relay (hop) on a circuit.

    Maintains the forward/backward AES-128-CTR keystreams and the running
    SHA-1 digests used to set and recognise the relay-cell digest field.
    """

    def __init__(self, keys: KeyMaterial, digest=hashlib.sha1):
        # AES key width follows the key length (16 -> AES-128 for ntor relay
        # hops, 32 -> AES-256 for the hs_ntor rendezvous hop). The running
        # digest is SHA-1 for ntor hops, SHA3-256 for the rendezvous hop.
        self._fwd = Cipher(algorithms.AES(keys.kf), modes.CTR(b"\x00" * 16)).encryptor()
        self._bwd = Cipher(algorithms.AES(keys.kb), modes.CTR(b"\x00" * 16)).encryptor()
        self.f_digest = digest(keys.df)
        self.b_digest = digest(keys.db)

    # -- onion layer (symmetric: CTR XOR is its own inverse) -----------------
    def encrypt(self, data: bytes) -> bytes:
        return self._fwd.update(data)

    def decrypt(self, data: bytes) -> bytes:
        return self._bwd.update(data)

    # -- digest --------------------------------------------------------------
    def set_forward_digest(self, relay_payload: bytes) -> bytes:
        """Given a 509-byte relay payload with the digest field zeroed, update
        the running forward digest and return the payload with the 4-byte digest
        field (offset 5..9) filled in."""
        self.f_digest.update(relay_payload)
        digest = self.f_digest.digest()[:4]
        return relay_payload[:5] + digest + relay_payload[9:]

    def recognize(self, relay_payload: bytes):
        """Check whether a just-decrypted 509-byte payload originated at this hop.

        Returns the payload (with a valid digest) if recognised, else ``None``.
        The running backward digest is only advanced on a confirmed match.
        """
        # 'recognized' field is bytes 1..3; must be zero for a cell addressed here.
        if relay_payload[1:3] != b"\x00\x00":
            return None
        sent_digest = relay_payload[5:9]
        zeroed = relay_payload[:5] + b"\x00\x00\x00\x00" + relay_payload[9:]
        probe = self.b_digest.copy()
        probe.update(zeroed)
        if probe.digest()[:4] != sent_digest:
            return None
        self.b_digest = probe  # commit
        return relay_payload


def rand_circ_id(link_version: int) -> int:
    """A random circuit id with the high bit set (initiator rule, link >= 4)."""
    if link_version >= 4:
        return int.from_bytes(os.urandom(4), "big") | 0x80000000
    return int.from_bytes(os.urandom(2), "big") | 0x8000
