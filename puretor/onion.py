"""Tor v3 onion-service client (rend-spec-v3.txt).

This module turns a ``*.onion`` address into a usable connection:

1.  **Addressing** — decode the address to an Ed25519 master key; derive the
    per-time-period *blinded* key and the *subcredential*.
2.  **Hash ring** — compute the responsible HSDirs and download the service's
    *descriptor*, then decrypt its two encryption layers to recover the
    introduction points.
3.  **Rendezvous** — establish a rendezvous point, send INTRODUCE1 (hs_ntor) to
    an introduction point, complete the handshake from RENDEZVOUS2, and splice
    the onion service on as a final "virtual" hop.

The orchestration that ties these to live circuits lives in
``client.TorClient.connect_onion``; this module is mostly pure functions.
"""

from __future__ import annotations

import base64
import hashlib
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import directory
from .crypto import KeyMaterial
from .ed25519 import blind_public_key, sha3_256

# --- constants (rend-spec-v3) ----------------------------------------------
BLIND_STRING = b"Derive temporary signing key" + bytes([0])
ED25519_BASEPOINT = (
    b"(15112221349535400772501151409588531511454012693041857206046113283949847762202,"
    b" 46316835694926478169428394003475163141307993866256225615783033603165251855960)"
)
DEFAULT_PERIOD_LENGTH = 1440          # minutes
TIME_PERIOD_ROTATION_OFFSET = 12 * 60  # minutes (rotation at 12:00 UTC)

HS_NTOR_PROTOID = b"tor-hs-ntor-curve25519-sha3-256-1"
T_HSENC = HS_NTOR_PROTOID + b":hs_key_extract"
T_HSVERIFY = HS_NTOR_PROTOID + b":hs_verify"
T_HSMAC = HS_NTOR_PROTOID + b":hs_mac"
M_HSEXPAND = HS_NTOR_PROTOID + b":hs_key_expand"


def shake256(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def _mac(data: bytes, tweak: bytes) -> bytes:
    """Tor's hs_ntor MAC: SHA3-256(INT_8(len(data)) | data | tweak).

    The length-prefixed part is the (large) secret input; the short ``t_hs*``
    personalisation string is appended as the message tail.
    """
    return sha3_256(struct.pack(">Q", len(data)) + data + tweak)


# ===========================================================================
# Addressing
# ===========================================================================
def parse_onion_address(addr: str) -> bytes:
    """Decode a v3 ``*.onion`` address to its 32-byte Ed25519 master key."""
    a = addr.strip().lower()
    if a.endswith(".onion"):
        a = a[:-6]
    if len(a) != 56:
        raise ValueError("not a v3 onion address (expected 56 base32 chars)")
    raw = base64.b32decode(a.upper())
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34]
    expect = sha3_256(b".onion checksum" + pubkey + bytes([version]))[:2]
    if version != 3 or checksum != expect:
        raise ValueError("invalid onion address (checksum/version mismatch)")
    return pubkey


def current_time_period(now: int, length: int = DEFAULT_PERIOD_LENGTH) -> int:
    minutes = now // 60
    return (minutes - TIME_PERIOD_ROTATION_OFFSET) // length


def blinding_param(pubkey: bytes, period_num: int, length: int) -> bytes:
    n = b"key-blind" + struct.pack(">Q", period_num) + struct.pack(">Q", length)
    return sha3_256(BLIND_STRING + pubkey + ED25519_BASEPOINT + n)


def blinded_key(pubkey: bytes, period_num: int, length: int) -> bytes:
    return blind_public_key(pubkey, blinding_param(pubkey, period_num, length))


def subcredential(pubkey: bytes, blinded: bytes) -> bytes:
    credential = sha3_256(b"credential" + pubkey)
    return sha3_256(b"subcredential" + credential + blinded)


# ===========================================================================
# HSDir hash ring
# ===========================================================================
def hsdir_index(ed_id: bytes, srv: bytes, period_num: int, length: int) -> bytes:
    return sha3_256(
        b"node-idx" + ed_id + srv
        + struct.pack(">Q", period_num) + struct.pack(">Q", length)
    )


def hs_index(blinded: bytes, replica: int, length: int, period_num: int) -> bytes:
    return sha3_256(
        b"store-at-idx" + blinded
        + struct.pack(">Q", replica)
        + struct.pack(">Q", length)
        + struct.pack(">Q", period_num)
    )


def responsible_hsdirs(hsdir_relays, blinded: bytes, srv: bytes, period_num: int,
                       length: int, n_replicas: int = 2, spread: int = 3):
    """Return the ordered list of HSDir relays responsible for *blinded* key.

    *hsdir_relays* must have non-empty ``ed25519_id``.
    """
    ring = sorted(
        ((hsdir_index(r.ed25519_id, srv, period_num, length), r) for r in hsdir_relays),
        key=lambda t: t[0],
    )
    indices = [t[0] for t in ring]
    import bisect

    chosen = []
    seen = set()
    for replica in range(1, n_replicas + 1):
        start = hs_index(blinded, replica, length, period_num)
        pos = bisect.bisect_left(indices, start)
        for k in range(spread):
            _, relay = ring[(pos + k) % len(ring)]
            if relay.fingerprint not in seen:
                seen.add(relay.fingerprint)
                chosen.append(relay)
    return chosen


# ===========================================================================
# Descriptor parsing & decryption
# ===========================================================================
def _pem_block(text: str, after_keyword: str) -> bytes:
    """Return the base64 body of the BEGIN MESSAGE block following a keyword."""
    lines = text.splitlines()
    grab = False
    collecting = False
    buf = []
    for line in lines:
        if line.strip() == after_keyword:
            grab = True
            continue
        if grab and line.startswith("-----BEGIN"):
            collecting = True
            continue
        if collecting and line.startswith("-----END"):
            break
        if collecting:
            buf.append(line.strip())
    return base64.b64decode("".join(buf))


def parse_descriptor(text: str):
    """Return (revision_counter, superencrypted_blob_bytes)."""
    revision = 0
    for line in text.splitlines():
        if line.startswith("revision-counter "):
            revision = int(line.split()[1])
            break
    blob = _pem_block(text, "superencrypted")
    return revision, blob


def decrypt_layer(blob: bytes, secret_data: bytes, subcred: bytes,
                  revision: int, string_const: bytes) -> bytes:
    """Decrypt one descriptor encryption layer (rend-spec-v3 2.5)."""
    salt = blob[:16]
    mac = blob[-32:]
    encrypted = blob[16:-32]

    secret_input = secret_data + subcred + struct.pack(">Q", revision)
    keys = shake256(secret_input + salt + string_const, 32 + 16 + 32)
    secret_key, secret_iv, mac_key = keys[:32], keys[32:48], keys[48:80]

    mac_input = (struct.pack(">Q", len(mac_key)) + mac_key
                 + struct.pack(">Q", len(salt)) + salt + encrypted)
    if sha3_256(mac_input) != mac:
        raise ValueError("descriptor layer MAC mismatch (wrong keys/period?)")

    dec = Cipher(algorithms.AES(secret_key), modes.CTR(secret_iv)).decryptor()
    return dec.update(encrypted) + dec.finalize()


def decrypt_descriptor(text: str, blinded: bytes, subcred: bytes) -> str:
    """Return the inner introduction-points document (both layers removed)."""
    revision, super_blob = parse_descriptor(text)
    first = decrypt_layer(super_blob, blinded, subcred, revision, b"hsdir-superencrypted-data")
    second_blob = _pem_block(first.decode("ascii", "replace"), "encrypted")
    inner = decrypt_layer(second_blob, blinded, subcred, revision, b"hsdir-encrypted-data")
    return inner.decode("ascii", "replace")


# ===========================================================================
# Introduction points
# ===========================================================================
@dataclass
class IntroPoint:
    ip: str
    or_port: int
    rsa_id: bytes          # 20-byte legacy identity
    ed25519_id: bytes      # 32-byte relay Ed25519 id (from link specifiers)
    ntor_onion_key: bytes  # relay ntor key (for extending a circuit to it)
    auth_key: bytes        # 32-byte intro Ed25519 auth key (AUTH_KEY)
    enc_key: bytes         # 32-byte service ntor enc key (B for hs_ntor)
    link_specifiers: bytes # raw NSPEC|... block, reused verbatim if needed

    def as_relay(self) -> directory.Relay:
        return directory.Relay(
            nickname="intro",
            fingerprint=self.rsa_id,
            ip=self.ip,
            or_port=self.or_port,
            flags=frozenset(),
            ntor_onion_key=self.ntor_onion_key,
            ed25519_id=self.ed25519_id,
        )


def parse_link_specifiers(raw: bytes):
    """Parse a NSPEC|(LSTYPE,LSLEN,LSPEC)* block."""
    nspec = raw[0]
    off = 1
    out = {"ipv4": None, "port": None, "rsa_id": b"", "ed25519_id": b""}
    for _ in range(nspec):
        lstype = raw[off]
        lslen = raw[off + 1]
        spec = raw[off + 2:off + 2 + lslen]
        off += 2 + lslen
        if lstype == 0x00 and lslen == 6:
            import socket
            out["ipv4"] = socket.inet_ntoa(spec[:4])
            out["port"] = struct.unpack(">H", spec[4:6])[0]
        elif lstype == 0x02:
            out["rsa_id"] = spec
        elif lstype == 0x03:
            out["ed25519_id"] = spec
    return out


def _cert_certified_key(cert: bytes) -> bytes:
    # ED25519 cert: VERSION(1)|CERT_TYPE(1)|EXPIRATION(4)|KEY_TYPE(1)|CERTIFIED_KEY(32)|...
    return cert[7:39]


def parse_intro_points(inner: str) -> list[IntroPoint]:
    points = []
    blocks = []
    cur = None
    for line in inner.splitlines():
        if line.startswith("introduction-point "):
            if cur is not None:
                blocks.append(cur)
            cur = [line]
        elif cur is not None:
            cur.append(line)
    if cur is not None:
        blocks.append(cur)

    for block in blocks:
        ls_raw = b""
        onion_key = auth_key = enc_key = b""
        i = 0
        while i < len(block):
            line = block[i]
            if line.startswith("introduction-point "):
                ls_raw = base64.b64decode(line.split()[1])
            elif line.startswith("onion-key ntor "):
                onion_key = base64.b64decode(_pad(line.split()[2]))
            elif line.startswith("enc-key ntor "):
                enc_key = base64.b64decode(_pad(line.split()[2]))
            elif line.startswith("auth-key"):
                cert_b64 = _collect_cert(block, i)
                auth_key = _cert_certified_key(base64.b64decode(cert_b64))
            i += 1
        ls = parse_link_specifiers(ls_raw)
        if not (ls["ipv4"] and onion_key and enc_key and auth_key):
            continue
        points.append(IntroPoint(
            ip=ls["ipv4"], or_port=ls["port"], rsa_id=ls["rsa_id"],
            ed25519_id=ls["ed25519_id"], ntor_onion_key=onion_key,
            auth_key=auth_key, enc_key=enc_key, link_specifiers=ls_raw,
        ))
    return points


def _pad(b64: str) -> str:
    return b64 + "=" * (-len(b64) % 4)


def _collect_cert(block, start_idx) -> str:
    buf = []
    collecting = False
    for line in block[start_idx:]:
        if line.startswith("-----BEGIN"):
            collecting = True
            continue
        if line.startswith("-----END"):
            break
        if collecting:
            buf.append(line.strip())
    return "".join(buf)


# ===========================================================================
# hs_ntor handshake
# ===========================================================================
def _x25519(priv: X25519PrivateKey, pub: bytes) -> bytes:
    return priv.exchange(X25519PublicKey.from_public_bytes(pub))


@dataclass
class HsNtorState:
    priv: X25519PrivateKey
    pub: bytes
    enc_b: bytes        # service enc key B
    auth_key: bytes     # intro auth key
    subcred: bytes
    enc_key: bytes      # INTRODUCE1 payload encryption key
    mac_key: bytes      # INTRODUCE1 payload MAC key


def hs_ntor_intro(enc_b: bytes, auth_key: bytes, subcred: bytes) -> HsNtorState:
    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    intro_secret = _x25519(priv, enc_b) + auth_key + pub + enc_b + HS_NTOR_PROTOID
    info = M_HSEXPAND + subcred
    keys = shake256(intro_secret + T_HSENC + info, 64)
    return HsNtorState(priv, pub, enc_b, auth_key, subcred, keys[:32], keys[32:64])


def hs_ntor_finish(state: HsNtorState, server_pk: bytes, auth_recv: bytes) -> KeyMaterial:
    """Complete the rendezvous handshake from RENDEZVOUS2 -> circuit keys."""
    xy = _x25519(state.priv, server_pk)
    xb = _x25519(state.priv, state.enc_b)
    rend_secret = (
        xy + xb + state.auth_key + state.enc_b
        + state.pub + server_pk + HS_NTOR_PROTOID
    )
    ntor_key_seed = _mac(rend_secret, T_HSENC)
    verify = _mac(rend_secret, T_HSVERIFY)
    auth_input = (verify + state.auth_key + state.enc_b
                  + server_pk + state.pub + HS_NTOR_PROTOID + b"Server")
    auth_expected = _mac(auth_input, T_HSMAC)
    if auth_expected != auth_recv:
        raise ValueError("hs_ntor rendezvous authentication failed")
    # The rendezvous data plane uses AES256-CTR + SHA3-256, so the expansion is
    # SHA3_256_LEN*2 + S_KEY_LEN*2 = 32*2 + 32*2 = 128 bytes:
    #   Df = K[0:32], Db = K[32:64], Kf = K[64:96], Kb = K[96:128]
    K = shake256(ntor_key_seed + M_HSEXPAND, 128)
    return KeyMaterial(df=K[0:32], db=K[32:64], kf=K[64:96], kb=K[96:128])


def build_introduce1(state: HsNtorState, rendezvous_cookie: bytes,
                     rp_onion_key: bytes, rp_link_specs: bytes) -> bytes:
    """Assemble the INTRODUCE1 cell body (rend-spec-v3 3.3)."""
    # Plaintext rendezvous request, encrypted to the service.
    plaintext = (
        rendezvous_cookie               # 20
        + bytes([0])                    # N_EXTENSIONS
        + bytes([0x01])                 # ONION_KEY_TYPE = ntor
        + struct.pack(">H", 32)         # ONION_KEY_LEN
        + rp_onion_key                  # 32
        + rp_link_specs                 # NSPEC | link specifiers of the RP
    )
    enc = Cipher(algorithms.AES(state.enc_key), modes.CTR(b"\x00" * 16)).encryptor()
    encrypted = enc.update(plaintext) + enc.finalize()

    prefix = (
        b"\x00" * 20                    # LEGACY_KEY_ID (unused for v3)
        + bytes([0x02])                 # AUTH_KEY_TYPE = Ed25519
        + struct.pack(">H", 32)         # AUTH_KEY_LEN
        + state.auth_key                # AUTH_KEY (intro auth key)
        + bytes([0])                    # N_EXTENSIONS
    )
    mac_input = prefix + state.pub + encrypted
    mac = _mac(state.mac_key, mac_input)
    return prefix + state.pub + encrypted + mac


def make_rendezvous_link_specs(relay) -> bytes:
    """Build link specifiers for a rendezvous point relay (ipv4 + legacy id [+ ed])."""
    import socket
    specs = b""
    n = 0
    specs += bytes([0x00, 0x06]) + socket.inet_aton(relay.ip) + struct.pack(">H", relay.or_port)
    n += 1
    specs += bytes([0x02, 0x14]) + relay.fingerprint
    n += 1
    if relay.ed25519_id:
        specs += bytes([0x03, 0x20]) + relay.ed25519_id
        n += 1
    return bytes([n]) + specs


def new_rendezvous_cookie() -> bytes:
    return os.urandom(20)
