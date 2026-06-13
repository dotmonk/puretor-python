"""Tor directory protocol: discover relays from the network consensus.

We fetch the (signed) network-status *consensus* over plain HTTP from a
directory authority, parse the relay list, then fetch the per-relay *server
descriptors* to obtain each relay's ntor onion key.

Security note: this client does **not** yet verify the directory-authority
signatures on the consensus.  A network attacker who can MITM the directory
fetch could feed a forged consensus.  See README "Security & limitations".
"""

from __future__ import annotations

import base64
import gzip
import random
import urllib.request
import zlib
from dataclasses import dataclass

# Directory authorities: (nickname, host, dir_port).  Hardcoded, as every Tor
# client must be.  We try them in random order until one answers.
DIR_AUTHORITIES = [
    ("moria1", "128.31.0.39", 9131),
    ("maatuska", "171.25.193.9", 443),
    ("tor26", "86.59.21.38", 80),
    ("dizum", "194.109.206.212", 80),
    ("gabelmoo", "131.188.40.189", 80),
    ("dannenberg", "193.23.244.244", 80),
    ("longclaw", "199.58.81.140", 80),
    ("bastet", "204.13.164.118", 80),
]


@dataclass
class Relay:
    nickname: str
    fingerprint: bytes          # 20-byte RSA identity digest
    ip: str
    or_port: int
    flags: frozenset
    bandwidth: int = 0
    exit_policy: str = ""       # the consensus "p" summary line, e.g. "accept 80,443"
    ntor_onion_key: bytes = b"" # filled in by fetch_descriptors()/microdescriptors
    ed25519_id: bytes = b""     # 32-byte Ed25519 master identity (from microdescriptor)
    microdesc_digest: str = ""  # base64 sha256 digest (microdesc consensus "m" line)

    @property
    def fp_hex(self) -> str:
        return self.fingerprint.hex().upper()

    def has(self, flag: str) -> bool:
        return flag in self.flags

    def allows_port(self, port: int) -> bool:
        return _policy_allows(self.exit_policy, port)

    def __repr__(self) -> str:
        return f"<Relay {self.nickname} {self.ip}:{self.or_port} bw={self.bandwidth} {sorted(self.flags)}>"


def _b64_to_bytes(s: str) -> bytes:
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _decompress(data: bytes) -> bytes:
    # Tor ".z" docs are zlib; some mirrors gzip.  Be liberal.
    try:
        return zlib.decompress(data)
    except zlib.error:
        try:
            return gzip.decompress(data)
        except OSError:
            return data


def _http_get(host: str, port: int, path: str, timeout: float = 30.0) -> bytes:
    url = f"http://{host}:{port}{path}"
    req = urllib.request.Request(url, headers={"User-Agent": "puretor/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _policy_allows(summary: str, port: int) -> bool:
    """Evaluate a consensus exit-policy summary line such as ``accept 80,443``
    or ``reject 25,119,135-139``."""
    if not summary:
        return False
    kind, _, ports = summary.partition(" ")
    in_list = False
    for part in ports.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-")
            if int(lo) <= port <= int(hi):
                in_list = True
                break
        elif int(part) == port:
            in_list = True
            break
    return in_list if kind == "accept" else not in_list


def fetch_consensus(authorities=None, timeout: float = 40.0) -> str:
    """Download and return the ns-flavour network consensus as text."""
    auths = list(authorities or DIR_AUTHORITIES)
    random.shuffle(auths)
    last_err = None
    for nick, host, port in auths:
        try:
            raw = _http_get(host, port, "/tor/status-vote/current/consensus.z", timeout)
            return _decompress(raw).decode("ascii", "replace")
        except Exception as e:  # noqa: BLE001 - try the next authority
            last_err = e
            continue
    raise ConnectionError(f"could not fetch consensus from any authority: {last_err}")


def parse_consensus(text: str) -> list[Relay]:
    """Parse router entries from an ns-flavour consensus document."""
    relays: list[Relay] = []
    cur: Relay | None = None
    for line in text.splitlines():
        if line.startswith("r "):
            if cur is not None:
                relays.append(cur)
            p = line.split()
            # r nickname identity digest pub-date pub-time IP ORPort DirPort
            cur = Relay(
                nickname=p[1],
                fingerprint=_b64_to_bytes(p[2]),
                ip=p[6],
                or_port=int(p[7]),
                flags=frozenset(),
            )
        elif cur is None:
            continue
        elif line.startswith("s "):
            cur.flags = frozenset(line[2:].split())
        elif line.startswith("w "):
            for tok in line[2:].split():
                if tok.startswith("Bandwidth="):
                    cur.bandwidth = int(tok.split("=", 1)[1])
        elif line.startswith("p "):
            cur.exit_policy = line[2:].strip()
    if cur is not None:
        relays.append(cur)
    return relays


def fetch_descriptors(relays: list[Relay], authorities=None, timeout: float = 40.0) -> None:
    """Fetch server descriptors for *relays* and fill in their ntor onion keys.

    Mutates the Relay objects in place.  Relays whose descriptor cannot be
    parsed are left with an empty ``ntor_onion_key``.
    """
    auths = list(authorities or DIR_AUTHORITIES)
    random.shuffle(auths)
    fps = "+".join(r.fp_hex for r in relays)
    raw = None
    last_err = None
    for nick, host, port in auths:
        try:
            raw = _decompress(_http_get(host, port, f"/tor/server/fp/{fps}.z", timeout))
            break
        except Exception as e:  # noqa: BLE001
            last_err = e
            continue
    if raw is None:
        raise ConnectionError(f"could not fetch descriptors: {last_err}")

    by_fp = {r.fp_hex: r for r in relays}
    for ntor, fp in _parse_descriptors(raw.decode("ascii", "replace")):
        r = by_fp.get(fp)
        if r is not None:
            r.ntor_onion_key = ntor


# ===========================================================================
# Microdescriptor flavour — needed for onion services, because the HSDir hash
# ring is keyed on each relay's Ed25519 identity, which only the
# microdescriptors carry.
# ===========================================================================

def fetch_microdesc_consensus(authorities=None, timeout: float = 40.0) -> str:
    auths = list(authorities or DIR_AUTHORITIES)
    random.shuffle(auths)
    last_err = None
    for nick, host, port in auths:
        try:
            raw = _http_get(host, port, "/tor/status-vote/current/consensus-microdesc.z", timeout)
            return _decompress(raw).decode("ascii", "replace")
        except Exception as e:  # noqa: BLE001
            last_err = e
            continue
    raise ConnectionError(f"could not fetch microdesc consensus: {last_err}")


def parse_microdesc_consensus(text: str) -> list[Relay]:
    """Parse router entries from a microdesc-flavour consensus (each Relay gets
    its ``microdesc_digest``)."""
    relays: list[Relay] = []
    cur: Relay | None = None
    for line in text.splitlines():
        if line.startswith("r "):
            if cur is not None:
                relays.append(cur)
            p = line.split()
            # r nickname identity pub-date pub-time IP ORPort DirPort
            cur = Relay(
                nickname=p[1],
                fingerprint=_b64_to_bytes(p[2]),
                ip=p[5],
                or_port=int(p[6]),
                flags=frozenset(),
            )
        elif cur is None:
            continue
        elif line.startswith("m "):
            cur.microdesc_digest = line.split()[1]
        elif line.startswith("s "):
            cur.flags = frozenset(line[2:].split())
        elif line.startswith("w "):
            for tok in line[2:].split():
                if tok.startswith("Bandwidth="):
                    cur.bandwidth = int(tok.split("=", 1)[1])
    if cur is not None:
        relays.append(cur)
    return relays


def parse_shared_random(text: str):
    """Return (current_srv, previous_srv) as raw bytes from the consensus header."""
    current = previous = None
    for line in text.splitlines():
        if line.startswith("shared-rand-current-value "):
            current = _b64_to_bytes(line.split()[2])
        elif line.startswith("shared-rand-previous-value "):
            previous = _b64_to_bytes(line.split()[2])
        elif line.startswith("r "):
            break  # past the header
    return current, previous


def parse_params(text: str) -> dict:
    for line in text.splitlines():
        if line.startswith("params "):
            out = {}
            for tok in line[len("params "):].split():
                k, _, v = tok.partition("=")
                out[k] = int(v)
            return out
        if line.startswith("r "):
            break
    return {}


def fetch_microdescriptors(digests: list[str], authorities=None,
                           timeout: float = 40.0, batch: int = 92) -> dict:
    """Fetch microdescriptors by their base64 sha256 digests.

    Returns ``{digest: {"ntor": bytes, "ed25519": bytes, "exit_policy": str}}``.
    Digests are sent raw (the directory server expects the unescaped base64,
    including any ``/`` or ``+`` characters).
    """
    auths = list(authorities or DIR_AUTHORITIES)
    random.shuffle(auths)
    out: dict[str, dict] = {}
    for start in range(0, len(digests), batch):
        chunk = digests[start:start + batch]
        path = "/tor/micro/d/" + "-".join(chunk) + ".z"
        raw = None
        last_err = None
        for nick, host, port in auths:
            try:
                raw = _decompress(_http_get(host, port, path, timeout))
                break
            except Exception as e:  # noqa: BLE001
                last_err = e
                continue
        if raw is None:
            raise ConnectionError(f"microdescriptor batch failed: {last_err}")
        out.update(_parse_microdescriptors(raw.decode("ascii", "replace")))
    return out


def _parse_microdescriptors(text: str) -> dict:
    """Parse a concatenation of microdescriptors keyed by their own sha256
    digest (base64, unpadded), recomputed locally so callers can match them to
    consensus ``m`` lines."""
    import hashlib

    out: dict[str, dict] = {}
    # Microdescriptors begin at "onion-key"; split on that boundary.
    blocks = []
    cur: list[str] = []
    for line in text.splitlines():
        if line == "onion-key" and cur:
            blocks.append("\n".join(cur) + "\n")
            cur = [line]
        else:
            cur.append(line)
    if cur:
        blocks.append("\n".join(cur) + "\n")

    for block in blocks:
        digest = base64.b64encode(hashlib.sha256(block.encode("ascii", "replace")).digest()).decode().rstrip("=")
        info = {"ntor": b"", "ed25519": b"", "exit_policy": ""}
        for line in block.splitlines():
            if line.startswith("ntor-onion-key "):
                info["ntor"] = _b64_to_bytes(line.split()[1])
            elif line.startswith("id ed25519 "):
                info["ed25519"] = _b64_to_bytes(line.split()[2])
            elif line.startswith("p "):
                info["exit_policy"] = line[2:].strip()
        out[digest] = info
    return out


def populate_from_microdescriptors(relays: list[Relay], md_map: dict) -> None:
    """Fill ntor/ed25519/exit-policy on relays whose microdesc digest is known."""
    for r in relays:
        info = md_map.get(r.microdesc_digest)
        if info:
            r.ntor_onion_key = info["ntor"]
            r.ed25519_id = info["ed25519"]
            if info["exit_policy"]:
                r.exit_policy = info["exit_policy"]


def _parse_descriptors(text: str):
    """Yield (ntor_onion_key_bytes, fingerprint_hex) for each server descriptor."""
    cur_ntor = None
    cur_fp = None
    for line in text.splitlines():
        if line.startswith("router "):
            cur_ntor = None
            cur_fp = None
        elif line.startswith("ntor-onion-key "):
            cur_ntor = _b64_to_bytes(line.split()[1])
        elif line.startswith("fingerprint "):
            cur_fp = line[len("fingerprint "):].replace(" ", "").upper()
        elif line.startswith("router-signature"):
            if cur_ntor and cur_fp:
                yield cur_ntor, cur_fp
            cur_ntor = None
            cur_fp = None
