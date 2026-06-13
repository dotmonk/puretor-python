"""High-level client: bootstrap from the directory, pick a 3-hop path, build a
circuit, and open application streams over the live Tor network."""

from __future__ import annotations

import hashlib
import random
import ssl
import time
import urllib.parse

from . import directory, onion
from .circuit import (
    Circuit, RELAY_ESTABLISH_RENDEZVOUS, RELAY_INTRODUCE1, RELAY_INTRODUCE_ACK,
    RELAY_RENDEZVOUS2, RELAY_RENDEZVOUS_ESTABLISHED, TorError,
)
from .link import LinkConnection

GUARD_FLAGS = {"Guard", "Fast", "Running", "Valid"}
MIDDLE_FLAGS = {"Fast", "Running", "Valid"}
EXIT_FLAGS = {"Exit", "Running", "Valid"}


class OnionDataPlaneError(TorError):
    """Raised when an onion rendezvous succeeds but the service refuses the data
    stream (modern services require a data-plane protocol puretor lacks)."""


def base64_nopad(data: bytes) -> str:
    import base64
    return base64.b64encode(data).decode().rstrip("=")


def _weighted_pick(relays, exclude=()):
    pool = [r for r in relays if r.fingerprint not in {x.fingerprint for x in exclude}]
    if not pool:
        raise RuntimeError("no eligible relay to pick from")
    weights = [max(r.bandwidth, 1) for r in pool]
    return random.choices(pool, weights=weights, k=1)[0]


def _weighted_sample(relays, k, exclude=()):
    chosen = []
    excl = list(exclude)
    for _ in range(k):
        if not [r for r in relays if r.fingerprint not in {x.fingerprint for x in (excl + chosen)}]:
            break
        chosen.append(_weighted_pick(relays, exclude=excl + chosen))
    return chosen


class TorClient:
    """A pure-Python Tor client.

    Typical use::

        with TorClient() as tor:
            circ = tor.new_circuit(exit_port=80)
            body = tor.http_get("http://icanhazip.com")
    """

    def __init__(self, timeout: float = 30.0, connect_timeout: float = 8.0):
        self.timeout = timeout
        # Per-relay TCP connect timeout: keep it short so unreachable guards are
        # skipped quickly instead of stalling for the full data timeout.
        self.connect_timeout = connect_timeout
        self.relays: list[directory.Relay] = []
        self._guards: list[directory.Relay] = []
        self._middles: list[directory.Relay] = []
        self._circuits: list[Circuit] = []
        # Onion-service state (lazily bootstrapped; separate from the ns path).
        self._onion_ready = False
        self._hsdirs: list[directory.Relay] = []
        self._onion_pool: list[directory.Relay] = []
        self._srv_current = b""
        self._srv_previous = b""
        self._hs_params: dict = {}

    # === bootstrap =========================================================
    def bootstrap(self) -> "TorClient":
        text = directory.fetch_consensus(timeout=self.timeout)
        self.relays = directory.parse_consensus(text)
        self._guards = [r for r in self.relays if GUARD_FLAGS <= r.flags]
        self._middles = [r for r in self.relays if MIDDLE_FLAGS <= r.flags]
        if not self._guards or not self._middles:
            raise RuntimeError("consensus parsed but no usable relays found")
        return self

    def _exits_for(self, port: int):
        return [
            r for r in self.relays
            if EXIT_FLAGS <= r.flags and "BadExit" not in r.flags and r.allows_port(port)
        ]

    # === circuits ==========================================================
    def new_circuit(self, exit_port: int = 80, max_attempts: int = 10) -> Circuit:
        """Select a guard/middle/exit path and build a 3-hop circuit.

        Retries across guard candidates because some guard ORPorts may be
        unreachable from the local network.
        """
        if not self.relays:
            self.bootstrap()

        exits = self._exits_for(exit_port)
        if not exits:
            raise RuntimeError(f"no exit relay permits port {exit_port}")

        last_err = None
        for _ in range(3):  # re-pick path if descriptors are incomplete
            exit_r = _weighted_pick(exits)
            middle_r = _weighted_pick(self._middles, exclude=[exit_r])
            guards = _weighted_sample(self._guards, max_attempts, exclude=[exit_r, middle_r])
            directory.fetch_descriptors([exit_r, middle_r, *guards], timeout=self.timeout)
            if not exit_r.ntor_onion_key or not middle_r.ntor_onion_key:
                continue
            for guard in guards:
                if not guard.ntor_onion_key:
                    continue
                try:
                    link = LinkConnection.connect(guard.ip, guard.or_port,
                                                  timeout=self.connect_timeout,
                                                  connect_timeout=self.connect_timeout)
                except OSError as e:
                    last_err = e
                    continue
                try:
                    circ = Circuit(link).build([guard, middle_r, exit_r])
                    link.sock.settimeout(self.timeout)  # restore for data transfer
                    self._circuits.append(circ)
                    return circ
                except Exception as e:  # noqa: BLE001 - try next guard
                    last_err = e
                    link.close()
                    continue
        raise ConnectionError(f"failed to build a circuit: {last_err}")

    # === application helpers ===============================================
    def http_get(self, url: str, circuit: Circuit | None = None) -> bytes:
        """Fetch *url* over Tor and return the raw HTTP response (headers+body).

        Supports both ``http://`` (plaintext) and ``https://`` (TLS tunnelled
        end-to-end through the exit, terminated locally) URLs.
        """
        parts = urllib.parse.urlsplit(url)
        https = parts.scheme == "https"
        host = parts.hostname
        port = parts.port or (443 if https else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query

        circ = circuit or self.new_circuit(exit_port=port)
        stream = circ.open_stream(host, port, timeout=self.timeout)
        transport = TLSStream(stream, host) if https else stream
        try:
            req = (
                f"GET {path} HTTP/1.0\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: puretor/0.1\r\n"
                f"Connection: close\r\n\r\n"
            ).encode()
            transport.send(req)
            chunks = []
            while True:
                b = transport.recv()
                if not b:
                    break
                chunks.append(b)
            return b"".join(chunks)
        finally:
            try:
                transport.close()
            except Exception:  # noqa: BLE001
                pass

    # === onion services ====================================================
    def onion_bootstrap(self, cache_path: str | None = None) -> None:
        """Fetch the microdesc consensus + HSDir microdescriptors and build the
        relay pool / hash-ring inputs needed for onion services.

        If *cache_path* is given, bootstrap state is loaded from / saved to that
        file (the consensus is only valid for a few hours, so treat it as a
        short-lived speed-up for repeated runs).
        """
        if self._onion_ready:
            return
        if cache_path:
            import pickle
            try:
                with open(cache_path, "rb") as f:
                    st = pickle.load(f)
                (self._hsdirs, self._onion_pool, self._srv_current,
                 self._srv_previous, self._hs_params) = st
                self._onion_ready = True
                return
            except (OSError, EOFError, ValueError):
                pass
        text = directory.fetch_microdesc_consensus(timeout=self.timeout)
        relays = directory.parse_microdesc_consensus(text)
        self._srv_current, self._srv_previous = directory.parse_shared_random(text)
        self._hs_params = directory.parse_params(text)

        by_digest = {r.microdesc_digest: r for r in relays if r.microdesc_digest}
        hsdir_relays = [r for r in relays if "HSDir" in r.flags and r.microdesc_digest]
        digs = [r.microdesc_digest for r in hsdir_relays]

        # The HSDir hash ring needs every HSDir's Ed25519 id (~4500 microdescs).
        # Directory authorities throttle bulk fetches, so seed a few from an
        # authority and pull the rest over Tor (BEGIN_DIR to rotating caches).
        md = directory.fetch_microdescriptors(digs[:256], timeout=self.timeout)
        directory.populate_from_microdescriptors(list(by_digest.values()), md)
        remaining = [d for d in digs if d not in md]
        if remaining:
            md.update(self._fetch_microdescs_over_tor(remaining, by_digest))
        directory.populate_from_microdescriptors(hsdir_relays, md)

        self._hsdirs = [r for r in hsdir_relays if r.ed25519_id and r.ntor_onion_key]
        usable = {"Fast", "Running", "Valid"}
        self._onion_pool = [r for r in self._hsdirs if usable <= r.flags]
        if len(self._onion_pool) < 4:
            raise RuntimeError("onion bootstrap: too few usable relays")
        self._onion_ready = True
        if cache_path:
            import pickle
            with open(cache_path, "wb") as f:
                pickle.dump((self._hsdirs, self._onion_pool, self._srv_current,
                             self._srv_previous, self._hs_params), f)

    def _fetch_microdescs_over_tor(self, digests, by_digest, batch: int = 90,
                                   streams_per_circuit: int = 8) -> dict:
        """Fetch microdescriptors via BEGIN_DIR over Tor, rotating dir-caches.

        Spreads load across many relays (authorities throttle), reusing each
        circuit for several requests before rotating.
        """
        import zlib
        usable = {"Fast", "Running", "Valid"}
        pool = [r for r in by_digest.values() if r.ntor_onion_key and usable <= r.flags]
        caches = [r for r in pool if "V2Dir" in r.flags] or pool
        out: dict = {}
        circ = used = None
        i = 0
        while i < len(digests):
            if circ is None or used >= streams_per_circuit:
                if circ is not None:
                    try:
                        circ.destroy(); circ.link.close()
                    except Exception:  # noqa: BLE001
                        pass
                cache = random.choice(caches)
                circ = self._build_circuit([_weighted_pick(pool, exclude=[cache]), cache],
                                           self._onion_guards_from(pool, 6))
                used = 0
            chunk = digests[i:i + batch]
            try:
                stream = circ.open_dir_stream()
                stream.send(("GET /tor/micro/d/" + "-".join(chunk) + ".z HTTP/1.0\r\n\r\n").encode())
                body = stream.recv_all().split(b"\r\n\r\n", 1)[-1]
                stream.close()
                used += 1
                try:
                    body = zlib.decompress(body)
                except zlib.error:
                    pass
                got = directory._parse_microdescriptors(body.decode("ascii", "replace"))
                out.update({k: v for k, v in got.items() if k in set(chunk)})
                i += batch
            except Exception:  # noqa: BLE001 - rotate to a fresh circuit
                circ = None
        if circ is not None:
            try:
                circ.destroy(); circ.link.close()
            except Exception:  # noqa: BLE001
                pass
        return out

    def _onion_guards_from(self, pool, k: int):
        guards = [r for r in pool if "Guard" in r.flags] or pool
        return _weighted_sample(guards, k)

    def _onion_guards(self, k: int):
        guards = [r for r in self._onion_pool if "Guard" in r.flags] or self._onion_pool
        return _weighted_sample(guards, k)

    def _build_circuit(self, tail, guard_candidates) -> Circuit:
        """Build [guard]+tail, retrying across guard candidates on connect failure.

        Uses the short connect timeout for the whole build (the EXTEND2 to each
        hop waits on the link socket, and an unreachable middle/exit would
        otherwise stall for the full data timeout); the data timeout is restored
        once the circuit is up.
        """
        last_err = None
        for guard in guard_candidates:
            if any(t.fingerprint == guard.fingerprint for t in tail):
                continue
            try:
                link = LinkConnection.connect(guard.ip, guard.or_port, timeout=self.connect_timeout,
                                              connect_timeout=self.connect_timeout)
            except OSError as e:
                last_err = e
                continue
            try:
                circ = Circuit(link).build([guard, *tail])
                link.sock.settimeout(self.timeout)  # restore for data transfer
                self._circuits.append(circ)
                return circ
            except Exception as e:  # noqa: BLE001
                last_err = e
                link.close()
                continue
        raise ConnectionError(f"failed to build circuit: {last_err}")

    def _period_srv_candidates(self):
        length = self._hs_params.get("hsdir-interval", onion.DEFAULT_PERIOD_LENGTH)
        tp = onion.current_time_period(int(time.time()), length)
        combos = [
            (tp, self._srv_current),
            (tp, self._srv_previous),
            (tp - 1, self._srv_previous),
            (tp + 1, self._srv_current),
        ]
        for period, srv in combos:
            if srv:
                yield period, srv, length

    def _http_over_dir(self, circ: Circuit, path: str) -> bytes:
        stream = circ.open_dir_stream()
        stream.send(f"GET {path} HTTP/1.0\r\n\r\n".encode())
        try:
            return stream.recv_all()
        finally:
            stream.close()

    def _fetch_descriptor(self, pubkey: bytes):
        """Locate responsible HSDirs and return (blinded, subcred, inner_doc)."""
        n_replicas = self._hs_params.get("hsdir_n_replicas", 2)
        spread = self._hs_params.get("hsdir_spread_fetch", 3)
        last_err = None
        for period, srv, length in self._period_srv_candidates():
            blinded = onion.blinded_key(pubkey, period, length)
            subcred = onion.subcredential(pubkey, blinded)
            hsdirs = onion.responsible_hsdirs(
                self._hsdirs, blinded, srv, period, length, n_replicas, spread)
            url = "/tor/hs/3/" + base64_nopad(blinded)
            for hsdir in hsdirs:
                try:
                    circ = self._build_circuit([hsdir], self._onion_guards(6))
                    resp = self._http_over_dir(circ, url)
                    circ.destroy(); circ.link.close()
                except Exception as e:  # noqa: BLE001
                    last_err = e
                    continue
                body = resp.split(b"\r\n\r\n", 1)[-1]
                if b"hs-descriptor" not in body:
                    last_err = RuntimeError("HSDir returned no descriptor (404?)")
                    continue
                try:
                    inner = onion.decrypt_descriptor(body.decode("ascii", "replace"),
                                                     blinded, subcred)
                    return blinded, subcred, inner
                except ValueError as e:
                    last_err = e  # wrong period/srv combo; try next
                    break
        raise ConnectionError(f"could not fetch/decrypt descriptor: {last_err}")

    def onion_descriptor(self, address: str) -> list:
        """Fetch and decrypt a v3 onion service's descriptor and return its list
        of :class:`~puretor.onion.IntroPoint` objects (without connecting)."""
        if not self._onion_ready:
            self.onion_bootstrap()
        pubkey = onion.parse_onion_address(address)
        _, _, inner = self._fetch_descriptor(pubkey)
        return onion.parse_intro_points(inner)

    def connect_onion(self, address: str, port: int):
        """Connect to ``address`` (a v3 ``*.onion``) on ``port`` over Tor.

        Returns a connected :class:`~puretor.circuit.Stream` (the onion service
        is spliced on as the circuit's final hop).
        """
        if not self._onion_ready:
            self.onion_bootstrap()
        pubkey = onion.parse_onion_address(address)
        _, subcred, inner = self._fetch_descriptor(pubkey)
        intros = onion.parse_intro_points(inner)
        if not intros:
            raise ConnectionError("descriptor had no usable introduction points")

        last_err = None
        random.shuffle(intros)
        for intro in intros[:4]:
            try:
                rend_circ, state = self._rendezvous(intro, subcred)
                # Open the application stream over the rendezvous circuit (the
                # onion service is the final, AES-256/SHA3-256 hop). We don't
                # negotiate congestion control, so the service uses classic
                # flow control (sendme_inc=100) — the only onion-specific twist
                # is that the SENDME digest is a truncated SHA3-256 (handled in
                # Circuit._send_circuit_sendme).
                return rend_circ.open_stream(address, port, timeout=self.timeout)
            except Exception as e:  # noqa: BLE001 - try the next intro point
                last_err = e
                continue
        raise OnionDataPlaneError(
            f"could not connect to onion service via any introduction point: {last_err}")

    def _rendezvous(self, intro, subcred):
        """Set up a rendezvous and run the introduction; returns (circuit, state)
        with the onion service added as the final hop."""
        # 1. Rendezvous circuit -> RP, establish the rendezvous.
        rp = _weighted_pick(self._onion_pool)
        rend_circ = self._build_circuit([_weighted_pick(self._onion_pool, exclude=[rp]), rp],
                                        self._onion_guards(6))
        cookie = onion.new_rendezvous_cookie()
        rend_circ.send_relay(RELAY_ESTABLISH_RENDEZVOUS, cookie)
        rend_circ.recv_relay({RELAY_RENDEZVOUS_ESTABLISHED})

        # 2. Separate circuit -> introduction point; send INTRODUCE1.
        intro_relay = intro.as_relay()
        intro_circ = self._build_circuit(
            [_weighted_pick(self._onion_pool, exclude=[rp, intro_relay]), intro_relay],
            self._onion_guards(6))
        state = onion.hs_ntor_intro(intro.enc_key, intro.auth_key, subcred)
        intro1 = onion.build_introduce1(
            state, cookie, rp.ntor_onion_key, onion.make_rendezvous_link_specs(rp))
        intro_circ.send_relay(RELAY_INTRODUCE1, intro1)
        _, _, ack = intro_circ.recv_relay({RELAY_INTRODUCE_ACK})
        status = int.from_bytes(ack[:2], "big")
        intro_circ.destroy(); intro_circ.link.close()
        self._circuits.remove(intro_circ)
        if status != 0:
            raise TorError(f"introduction rejected (status {status})")

        # 3. Wait for RENDEZVOUS2 on the rendezvous circuit; finish hs_ntor.
        _, _, rdata = rend_circ.recv_relay({RELAY_RENDEZVOUS2})
        server_pk, auth = rdata[:32], rdata[32:64]
        keys = onion.hs_ntor_finish(state, server_pk, auth)
        # The onion service is now the final hop; its data plane uses SHA3-256.
        rend_circ.add_hop(keys, digest=hashlib.sha3_256)
        return rend_circ, state

    def http_get_onion(self, address: str, path: str = "/", port: int = 80,
                       tls: bool | None = None) -> bytes:
        """Fetch ``<address>:<port><path>`` from an onion service and return the
        raw HTTP response. TLS is used automatically for port 443 (override with
        ``tls=``)."""
        if tls is None:
            tls = port == 443
        stream = self.connect_onion(address, port)
        transport = TLSStream(stream, address) if tls else stream
        try:
            req = (f"GET {path} HTTP/1.0\r\nHost: {address}\r\n"
                   f"User-Agent: puretor/0.1\r\nConnection: close\r\n\r\n").encode()
            transport.send(req)
            chunks = []
            while True:
                b = transport.recv()
                if not b:
                    break
                chunks.append(b)
            return b"".join(chunks)
        finally:
            transport.close()

    def close(self) -> None:
        for circ in self._circuits:
            try:
                circ.destroy()
                circ.link.close()
            except Exception:  # noqa: BLE001
                pass
        self._circuits.clear()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class TLSStream:
    """TLS over a Tor :class:`~puretor.circuit.Stream`, using a memory BIO so we
    can run the TLS state machine over an arbitrary byte transport."""

    def __init__(self, stream, server_hostname: str):
        self.stream = stream
        self._in = ssl.MemoryBIO()
        self._out = ssl.MemoryBIO()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self._ssl = ctx.wrap_bio(self._in, self._out, server_hostname=server_hostname)
        self._handshake()

    def _flush(self):
        data = self._out.read()
        if data:
            self.stream.send(data)

    def _feed(self):
        chunk = self.stream.recv()
        if not chunk:
            self._in.write_eof()
        else:
            self._in.write(chunk)

    def _handshake(self):
        while True:
            try:
                self._ssl.do_handshake()
                self._flush()
                return
            except ssl.SSLWantReadError:
                self._flush()
                self._feed()

    def send(self, data: bytes):
        self._ssl.write(data)
        self._flush()

    def recv(self, max_bytes: int = 65536) -> bytes:
        while True:
            try:
                return self._ssl.read(max_bytes)
            except ssl.SSLWantReadError:
                self._flush()
                chunk = self.stream.recv()
                if not chunk:
                    self._in.write_eof()
                    try:
                        return self._ssl.read(max_bytes)
                    except (ssl.SSLWantReadError, ssl.SSLError):
                        return b""
                self._in.write(chunk)
            except ssl.SSLEOFError:
                return b""

    def close(self):
        self.stream.close()


def get(url: str, timeout: float = 30.0) -> bytes:
    """One-shot convenience: bootstrap, build a circuit, fetch *url* over Tor."""
    with TorClient(timeout=timeout) as tor:
        return tor.http_get(url)
