# puretor

A **self-contained, pure-Python Tor client**. It speaks the Tor relay protocol
directly — directory fetch, ntor handshakes, onion-encrypted relay cells,
streams and flow control — with **no external `tor` binary** and no system Tor
daemon. The only dependency is [`cryptography`](https://cryptography.io) for
the low-level primitives (Curve25519, AES-CTR, SHA-1/256, HKDF).

> There is also a pure-Go port:
> [`puretor-golang`](https://github.com/dotmonk/puretor-golang).

It actually routes traffic over the **live Tor network**:

```
$ python -m puretor ip
[puretor] building circuit ...
[puretor] circuit: ChaotorumRelay -> NTH14R1 -> Quetzalcoatl
[puretor] exit IP as seen by the world: 107.189.5.121
```

```python
from puretor import TorClient

with TorClient() as tor:
    print(tor.http_get("https://check.torproject.org/api/ip").decode().splitlines()[-1])
    # {"IsTor":true,"IP":"109.70.100.10"}
```

## Install

Requires Python 3.9+ and [`cryptography`](https://cryptography.io).

```bash
pip install git+https://github.com/dotmonk/puretor-python      # from GitHub
# or, from a clone:
git clone https://github.com/dotmonk/puretor-python
cd puretor-python && pip install -e .
```

Either way you get the `puretor` console script and the importable `puretor`
package. (You can also just `pip install cryptography` and run
`python -m puretor` straight from a checkout.)

## Command line

```bash
python -m puretor info                 # fetch consensus, summarise usable relays
python -m puretor ip                   # build a circuit, print the exit IP
python -m puretor get https://example.com/      # fetch a URL over Tor
python -m puretor proxy --port 9050    # run a local SOCKS5 proxy
```

With the proxy running, point any SOCKS5-aware app at it:

```bash
curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip
```

## Library API

```python
from puretor import TorClient

with TorClient(timeout=30) as tor:
    tor.bootstrap()                       # fetch + parse the network consensus

    circ = tor.new_circuit(exit_port=443) # pick guard/middle/exit, build 3 hops
    print(" -> ".join(r.nickname for r in circ.path))

    # High-level HTTP(S) helper (TLS is terminated locally over the stream):
    body = tor.http_get("https://example.com/", circuit=circ)

    # Or work with raw streams (TCP-like) yourself:
    s = circ.open_stream("example.com", 80)
    s.send(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
    print(s.recv_all())
    s.close()
```

## Examples

Runnable scripts live in [`examples/`](examples/):

```bash
python examples/fetch_ip.py       # build a circuit, show the exit IP via check.torproject.org
python examples/run_proxy.py      # start a SOCKS5 proxy on 127.0.0.1:9050
python examples/onion_info.py     # fetch + decrypt a .onion descriptor, list intro points
python examples/onion_connect.py  # connect to an onion service and fetch a page
```

## How it works

| Module          | Responsibility |
|-----------------|----------------|
| `cells.py`      | Cell framing: fixed/variable-length cells, the VERSIONS special case. |
| `crypto.py`     | The **ntor** handshake (Curve25519 + HKDF-SHA256) and per-hop relay crypto (AES-128-CTR onion layers, running SHA-1 digests). |
| `directory.py`  | Fetch the network **consensus** from directory authorities over HTTP, parse relays/flags/bandwidth/exit-policy, fetch server descriptors for ntor keys. |
| `link.py`       | The **link layer**: TLS to a guard + the VERSIONS / NETINFO handshake. |
| `circuit.py`    | **Circuit** building (CREATE2 / EXTEND2), relay-cell onion framing, **streams** (BEGIN / DATA / END), and SENDME flow control. |
| `client.py`     | High-level `TorClient`: bootstrap, bandwidth-weighted path selection, HTTP(S) helpers (TLS-over-Tor via a memory BIO). |
| `socks.py`      | A threaded local **SOCKS5** proxy (one fresh circuit per connection). |
| `ed25519.py`    | Minimal Ed25519 group ops (point decompression, scalar mult) for onion-service **key blinding**. |
| `onion.py`      | **v3 onion services**: address parsing, key blinding, the HSDir hash ring, descriptor fetch + two-layer decryption, the **hs_ntor** rendezvous handshake. |

A request flows: **you → guard → middle → exit → destination**, with each hop
peeling one layer of AES-CTR encryption, exactly as in real Tor.

## Onion services (v3 `.onion`)

`puretor` connects to v3 onion services over the live network, in pure Python:

```python
from puretor import TorClient

with TorClient() as tor:
    body = tor.http_get_onion(
        "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion", port=443)
    print(body.split(b"\r\n\r\n", 1)[0].decode())   # HTTP/1.1 200 OK ...
```

```bash
python -m puretor onion-info <addr>   # fetch + decrypt a descriptor, list intro points
python -m puretor onion <addr> --port 443   # connect and GET /
```

`connect_onion(addr, port)` returns a TCP-like `Stream` to the service; wrap it
in `TLSStream` for HTTPS, or use the `http_get_onion` helper (it auto-negotiates
TLS for port 443). The whole v3 protocol is implemented:

- Ed25519 **key blinding** (hand-rolled group arithmetic in `ed25519.py`),
  time-period / shared-random selection, the **subcredential**;
- the **HSDir hash ring**, descriptor fetch over `BEGIN_DIR`, and **two-layer
  descriptor decryption** (SHAKE-256 KDF, SHA3-256 MAC, AES-256-CTR);
- the rendezvous: `ESTABLISH_RENDEZVOUS`, `INTRODUCE1`, the **hs_ntor**
  handshake (verified `RENDEZVOUS2` auth), then the onion service spliced on as
  the final hop, whose data plane uses **AES-256-CTR + SHA3-256** relay crypto
  (distinct from the AES-128 + SHA-1 used on ordinary ntor hops).

> First-run onion bootstrap downloads every HSDir's microdescriptor (~4500) to
> build the hash ring. Authorities throttle bulk fetches, so puretor pulls them
> **over Tor** (`BEGIN_DIR` to rotating relay dir-caches) — this takes a couple
> of minutes. Pass `onion_bootstrap(cache_path="...")` to cache the result so
> later runs start instantly.

Because puretor doesn't advertise congestion control in `INTRODUCE1`, the
service falls back to **classic flow control** (sendme_inc = 100) on the
rendezvous circuit. The one onion-specific wrinkle is that the authenticated
SENDME digest is a SHA3-256 value truncated to 20 bytes (verified with a
~170 KB transfer). Congestion control (prop#324) itself is not implemented, so
very large or highly concurrent onion transfers aren't bandwidth-optimised.

## Security & limitations

This is an educational / experimental client. It implements the protocol
faithfully enough to route real traffic, but it is **not** a substitute for the
official Tor client for high-stakes anonymity. Known gaps:

- **Consensus signatures are not verified.** We trust the consensus document we
  download. A network attacker able to MITM the (plaintext) directory fetch
  could feed a forged relay list. Real Tor verifies directory-authority
  signatures and the shared-random value. *(This is the most important gap.)*
- **No guard persistence.** Real Tor pins a small, stable set of entry guards
  over time to resist profiling; we pick a fresh guard per circuit.
- **No path-selection constraints** beyond distinct relays (no /16 or family
  separation, no bandwidth-weight `Wxx` consensus weighting).
- **No padding / traffic-shaping**, and no full congestion control (prop#324) —
  authenticated SENDMEs only, so very large transfers aren't bandwidth-optimised.
- TLS to relays is intentionally unauthenticated at the TLS layer (relay
  identity is bound by ntor instead), and TLS-over-Tor in `http_get` does **not
  verify the destination certificate** — wrap your own verified TLS if you need
  it, or use the SOCKS proxy and let your application do TLS.

Use it to learn how Tor works, to script Tor access without a system daemon, or
as a base to build on — not to protect against a serious adversary.

## License

MIT.
