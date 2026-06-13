"""Connect to a v3 onion service over Tor and fetch a page — pure Python.

Usage:
    python examples/onion_connect.py [onion-address] [port]

Defaults to the DuckDuckGo onion service over HTTPS (port 443).

Speed notes:
  * The FIRST run is slow (a minute or two): it downloads every HSDir's
    microdescriptor over Tor to build the onion hash ring. It's cached to
    .onion_cache.pkl, so later runs skip that and start in a second.
  * Each connection still builds ~3 fresh Tor circuits (descriptor fetch,
    rendezvous point, introduction point), so expect ~10-30s per connect.
"""

import os
import sys
import time

# Allow running straight from a checkout without `pip install -e .`
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from puretor import TorClient, TLSStream, TorError

ADDR = sys.argv[1] if len(sys.argv) > 1 else (
    "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion")
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 443


def main():
    with TorClient(timeout=30, connect_timeout=5) as tor:
        print("bootstrapping onion directory data (slow on first run) ...", flush=True)
        t0 = time.time()
        tor.onion_bootstrap(cache_path=".onion_cache.pkl")
        print(f"  ready in {time.time() - t0:.0f}s", flush=True)

        # connect_onion() returns a TCP-like Stream with the onion service as the
        # circuit's final hop. Wrap it in TLSStream for HTTPS (or speak any
        # protocol you like). Onion circuits span ~6 relays, so retry on failure.
        for attempt in range(1, 4):
            print(f"\nconnecting to {ADDR}:{PORT} (attempt {attempt}) ...", flush=True)
            t0 = time.time()
            try:
                stream = tor.connect_onion(ADDR, PORT)
            except TorError as e:
                print(f"  failed: {e}")
                continue
            print(f"  connected in {time.time() - t0:.0f}s", flush=True)

            transport = TLSStream(stream, ADDR) if PORT == 443 else stream
            try:
                transport.send(
                    f"GET / HTTP/1.0\r\nHost: {ADDR}\r\nConnection: close\r\n\r\n".encode())
                resp = b""
                while True:
                    chunk = transport.recv()
                    if not chunk:
                        break
                    resp += chunk
            except TorError as e:
                print(f"  transfer failed: {e}")
                continue
            finally:
                transport.close()

            head = resp.split(b"\r\n\r\n", 1)[0].decode("ascii", "replace")
            print("  " + head.splitlines()[0])
            print(f"  received {len(resp)} bytes")
            return
        raise SystemExit("giving up after repeated circuit failures")


if __name__ == "__main__":
    main()
