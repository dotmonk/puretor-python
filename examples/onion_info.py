"""Fetch and decrypt a v3 onion-service descriptor and list its introduction
points — all over the live Tor network, in pure Python.

The first run is slow (it downloads the HSDir microdescriptors to build the
hash ring); it is cached to .onion_cache.pkl, so later runs are fast.

    python examples/onion_info.py [onion-address]
"""

import os
import sys

# Allow running straight from a checkout without installing the package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from puretor import TorClient

ADDR = sys.argv[1] if len(sys.argv) > 1 else (
    "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion")


def main():
    with TorClient(timeout=45) as tor:
        print("bootstrapping onion directory data (slow on first run) ...")
        tor.onion_bootstrap(cache_path=".onion_cache.pkl")

        intros = tor.onion_descriptor(ADDR)
        print(f"{ADDR}")
        print(f"  introduction points: {len(intros)}")
        for ip in intros:
            print(f"    {ip.ip}:{ip.or_port}  {ip.rsa_id.hex().upper()}")


if __name__ == "__main__":
    main()
