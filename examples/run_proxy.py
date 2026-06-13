"""Run a local SOCKS5 proxy backed by puretor.

Then, in another terminal:

    curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip
"""

import os
import sys

# Allow running straight from a checkout without installing the package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from puretor import SocksProxy, TorClient


def main():
    tor = TorClient(timeout=40)
    print("bootstrapping from the Tor directory ...")
    tor.bootstrap()
    SocksProxy(tor, host="127.0.0.1", port=9050).serve_forever()


if __name__ == "__main__":
    main()
