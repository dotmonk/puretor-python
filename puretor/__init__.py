"""puretor — a self-contained, pure-Python Tor client.

No external ``tor`` binary, no system Tor daemon: this package speaks the Tor
relay protocol directly (directory fetch, ntor handshakes, onion-encrypted
relay cells) using only ``cryptography`` for the underlying primitives.

Quick start::

    from puretor import TorClient

    with TorClient() as tor:
        print(tor.http_get("http://icanhazip.com").decode())

Or run the SOCKS5 proxy and point any app at it::

    python -m puretor proxy --port 9050
"""

from .client import TorClient, TLSStream, OnionDataPlaneError, get
from .circuit import Circuit, Stream, StreamClosed, TorError
from .directory import Relay
from .socks import SocksProxy

__version__ = "0.1.0"
__all__ = [
    "TorClient",
    "TLSStream",
    "OnionDataPlaneError",
    "get",
    "Circuit",
    "Stream",
    "StreamClosed",
    "TorError",
    "Relay",
    "SocksProxy",
]
