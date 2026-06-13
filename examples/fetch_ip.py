"""Build a Tor circuit and show the exit IP, then confirm via check.torproject.org."""

import os
import sys

# Allow running straight from a checkout without installing the package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from puretor import TorClient


def main():
    with TorClient(timeout=40) as tor:
        circ = tor.new_circuit(exit_port=443)
        print("circuit:", " -> ".join(r.nickname for r in circ.path))

        resp = tor.http_get("https://check.torproject.org/api/ip", circuit=circ)
        body = resp.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace").strip()
        print("check.torproject.org:", body)


if __name__ == "__main__":
    main()
