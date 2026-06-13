"""Command-line interface for puretor.

    python -m puretor info               # bootstrap and summarise the consensus
    python -m puretor ip                 # print this circuit's exit IP
    python -m puretor get <url>          # fetch a URL over Tor
    python -m puretor proxy [--port N]   # run a local SOCKS5 proxy
"""

from __future__ import annotations

import argparse
import sys

from .client import TorClient
from .socks import SocksProxy


def _cmd_info(args) -> int:
    tor = TorClient(timeout=args.timeout)
    print("[puretor] fetching consensus ...")
    tor.bootstrap()
    exits80 = tor._exits_for(80)
    exits443 = tor._exits_for(443)
    print(f"relays in consensus : {len(tor.relays)}")
    print(f"usable guards       : {len(tor._guards)}")
    print(f"usable middles      : {len(tor._middles)}")
    print(f"exits allowing :80  : {len(exits80)}")
    print(f"exits allowing :443 : {len(exits443)}")
    return 0


def _cmd_ip(args) -> int:
    with TorClient(timeout=args.timeout) as tor:
        print("[puretor] building circuit ...")
        circ = tor.new_circuit(exit_port=80)
        path = " -> ".join(r.nickname for r in circ.path)
        print(f"[puretor] circuit: {path}")
        resp = tor.http_get("http://icanhazip.com", circuit=circ)
        body = resp.split(b"\r\n\r\n", 1)[-1].decode("ascii", "replace").strip()
        print(f"[puretor] exit IP as seen by the world: {body}")
    return 0


def _cmd_get(args) -> int:
    with TorClient(timeout=args.timeout) as tor:
        resp = tor.http_get(args.url)
        sys.stdout.buffer.write(resp)
    return 0


def _cmd_onion_info(args) -> int:
    from . import onion
    tor = TorClient(timeout=args.timeout)
    print("[puretor] onion bootstrap (this is slow on first run) ...")
    tor.onion_bootstrap(cache_path=args.onion_cache)
    pubkey = onion.parse_onion_address(args.address)
    print(f"[puretor] address ed25519 key: {pubkey.hex()}")
    print("[puretor] fetching + decrypting descriptor ...")
    blinded, subcred, inner = tor._fetch_descriptor(pubkey)
    print(f"[puretor] blinded key: {blinded.hex()}")
    ips = onion.parse_intro_points(inner)
    print(f"[puretor] {len(ips)} introduction point(s):")
    for ip in ips:
        print(f"    {ip.ip}:{ip.or_port}  fp={ip.rsa_id.hex().upper()}")
    return 0


def _cmd_onion(args) -> int:
    with TorClient(timeout=args.timeout) as tor:
        tor.onion_bootstrap(cache_path=args.onion_cache)
        print(f"[puretor] connecting to {args.address}:{args.port} ...")
        resp = tor.http_get_onion(args.address, path="/", port=args.port)
        head = resp.split(b"\r\n\r\n", 1)[0].decode("ascii", "replace")
        print(f"[puretor] {head.splitlines()[0] if head else ''}")
        print(f"[puretor] received {len(resp)} bytes")
    return 0


def _cmd_proxy(args) -> int:
    tor = TorClient(timeout=args.timeout)
    print("[puretor] bootstrapping ...")
    tor.bootstrap()
    SocksProxy(tor, host=args.host, port=args.port).serve_forever()
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="puretor", description="pure-Python Tor client")
    p.add_argument("--timeout", type=float, default=30.0, help="network timeout (s)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="bootstrap and summarise the consensus")
    sub.add_parser("ip", help="print the exit IP of a fresh circuit")

    g = sub.add_parser("get", help="fetch a URL over Tor")
    g.add_argument("url")

    pr = sub.add_parser("proxy", help="run a local SOCKS5 proxy")
    pr.add_argument("--host", default="127.0.0.1")
    pr.add_argument("--port", type=int, default=9050)

    oi = sub.add_parser("onion-info", help="fetch + decrypt a .onion descriptor")
    oi.add_argument("address")
    oi.add_argument("--onion-cache", default=".onion_cache.pkl",
                    help="bootstrap cache file (speeds up repeated runs)")

    oc = sub.add_parser("onion", help="connect to a .onion service (experimental)")
    oc.add_argument("address")
    oc.add_argument("--port", type=int, default=80)
    oc.add_argument("--onion-cache", default=".onion_cache.pkl")

    args = p.parse_args(argv)
    handler = {
        "info": _cmd_info,
        "ip": _cmd_ip,
        "get": _cmd_get,
        "proxy": _cmd_proxy,
        "onion-info": _cmd_onion_info,
        "onion": _cmd_onion,
    }[args.cmd]
    try:
        return handler(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
