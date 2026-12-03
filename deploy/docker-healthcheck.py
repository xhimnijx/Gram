#!/usr/bin/env python3
"""Healthcheck for the Radix testnet node container (PLAN O-2).

A healthcheck that only proves the TCP port accepts a connection is worse than none:
it stays green while the node serves a status document with no chain, or with a wallet
it failed to unlock. This one asks the node's own health route, ``GET /api/status``,
and requires the fields that mean "a chain is loaded and the wallet is open":

* ``height`` - an integer. The node always has block zero, so this is at least 0.
* ``tip`` - a 64-character hex block hash. At height 0 it is the genesis hash.
* ``wallet.fingerprint`` - non-empty: the node opened (or created) its wallet.
* ``wallet.encrypted`` - true: the W-3 keystore format, not a plaintext wallet.
* ``p2p.identity`` - non-empty: the node key loaded, which is what peers allowlist.
* ``backend`` - ``python`` or ``rust``: the prover seam resolved instead of failing at
  the first spend.

It deliberately does NOT require the node to have peers, to be mining, or to have a
non-zero balance: a fresh single-machine node is healthy with none of those, and a
healthcheck that fails on a correct node is a healthcheck operators disable.

The script is stdlib-only and runs as the unprivileged container user. Exit 0 means
healthy; exit 1 prints every failed field so ``docker inspect`` shows why.
"""

from __future__ import annotations

import json
import sys
import urllib.request

URL = "http://127.0.0.1:8642/api/status"
HEX = set("0123456789abcdef")


def evaluate(status: dict) -> list[str]:
    """Return the list of problems with a status document; empty means healthy."""
    problems: list[str] = []
    if type(status) is not dict:
        return ["the status document is not a JSON object"]

    height = status.get("height")
    if type(height) is not int or height < 0:
        problems.append(f"height is missing or not a non-negative integer: {height!r}")

    tip = status.get("tip")
    if not isinstance(tip, str) or len(tip) != 64 or not set(tip.lower()) <= HEX:
        problems.append(f"tip is missing or not a 64-character hex hash: {tip!r}")

    wallet = status.get("wallet")
    if not isinstance(wallet, dict):
        problems.append("wallet is missing from the status document")
    else:
        fingerprint = wallet.get("fingerprint")
        if not isinstance(fingerprint, str) or not fingerprint:
            problems.append("wallet.fingerprint is empty: the wallet did not open")
        if wallet.get("encrypted") is not True:
            problems.append("wallet.encrypted is not true: not the encrypted keystore format")

    p2p = status.get("p2p")
    identity = p2p.get("identity") if isinstance(p2p, dict) else None
    if not isinstance(identity, str) or not identity:
        problems.append("p2p.identity is empty: the node key did not load")

    backend = status.get("backend")
    if backend not in ("python", "rust"):
        problems.append(f"backend is missing or unknown: {backend!r}")

    return problems


def main() -> int:
    try:
        with urllib.request.urlopen(URL, timeout=5.0) as response:  # noqa: S310 - fixed loopback URL
            if response.status != 200:
                print(f"unhealthy: {URL} answered HTTP {response.status}")
                return 1
            payload = response.read()
    except OSError as error:
        print(f"unhealthy: cannot read {URL}: {error}")
        return 1
    try:
        status = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        print(f"unhealthy: {URL} did not return JSON: {error}")
        return 1

    problems = evaluate(status)
    if problems:
        for problem in problems:
            print(f"unhealthy: {problem}")
        return 1
    print(
        f"healthy: height {status['height']}, tip {status['tip'][:16]}..., "
        f"wallet {status['wallet']['fingerprint']}, backend {status['backend']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
