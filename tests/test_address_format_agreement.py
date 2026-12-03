"""The three implementations of the address format must agree.

There are four: the node (`radix_testnet.address` / `.stealth`), the Python SDK, the JavaScript SDK and the Rust SDK.
Tonight a rename updated one of them and silently left three behind, which meant two implementations disagreed about
what a testnet address looks like -- and nothing caught it automatically. The failures only appeared when unrelated
length assertions happened to break.

This test reads the tables out of all four sources and requires them to be identical. It is static where it has to be
(JavaScript and Rust are not importable from Python), but it compares the ACTUAL declared tables rather than a
restatement of them, so it cannot drift from itself.
"""

from __future__ import annotations

import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


def node_tables() -> dict[str, dict[str, str]]:
    from radix_testnet import address as A
    from radix_testnet import stealth as S

    return {
        "network": dict(A.NETWORK_PREFIXES),
        "meta": dict(S.META_PREFIXES),
        "watch": dict(S.WATCH_PREFIXES),
    }


def js_tables() -> dict[str, dict[str, str]]:
    source = (REPO / "sdk" / "js" / "src" / "index.js").read_text(encoding="utf-8")
    tables = {}
    for name, key in (("NETWORK_PREFIXES", "network"), ("META_PREFIXES", "meta")):
        m = re.search(rf"const {name} = \{{([^}}]*)\}};", source)
        assert m, f"{name} not found in the JavaScript SDK"
        pairs = re.findall(r"(\w+):\s*'([^']*)'", m.group(1))
        tables[key] = {k: v for k, v in pairs}
    return tables


def rust_tables() -> dict[str, dict[str, str]]:
    """The Rust tables are three `const` slices of (network, prefix) tuples."""
    source = (REPO / "sdk" / "rust" / "src" / "address.rs").read_text(encoding="utf-8")
    # Every ("network", "prefix") pair in the file, split by which constant it belongs to.
    blocks = re.split(r"const\s+\w+_PREFIXES\s*:", source)
    named = re.findall(r"const\s+(\w+_PREFIXES)\s*:[^=]*=\s*&\[(.*?)\];", source, re.S)
    assert named, "no prefix tables found in the Rust SDK"
    tables: dict[str, dict[str, str]] = {}
    for const_name, body in named:
        pairs = re.findall(r'\("(\w+)",\s*"([^"]*)"\)', body)
        kind = const_name.replace("_PREFIXES", "").lower()
        tables[kind] = {k: v for k, v in pairs}
    return tables


def test_the_python_sdk_agrees_with_the_node():
    import sys

    sys.path.insert(0, str(REPO / "sdk" / "python"))
    from radix_sdk import addresses as S

    node = node_tables()
    assert dict(S.NETWORK_PREFIXES) == node["network"]
    assert dict(S.META_PREFIXES) == node["meta"]


def test_the_javascript_sdk_agrees_with_the_node():
    node = node_tables()
    js = js_tables()
    assert js["network"] == node["network"], f"JS network prefixes drift: {js['network']} != {node['network']}"
    assert js["meta"] == node["meta"], f"JS meta prefixes drift: {js['meta']} != {node['meta']}"


def test_the_rust_sdk_agrees_with_the_node():
    node = node_tables()
    rust = rust_tables()
    # The Rust SDK declares network and meta only; watch keys are not part of its surface.
    for kind in ("network", "meta"):
        assert kind in rust, f"Rust SDK has no {kind} prefix table"
        assert rust[kind] == node[kind], (
            f"Rust {kind} prefixes drift: {rust[kind]} != {node[kind]}"
        )


def test_every_network_prefix_is_the_same_length():
    """The address format has a fixed network field, so a variable-length prefix breaks its pinned width."""
    node = node_tables()
    lengths = {len(v) for v in node["network"].values()}
    assert len(lengths) == 1, f"network prefixes have different lengths: {node['network']}"
    meta_lengths = {len(v) for v in node["meta"].values()}
    assert len(meta_lengths) == 1, f"meta prefixes have different lengths: {node['meta']}"
    # Meta and watch must be distinguishable from the plain prefix, or a payment address parses as a meta-address.
    for network, plain in node["network"].items():
        assert not node["meta"][network].startswith(plain + "1"), network
        assert node["watch"][network].startswith(plain), network
