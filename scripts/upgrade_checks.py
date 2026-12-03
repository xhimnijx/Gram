"""Compare a node's /api/status before and after an upgrade or a rollback.

**Why this is a separate script.** PLAN O-2's done-when is "each platform installs,
starts and upgrades". An upgrade is not "the service came back": the failure that
matters is a node that serves HTTP while it has created a *new* wallet, lost its peer
identity, or come back to an older ledger than the one that was backed up. Those are
exactly the mistakes an installer makes when it replaces a data directory or forgets
where the wallet keystore lives. `deploy/upgrade-node.sh` records the status before the
upgrade and refuses to call the upgrade successful unless the after-status passes the
checks below.

Standard library only, so it runs with the system `python3` of a fresh Ubuntu before
the virtual environment exists and with the venv interpreter afterwards. It never
imports `radix_testnet`, so a broken new build can still be judged by the *old* rules.

Usage:
    python3 scripts/upgrade_checks.py capture URL OUT.json
    python3 scripts/upgrade_checks.py verify BEFORE.json AFTER.json [--mode upgrade|rollback]

Exit codes: 0 the check passed, 1 a problem was found (printed), 2 the tool could not
run (bad arguments, unreadable file, unreachable node).

The invariants, and why each one is here:

* ``wallet.fresh`` must be false. True means the node did not find the keystore and
  created a new wallet; the chain then belongs to keys that were not the ones backed up.
* ``wallet.fingerprint`` must not change. It is derived from the recovery phrase, so a
  change is a wallet replacement even if the node still starts.
* ``wallet.encrypted`` must be true. A build that reports an unencrypted wallet has not
  migrated the W-3 format and must not be trusted with an existing chain.
* ``p2p.identity`` must not change. The node key is this node's name in every peer's
  allowlist; a silent re-key is a peer-network outage that looks healthy locally.
* ``height`` must not go down. A rollback restores the snapshot and must come back to
  exactly the recorded height; an upgrade may only grow the chain.
* if the height did not change, ``tip`` must be byte-for-byte equal. A different tip at
  the same height is a different chain (a reorg or another network's genesis).
* ``version`` is expected to CHANGE on an upgrade and to RETURN to the old value on a
  rollback; the mode decides which is checked.
* ``payment.faucet_balance`` (the node wallet's balance) must not go down on an upgrade:
  a restored or replaced wallet reads as zero and is otherwise easy to overlook.
"""

from __future__ import annotations

import json
import sys
import urllib.request

#: Fields the checks depend on. A status document missing one of these is a tool error
#: (exit 2), not a failed check: the node's own health route has not told us enough.
REQUIRED = (
    ("height", int),
    ("tip", str),
)

HEX = set("0123456789abcdef")


def fetch_status(url: str, timeout: float = 5.0) -> dict:
    """GET /api/status and decode it. Raises OSError/ValueError on any failure."""
    with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 - operator URL
        if response.status != 200:
            raise OSError(f"{url} answered HTTP {response.status}")
        payload = response.read()
    document = json.loads(payload.decode("utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"{url} did not return a JSON object")
    return document


def _require(document: dict, name: str) -> None:
    key, kind = name
    if type(document.get(key)) is not kind:  # exact type: bool is an int in Python
        raise ValueError(f"status field {key!r} is missing or not a {kind.__name__}")


def snapshot(document: dict) -> dict:
    """Reduce a full status document to the fields that must survive an upgrade."""
    for name in REQUIRED:
        _require(document, name)
    try:
        p2p = document["p2p"]
        wallet = document["wallet"]
        faucet = document["faucet"]
        reduced = {
            "height": int(document["height"]),
            "tip": str(document["tip"]).lower(),
            "version": document.get("version"),
            "backend": document.get("backend"),
            "wallet": {
                "fingerprint": wallet["fingerprint"],
                "fresh": bool(wallet["fresh"]),
                "encrypted": bool(wallet["encrypted"]),
            },
            "node_identity": p2p["identity"],
            "p2p_protocol": p2p.get("protocol"),
            "faucet_balance": int(faucet["balance"]),
        }
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"status document lacks a required field: {error!r}") from None
    return reduced


def compare(before: dict, after: dict, *, mode: str = "upgrade") -> list[str]:
    """Return a list of human-readable problems; empty means the check passed.

    ``mode`` is ``upgrade`` or ``rollback``. Both require the same wallet, identity and
    non-regressing chain; only the height/version/tip rules differ.
    """
    if mode not in ("upgrade", "rollback"):
        raise ValueError(f"unknown mode {mode!r}")
    problems: list[str] = []

    def mapping(document: dict, name: str) -> dict:
        value = document.get(name)
        return value if isinstance(value, dict) else {}

    b_wallet = mapping(before, "wallet")
    a_wallet = mapping(after, "wallet")
    if a_wallet.get("fresh") is not False:
        problems.append(
            "wallet.fresh is not false: the upgraded node created a NEW wallet instead of "
            "opening the existing wallet.keystore; the chain belongs to the old keys. Stop "
            "and restore before doing anything else."
        )
    if b_wallet.get("fingerprint") != a_wallet.get("fingerprint"):
        problems.append(
            f"wallet.fingerprint changed from {b_wallet.get('fingerprint')!r} to "
            f"{a_wallet.get('fingerprint')!r}: this is not the same wallet."
        )
    if a_wallet.get("encrypted") is not True:
        problems.append(
            "wallet.encrypted is not true: the node is not using the encrypted keystore format."
        )
    if before.get("node_identity") != after.get("node_identity"):
        problems.append(
            f"p2p.identity changed from {before.get('node_identity')!r} to "
            f"{after.get('node_identity')!r}: node.key was lost or replaced, and every peer's "
            "allowlist names the old public key."
        )

    before_height = before.get("height")
    after_height = after.get("height")
    if type(before_height) is not int or type(after_height) is not int:
        problems.append("height is missing or not an integer in one of the status documents")
    elif mode == "rollback":
        if after_height != before_height:
            problems.append(
                f"rollback came back at height {after_height}, not the pre-upgrade height "
                f"{before_height}: the restored data directory is not the one that was backed up."
            )
    elif after_height < before_height:
        problems.append(
            f"height went DOWN from {before_height} to {after_height}: the upgrade served an "
            "older ledger than the one that was backed up."
        )

    before_tip = str(before.get("tip", "")).lower()
    after_tip = str(after.get("tip", "")).lower()
    if not _is_hash(before_tip) or not _is_hash(after_tip):
        problems.append("tip is missing or is not a 64-character hex block hash")
    elif mode == "rollback" and after_tip != before_tip:
        problems.append(
            f"rollback tip {after_tip[:16]}... is not the pre-upgrade tip {before_tip[:16]}..."
        )
    elif mode == "upgrade" and after_height == before_height and after_tip != before_tip:
        problems.append(
            f"the height is unchanged ({after_height}) but the tip is different "
            f"({after_tip[:16]}... vs {before_tip[:16]}...): this is a different chain, not an "
            "upgrade of the same one."
        )

    # An upgrade MAY keep the same version (a rebuild from the same tag is a legitimate
    # rehearsal) -- this tool checks that the DATA survived, not that a string moved. A
    # rollback, on the other hand, must show the old code tree took over again.
    before_version = before.get("version")
    after_version = after.get("version")
    if mode == "rollback" and before_version is not None and after_version != before_version:
        problems.append(
            f"version after rollback is {after_version!r}, not the pre-upgrade {before_version!r}: "
            "the old code tree was not reinstalled."
        )

    before_balance = before.get("faucet_balance")
    after_balance = after.get("faucet_balance")
    if type(before_balance) is int and type(after_balance) is int:
        if mode == "upgrade" and after_balance < before_balance:
            problems.append(
                f"the node wallet's balance went down from {before_balance} to {after_balance}: "
                "the wallet does not see the notes the chain holds."
            )
        if mode == "rollback" and after_balance != before_balance:
            problems.append(
                f"the node wallet's balance after rollback is {after_balance}, not the recorded "
                f"{before_balance}."
            )
    return problems


def _is_hash(value: str) -> bool:
    return len(value) == 64 and bool(value) and set(value) <= HEX


def _load(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as stream:
        document = json.load(stream)
    if not isinstance(document, dict):
        raise ValueError(f"{path} does not contain a JSON object")
    return document


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv and argv[0] in ("-h", "--help") else 2
    command = argv[0]

    if command == "capture":
        if len(argv) != 3:
            print("usage: upgrade_checks.py capture URL OUT.json", file=sys.stderr)
            return 2
        url, destination = argv[1], argv[2]
        try:
            document = fetch_status(url)
            reduced = snapshot(document)
        except (OSError, ValueError) as error:
            print(f"FAIL  cannot capture a usable status from {url}: {error}", file=sys.stderr)
            return 2
        with open(destination, "w", encoding="utf-8") as stream:
            json.dump(reduced, stream, indent=2, sort_keys=True)
            stream.write("\n")
        print(f"captured {destination}: height {reduced['height']}, version {reduced['version']!r}")
        return 0

    if command == "verify":
        mode = "upgrade"
        rest = argv[1:]
        if "--mode" in rest:
            index = rest.index("--mode")
            try:
                mode = rest[index + 1]
            except IndexError:
                print("--mode needs a value", file=sys.stderr)
                return 2
            del rest[index : index + 2]
        if len(rest) != 2:
            print("usage: upgrade_checks.py verify BEFORE.json AFTER.json [--mode upgrade|rollback]", file=sys.stderr)
            return 2
        try:
            before = _load(rest[0])
            after = _load(rest[1])
        except (OSError, ValueError) as error:
            print(f"FAIL  cannot read a status snapshot: {error}", file=sys.stderr)
            return 2
        problems = compare(before, after, mode=mode)
        if problems:
            print(f"FAIL  the {mode} did not preserve the node's state:", file=sys.stderr)
            for problem in problems:
                print(f"  - {problem}", file=sys.stderr)
            return 1
        print(
            f"PASS  {mode} preserved the wallet, node identity and chain "
            f"(height {before.get('height')} -> {after.get('height')}, "
            f"version {before.get('version')!r} -> {after.get('version')!r})"
        )
        return 0

    print(f"unknown command {command!r}; expected capture or verify", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
