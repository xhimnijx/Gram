"""The executable form of ``docs/QUICKSTART.md``: deposit, withdraw, confirm.

Run it against the funded development node from ``examples/dev_node.py``::

    # terminal 1
    python sdk/python/examples/dev_node.py --data-dir .radix-demo

    # terminal 2
    python sdk/python/examples/quickstart.py --url http://127.0.0.1:8642 \
        --token-file .radix-demo/rpc-token

The script performs the same operations a first-time developer is told to perform:
read the descriptor, read the status, publish and verify a receive address, send a
payment, wait for its block, and watch the receiving account's balance. It prints
each step, and exits non-zero on a refused or unreachable node.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SDK_ROOT = Path(__file__).resolve().parents[1]
for entry in (REPO_ROOT, SDK_ROOT):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from radix_sdk import (  # noqa: E402 - after the sys.path setup above
    RadixClient,
    RadixError,
    receive_address,
    send_and_confirm,
    verify_address,
    wait_for_deposit,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8642")
    parser.add_argument("--token-file", required=True)
    parser.add_argument(
        "--auto-mine",
        action="store_true",
        help="call POST /rpc/v1/mine while waiting (a plain local node does not mine itself)",
    )
    parser.add_argument("--amount", type=int, default=10, help="atoms to send (default 10)")
    args = parser.parse_args(argv)

    client = RadixClient.from_token_file(args.token_file, args.url)
    try:
        descriptor = client.descriptor()
        print(f"1. node speaks {descriptor.contract_name} v{descriptor.contract_version}")
        print(f"   token configured on the node: {descriptor.auth_configured}")

        status = client.status()
        print(f"2. height {status.height}, mempool {status.mempool}, backend {status.backend}")
        print(f"   wallet balance {status.faucet.balance} atoms over {status.faucet.notes} notes")
        if status.faucet.balance <= 0:
            print(
                "   no spendable balance: start the node with examples/dev_node.py, or send it "
                "coins first",
                file=sys.stderr,
            )
            return 1

        receiving = receive_address(client, 0)
        verified = verify_address(receiving.address)
        print(f"3. receive address verified locally: {verified.kind}, {len(receiving.address)} chars")
        print(f"   publish this meta-address: {receiving.address[:32]}...{receiving.address[-12:]}")

        payee = receive_address(client, 1)
        print(f"4. withdrawing {args.amount} atoms to account 1: {payee.address[:32]}...")
        payment = send_and_confirm(
            client,
            payee.address,
            args.amount,
            fee=1,
            timeout=120,
            auto_mine=args.auto_mine,
        )
        print(f"   confirmed in block {payment.confirmed.height}: txid {payment.txid}")
        print(f"   confirmations: {payment.confirmed.confirmations}")

        deposit = wait_for_deposit(
            client,
            account_index=1,
            minimum_atoms=args.amount,
            since_balance=0,
            timeout=30,
        )
        print(
            f"5. deposit seen on account 1: balance {deposit.balance} atoms "
            f"(+{deposit.received}), address still verifies: {deposit.address.kind}"
        )
        print("done: deposit, payment and confirmation all went through the /rpc/v1 contract")
        print("NOTE: no secret left this machine and no SDK code signed anything; the node did.")
        return 0
    except RadixError as error:
        print(f"refused: {error}", file=sys.stderr)
        if error.request_id:
            print(f"X-Request-Id: {error.request_id} (see the node's node.log)", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
