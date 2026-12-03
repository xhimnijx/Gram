"""O-2 rehearsal helper: advance the installed node's chain by two empty blocks.

This is a REHEARSAL FIXTURE, not an operator tool. A fresh single-machine node has no
funds, so its wallet cannot create the transaction that `/api/mine` requires ("nothing to
mine", docs/RUNBOOKS.md section 1). To rehearse "restart and upgrade preserve the chain"
we need a chain taller than genesis, so this appends two empty blocks through the same
`Chain.mine(allow_empty=True)` path the consensus tests use. It must run with the service
STOPPED (the node is the single writer) and as the `radix` user (file ownership).
"""

import pathlib
import sys

from radix_testnet import params as P
from radix_testnet import prover, store

data_dir = pathlib.Path(sys.argv[1])
chain = store.load_chain(data_dir, P.parameters(), prover.verify_tagged)
before = chain.height
for _ in range(2):
    chain.mine(timestamp=chain.tip.timestamp + 120, allow_empty=True)
store.save_chain(chain, data_dir)
print(f"height {before} -> {chain.height}, tip {chain.tip.block_hash().hex()}")
