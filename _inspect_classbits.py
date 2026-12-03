"""Inspect the actual class_bits encoding the differential rig passes to prove_tagged."""

from __future__ import annotations

import random
import pathlib
import sys

REPO = pathlib.Path("C:/Radix")
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests"))

from radix_core.candidate_b.lattice import params as P
from radix_core.candidate_b.lattice import ring, ring_signature as RS
from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import params as TP

PARAMETERS = TP.parameters()
rng = random.Random(11)
secret, public = RS.keygen(PARAMETERS, rng)
C_DECOYS = 8
ring_keys = [tuple(ring.sample_uniform(rng) for _ in range(4)) for _ in range(C_DECOYS)]
ring_keys[3] = public
ring_keys = tuple(ring_keys)

# Reuse the same value-class machinery as the fixture.
from radix_core.candidate_b import value_classes as VC  # maybe not the right module
