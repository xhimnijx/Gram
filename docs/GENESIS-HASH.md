# Genesis hash: published, versioned, and reproducible

> **Dated record for the history below; the current hash is at the top.** The superseded hashes are kept on purpose and
> are true statements about the dates they were current. `scripts/genesis.py history` re-derives every
> one of them from this tree.

**Status: published for the testnet. Not yet reproduced by an independent third party.**

| | |
|---|---|
| **Current genesis hash** | `1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98` |
| network | testnet (network magic `radix-testnet-v1`) |
| protocol version | **3** (P0-1b; the protocol version is header field 0) |
| genesis version | `v1` (`params.GENESIS_VERSION`) |
| published | 2026-12-03 (PLAN P0-1b) |
| previous hash | `f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb` — superseded by P0-1b |

Block zero is the network identity every node derives locally; no peer ever hands it to you. That
only works if the hash can be reproduced from published inputs, and if a change to it is **loud**.
D13 (the difficulty time-warp fix, 2026-12-02) bumped `PROTOCOL_VERSION` from 1 to 2. The protocol
version is the first field of the block header, and genesis is built with it, so **every block hash
on every chain changed, genesis included**. That is exactly the situation this document exists for.

Three artefacts, one claim each:

| artefact | claim |
|---|---|
| this document | this is the hash, these are its inputs, and these are the hashes it replaced |
| `python scripts/genesis.py` | the checkout derives that hash deterministically, and says loudly when it no longer matches |
| `python scripts/verify_genesis.py` | the hash follows from the published inputs under a re-implementation written from the specification with the standard library only |

## The current genesis hash

```
genesis block hash  1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98
protocol version    3
header              130 bytes, header hex in the machine-readable record below
anchor              dcea17a26b85f8c61b345e79c415e5b38d4a2765ce98c5e3f7a7341510e4c74e
commitment          b52a646f3bf0536e67274f94d47cc2e26f2426c64407237da0033d07576baf54
```

The **anchor** is the digest over the allocation that the genesis header commits to. The
**commitment** is the off-chain digest that also covers `GENESIS_VERSION`; it is not stored in a
block (the protocol version is in the header; the genesis version is not). Both are reproduced by
both scripts.

## The exact inputs

Every value below is part of the derivation. Changing any one of them changes the genesis hash, and
the record then says so rather than quietly disagreeing.

| input | value | where it enters |
|---|---|---|
| network | `testnet` / magic `radix-testnet-v1` | **not** in the genesis header (see below); a name change alone does not move the hash |
| protocol version | `2` | header field 0, u16 little-endian |
| genesis version | `v1` | burned-key material and the commitment |
| seed | `radix-testnet-genesis-v1` (the shipped default) | burned-key material only; a launch replaces it with `RADIX_GENESIS_SEED` and does **not** publish the replacement |
| genesis time | `1700000000` | header timestamp |
| genesis target | `2^50 = 1125899906842624` | header target |
| allocation | one burned key, `4000` atoms | header anchor |
| burned key index | `0` | burned-key material |
| lattice parameters | `k = 4`, `d = 128`, `q = 4294966337` | burned-key shape and reduction |
| header layout | versioned: `u16le version || u64le height || previous 32 || anchor 32 || u64le nonce || u64le timestamp || u64le target || coinbase || transaction root 32 || state root`; genesis has an empty coinbase and an empty state root, so the header is 130 bytes | block hash |

The full 2048-byte allocation key and the full 130-byte header are in the machine-readable record
below; they are long, and copying them by hand is how a record becomes wrong.

**What the hash commits to, precisely.** The header covers the protocol version, height, the 32 zero
bytes of `previous`, the allocation anchor, nonce, timestamp, target, the empty transaction root and
(empty) state root. It commits to the **allocation**, not to the seed: two different seeds cannot
produce the same allocation except by a SHAKE256 collision, but the header equation is
`hash = SHA256(header)` and the seed is upstream of the anchor. It does **not** commit to the
network name or magic — that is part of transaction signing (`spend.NETWORK_MAGIC`), not the block
header. So "genesis hash" is a network identity only when it is combined with the network magic;
this release pairs the hash above with `radix-testnet-v1`.

## Reproducing it

Four commands, none needs a running node.

```powershell
# 1. canonical: this checkout's own code, then compare with this document (the test suite runs it)
python scripts/genesis.py check
python scripts/genesis.py generate --json     # emits the header bytes + hash it derived

# 2. independent implementation: standard library only, no radix_testnet/radix_core import
python scripts/verify_genesis.py

# 3. the history: recompute every superseded hash, not just the current one
python scripts/genesis.py history
```

`check` and `generate` exit non-zero when the checkout disagrees with this document and print the
published hash as **SUPERSEDED** with the input difference that explains it. `verify_genesis.py`
exits non-zero if any published hash does not follow from the published inputs. `history` recomputes
all five genesis hashes this chain has had and compares each field with the record.

**What the three commands prove, and do not.** `check` proves the node code and this document agree;
`verify_genesis.py` proves the document is internally reproducible from a specification
re-implementation, so a reader does not have to trust `chain.py`; `history` proves the superseded
hashes are real derivations and not placeholders. None of the three proves that a third party has
done it, and none proves the genesis is a sound allocation — `docs/GENESIS.md` is the record on what
the allocation means and why it is burned.

### For a third party, specifically

1. Obtain this repository at a known commit (or, for the check below, only this document and
   `scripts/verify_genesis.py` — the verifier imports nothing from the tree).
2. `python scripts/verify_genesis.py` — this needs only Python's standard library.
3. You should see `verify_genesis: PASS` and the hash
   `f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb`.
4. Report the result publicly with your machine, Python version, commit and date. That report is the
   difference between "published" and "reproduced".

## Machine-readable record

The fenced block is the canonical form of this page: a human reads the prose and the history table,
and the tools read this block. One record, not two that can drift. `scripts/genesis.py check` and
`scripts/verify_genesis.py` both parse it, and `tests/test_genesis_publication.py` fails if the
checkout and this block disagree.

```json
{
  "constants": {
    "burned_key_index": 0,
    "domains": {
      "anchor": "SHA256(b\"radix/genesis/v1\" || canonical_allocation)",
      "burned_key": "SHAKE256(b\"radix/genesis/key/\" || ascii(GENESIS_VERSION) || 0x00 || seed || u32le(index))",
      "canonical_allocation": "sort(encode(key) || u64le(value))",
      "commitment": "SHA256(b\"radix/genesis/v1\" || ascii(GENESIS_VERSION) || 0x00 || canonical_allocation)"
    },
    "genesis_target": 1125899906842624,
    "genesis_time": 1700000000,
    "genesis_value_atoms": 4000,
    "genesis_version": "v1",
    "header_layouts": {
      "pre-version": "u64le height || previous 32 || anchor 32 || u64le nonce || u64le timestamp || u64le target || transaction_root 32 (L-9 header; history only)",
      "versioned": "u16le version || u64le height || previous 32 || anchor 32 || u64le nonce || u64le timestamp || u64le target || coinbase || transaction_root 32 || state_root"
    },
    "matrix_rows": 4,
    "modulus": 4294966337,
    "ring_degree": 128,
    "seed_utf8": "radix-testnet-genesis-v1"
  },
  "current": {
    "allocation": [
      {
        "key": "b1c8d6ef21920856789abd03089dbdfe429856141f4fc7978ff61feaadd2a6208d499693aaf5094ed7249ce2e8c5e6930a4853ef3e14bbb0a0e6b53d3acf7af9b028e64c70cb017f0344883019be5a53853b9a577bedc76651a7735be339b9213627ee54eb3ec29c04c5944bfdac6b7f1eb567795e72c0389201625d347496b9d4c25e1c29ed825db3192b20789d7d7aa6486e30ad09489e8dfa681ea58e7ae99288d60930f5ba52c17db5b8b702855428c5a93194406ac10f4364407a57bc2b1d2784c53b627462ecf5bcebdf0c251afeb73733f3f14ccde6bffc04213c39624d9d41d5bba34a2eac03a9fe16c919fb5c8f97715426c9f8b55aa128299882a07bf1aaaa171a127ca8e94ca0b33de141b8d4ecd928d7a9fe45d0b2c8197d211061a266c83f8b250b7938623c9830dd6d623ba94b0ca2fbd2eb135fca226e4bf09e945070b58694f444f3927bb5670ee45cf5717e3334eb07dda9c913947c2a2a32a1220fe599f4ea6c4f6e575ef9306474ded951c6539e66a0e280bd52d3c82ca4a9e535a5e01f7dbc1e8c0204566383062eceebf432e2aff416b144f7548244ef7cd3a3388d8ebd68c3c1bc3542d384453d40dc5b53916cb1dbac0c789b2bddae658789ade7a949ee5f58eee4534940ad69b063395fe0476d6e06263bd4b0780ddfca1c68fd92e0313c314cf742f192d77b847726dc05d7748af3e64270b61370e49e58690c9d9bbd7c0b8a3a0bac6e642f5d5f3e1abae839a4957c83eb90732deca3f2fa1d1ae0f60f04dabed0f1277dc2c01d4a43a9afe54b7fee2a751f78738ab4cb90479a49d8f194a6a213fc4241fbcca10b73349393df2f74d547c96a2b6fe3bde6cd2370c093bcbbc411924029bb9a42e95b35e6a22d6e84c0a133d649e754e438627757a248ece0f41dc151ffa50fd0a095c9d3f84f59b8ec19c202a0e0dec24096f5987f5ee26e83650d1fa1d0d3adfd24d6fdd0a7afdcc80b23904f69b28f2765d60672c61abff83e91a391223940c498abab78a7eb23fb062d5a9e5686830d82232903ce8c40f08f634e774b70f1a20e28e87e2d6d78a0aced96c89653620f20a6642c25dd1a194badf40d43fda733b156256e20f33eba4f5b22277cdb9f46938fe9f74717db7281ece638c2dc9092538b0cb8071e4179ff41b0db05e6ca99641f797c0bb27db2aa78ae0fea827ec4de41b05a34386164e51110906a9b008ab103829db885e4dc9baed4842bc35b2e162f95543a61765b5c46a5ac1dc77c031e6b3fac8f3b077fdeb90e06ae999a73cb57a1d4d43d2768ff67b72622df7b5d04dfdad6bf5cc9afc529c87b1fef21253e322b046eb0a6866247eec7c8fb8777b9e985e58856881ce145050e59d4739408bf116b8fd7ea7af80955d7b34cc239e4b2035ac3d5f1c52139f7579bd7fbd68c434f20f7d17217d0817d37a3139a9d2d3ff83e4c56d3e119457007b8c667d9b29efaca8ff870a0a88705c51fce11e5facbe89068fe7272ef655e78b70c5847e6e9f9ea5ab68ab13981c2583d2638c02e0df5c8b4cd5523e9bc0153660c1c1077e2d06a57d205623cedb5d53fe5b05603ad77b59e387aa36c181749f49a5e8df8b8b354072a2bf2000b1d18e0a77f9d948a97fad698277baa6712549221f2ea65d3e57fb6b732fd661822089e9a7b61c2f5ca8773b28b43a16326739661c81bf2940c8059acd6200c1ae4fbab68fee5f0203e355f97650b00b1d0dd87be29db9765dc4fa4bb6b681090cdae5384eeb21f3f3da3a4ed2419602a01e31c94fa69e6d8b725e2efa9a0637b0ddc9cd5005e3410c64e49b53702dba3aa40d1777e269e69d88d1789e76b60ec80534ae6e24f39842a922aed3b8e12a7180ddecee97641dca4edea26653293f3aebfcbe49b5a81c95d44198d344149d35908c286555fc82dc41d0e1a227975b2019a2dadd2c651e37c1cf94ee03e1b3e6717faed84ac80b7ceac6502ee64cf5a55b8bde7d831f1145f93c46d8394e609247cbbd2b82d1d5d52c2080f05ded4ad6ab9e7f162a72b7a939c8e82acaeca58b1d1e9ee78dc639be7eebc0b810790d709ad36572b66224e7769fe9ea0fe6c06d747def6b7fb9e8fdf32ce3e667f226d8cd154071053fc1be2eab9626f24aaa11e7be1a16dab8ea5d0ad2125d00301f04f14da51c5ce67df0e313d57651d133a827958f9138cd9744956d84ffbe66ad2fbef31d34fcc2017c7a83f21f93de0859163d3730c49f7ccb7009b57c3e5a1490f065fc5c15be1ce98422c992e83929bdb71ffa11f028379c7b54b3ceea8ce821a4fa3f03310e5fba1b1273824350f8fa21a1679cef9d2e6fae085c7313cf506688e201c081bdbe10d4344bc945be42910ac30455eb1701bcf80ea869748a5b796a33e56b3d49a8afabf651aceda7c92a17fee1953894fac31c811359fac455a664fae5a40a0940f9fec86ff8999e397f12b2b8ee08bd5e7c36e49c5caf8cbfec68b53b8115689033969ba1813969cdf6aac06c7a35cda828f96754ad5e7e8b558e8902ad0f63cef830f27e4fb8971c5ea72a93ad30efcb801a64924b85a90ef6bbb21d1a5677c413365b5ec4a6285e9f3c51f3edbeccf5d26a74be9ca5b4547bd67b086e96fe79a782a67a332a99a765932a610db0627d6cb8dd8af691bb33dbb4dcdb4afc049c118979c1138aa7814eed75b967a364af72e4ff48f7dd6691e1cd28e166bb067911b845aeae37753d1bd7de9bc1c3df8626cc98a7e745f7809762de940de1010fa8e1779d9cfb4677c2e3e325cc4af872d065abd926a609256b887c0a39d9c951bd913aadbace03a2792d7ba38e44c7e0ef5e9124c5285b930718c7445d00f2664156ab5af3b47584ba87a5ec5d375b9d7c9dfc6c21077301008",
        "value": 4000
      }
    ],
    "allocation_source": "shipped-default-seed",
    "anchor": "dcea17a26b85f8c61b345e79c415e5b38d4a2765ce98c5e3f7a7341510e4c74e",
    "commitment": "b52a646f3bf0536e67274f94d47cc2e26f2426c64407237da0033d07576baf54",
    "genesis_hash": "1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98",
    "genesis_version": "v1",
    "header": "030000000000000000000000000000000000000000000000000000000000000000000000000000000000dcea17a26b85f8c61b345e79c415e5b38d4a2765ce98c5e3f7a7341510e4c74e000000000000000000f153650000000000000000000004000a1e2736777f80a62beb2df72b649878481c0ca10194b832b5136befbae54017",
    "header_bytes": 130,
    "header_layout": "versioned",
    "network": "testnet",
    "protocol_version": 3,
    "published": "2026-12-03",
    "published_by": "PLAN P0-1b (value-class filter)",
    "variant": "burned-key-v3"
  },
  "document": "docs/GENESIS-HASH.md",
  "history": [
    {
      "allocation_kind": "burned-key",
      "anchor": "dcea17a26b85f8c61b345e79c415e5b38d4a2765ce98c5e3f7a7341510e4c74e",
      "changed": "protocol version 2 -> 3 (P0-1b, the value-class filter)",
      "evidence": "docs/vectors/consensus-v1.json records this hash; scripts/genesis.py history recomputes it from the current tree",
      "genesis_hash": "f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb",
      "genesis_version": "v1",
      "header": "020000000000000000000000000000000000000000000000000000000000000000000000000000000000dcea17a26b85f8c61b345e79c415e5b38d4a2765ce98c5e3f7a7341510e4c74e000000000000000000f153650000000000000000000004000a1e2736777f80a62beb2df72b649878481c0ca10194b832b5136befbae54017",
      "header_bytes": 130,
      "header_layout": "versioned",
      "protocol_version": 2,
      "reason": "D13 remains the reason this hash existed at all; it is superseded because P0-1b changed the proved matrix and therefore the proof length, which the protocol version inside the header commits to.",
      "superseded_by": "1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98",
      "superseded_on": "2026-12-03",
      "variant": "burned-key-v2"
    },
    {
      "allocation_kind": "burned-key",
      "anchor": "dcea17a26b85f8c61b345e79c415e5b38d4a2765ce98c5e3f7a7341510e4c74e",
      "changed": "protocol version 1 -> 2",
      "evidence": "docs/vectors/consensus-v1.json at commit c1fc175 records this hash; scripts/genesis.py history re-derives it from the current tree by building the same burned allocation at protocol version 1.",
      "genesis_hash": "6945c9d5bb28ca1fbb1cb13b598af1fb8c5342c93c8908d3ccce9e62c669b957",
      "genesis_version": "v1",
      "header": "010000000000000000000000000000000000000000000000000000000000000000000000000000000000dcea17a26b85f8c61b345e79c415e5b38d4a2765ce98c5e3f7a7341510e4c74e000000000000000000f153650000000000000000000004000a1e2736777f80a62beb2df72b649878481c0ca10194b832b5136befbae54017",
      "header_bytes": 130,
      "header_layout": "versioned",
      "protocol_version": 1,
      "reason": "D13 fixed the time-warp in the difficulty rule and bumped PROTOCOL_VERSION from 1 to 2. The protocol version is header field 0 (docs/CONSENSUS-SPEC.md section 5), so every block hash on every chain changed, genesis included. The allocation and the genesis version are unchanged, so the only difference from the current header is the version field. See docs/DECISIONS.md D13 and docs/LWMA-REVIEW.md D1.",
      "superseded_by": "f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb",
      "superseded_on": "2026-12-02",
      "variant": "burned-key-v1"
    },
    {
      "allocation_kind": "seed-wallet",
      "anchor": "8f27e08234b0e8037b373075e65766ce73cec31779358f1e01ac0b1e52dbb05d",
      "changed": "genesis allocation: spendable derived wallet -> burned hash-to-key key",
      "evidence": "docs/vectors/consensus-v1.json at commit b4d083e records this hash; scripts/genesis.py history rebuilds the spendable-wallet allocation and the versioned header from the current tree.",
      "genesis_hash": "609b9a2fa5e6085deb3be898f11cb006c4a953ce3357e2b0ba13daa9ec323a92",
      "genesis_version": "v1",
      "header": "0100000000000000000000000000000000000000000000000000000000000000000000000000000000008f27e08234b0e8037b373075e65766ce73cec31779358f1e01ac0b1e52dbb05d000000000000000000f153650000000000000000000004000a1e2736777f80a62beb2df72b649878481c0ca10194b832b5136befbae54017",
      "header_bytes": 130,
      "header_layout": "versioned",
      "protocol_version": 1,
      "reason": "The L-8 burn (owner decision, 2026-12-01) replaced the spendable allocation derived from genesis_wallet() with a hash-to-key output for which no secret exists. The genesis anchor is a digest over the allocation (docs/CONSENSUS-SPEC.md section 4), so block zero changed. The header layout and the protocol version did not.",
      "superseded_by": "6945c9d5bb28ca1fbb1cb13b598af1fb8c5342c93c8908d3ccce9e62c669b957",
      "superseded_on": "2026-12-01",
      "variant": "seed-wallet-v1"
    },
    {
      "allocation_kind": "seed-wallet",
      "anchor": "8f27e08234b0e8037b373075e65766ce73cec31779358f1e01ac0b1e52dbb05d",
      "changed": "header layout: no version field -> 2-byte protocol version (L-9)",
      "evidence": "docs/vectors/consensus-v1.json at commit 278a1e3 records the full hash; docs/GENESIS.md records the prefix; docs/CONSENSUS-SPEC.md section 15 note B states that the pre-L-9 header began at height.",
      "genesis_hash": "04b947060138f31d464e69da99f75ebec8243a109d5011dcf2d002db5ba4e57d",
      "genesis_version": "v1",
      "header": "000000000000000000000000000000000000000000000000000000000000000000000000000000008f27e08234b0e8037b373075e65766ce73cec31779358f1e01ac0b1e52dbb05d000000000000000000f153650000000000000000000004000a1e2736777f80a62beb2df72b649878481c0ca10194b832b5136befbae54017",
      "header_bytes": 128,
      "header_layout": "pre-version",
      "protocol_version": null,
      "reason": "L-9 added a 2-byte protocol version as header field 0 and genesis was built with version 1. The fixed fields therefore moved by two bytes and every block hash changed. The allocation was still the spendable derived-wallet allocation of that era. docs/GENESIS.md records this hash's prefix 04b947060138f31d... as the then-current derived-seed genesis.",
      "superseded_by": "609b9a2fa5e6085deb3be898f11cb006c4a953ce3357e2b0ba13daa9ec323a92",
      "superseded_on": "2026-12-01",
      "variant": "seed-wallet-preversion"
    },
    {
      "allocation_kind": "bip39-wallet",
      "anchor": "cc933f657f403057e8e406f8a823269d66e0103f0c0d4db47bb234ef88b68e33",
      "changed": "genesis allocation derivation: BIP-39 test-vector mnemonic -> versioned raw seed",
      "evidence": "docs/GENESIS.md records the 34365ea1ba52230b... prefix; scripts/genesis.py history re-derives the full digest from the current tree by rebuilding the BIP-39-test-vector wallet allocation with the pre-version header.",
      "genesis_hash": "34365ea1ba52230bafb4ee56bf2dddb47e6323c5224a30a41f88ac5705905c0e",
      "genesis_version": null,
      "header": "00000000000000000000000000000000000000000000000000000000000000000000000000000000cc933f657f403057e8e406f8a823269d66e0103f0c0d4db47bb234ef88b68e33000000000000000000f153650000000000000000000004000a1e2736777f80a62beb2df72b649878481c0ca10194b832b5136befbae54017",
      "header_bytes": 128,
      "header_layout": "pre-version",
      "protocol_version": null,
      "reason": "L-8's genesis tooling replaced the BIP-39 test-vector mnemonic -- the phrase printed in every BIP-39 tutorial -- with a versioned raw seed, so the allocation keys and the anchor changed. docs/GENESIS.md's format-change table records this hash as 34365ea1ba52230b...; the full digest is recovered by reconstruction rather than copied from a full published value. This entry exists so the oldest network identity is not simply absent.",
      "superseded_by": "04b947060138f31d464e69da99f75ebec8243a109d5011dcf2d002db5ba4e57d",
      "superseded_on": "2026-12-01",
      "variant": "bip39-wallet-preversion"
    }
  ],
  "network": "testnet",
  "network_magic": "radix-testnet-v1",
  "plan": "X-2",
  "published": "2026-12-02",
  "record": "radix-genesis-hash",
  "record_version": 1,
  "third_party_reproduction": {
    "statement": "No independent third party has reproduced this genesis hash. It has been reproduced on the machine that published it, by three separate interpreter processes and by scripts/verify_genesis.py, a standard-library re-implementation from the specification. Those demonstrate determinism and independence from the chain's own genesis function; they do not demonstrate an independent party.",
    "status": "not-performed",
    "what_does_not_count": [
      "the same author running the same code on the same machine, however many processes",
      "a test that compares a function with itself",
      "this document asserting that reproduction has happened"
    ],
    "what_would_count": [
      "an independent person or organisation runs scripts/verify_genesis.py (or writes the derivation from docs/CONSENSUS-SPEC.md) and obtains the same hash on their own machine",
      "ideally a second implementation, written from the specification without reading radix_testnet, reproduces the hash",
      "the result is reported publicly with machine, commit and date, and the launch owner signs the hash announcement through a channel that is not this repository"
    ]
  },
  "updated": "2026-12-02"
}
```

## History of superseded hashes

A hash that changes silently is worse than a hash that is not published. A hash that is deleted when
it changes is nearly as bad, because the old value is then absent exactly when someone is checking
an old chain. Every hash this chain has had is below, with what changed and why. All five are
re-derived from the current tree by `python scripts/genesis.py history`, so the history is evidence
rather than a claim; each was also recorded in a committed artefact at the time, named in the
machine-readable record's `evidence` field.

| genesis hash | protocol v | header | allocation | what changed, and why it moved block zero | superseded |
|---|---|---|---|---|---|
| `f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb` | 2 | 130 B versioned | burned hash-to-key | **current** (D13: `PROTOCOL_VERSION` 1 → 2; version is header field 0) | — |
| `6945c9d5bb28ca1fbb1cb13b598af1fb8c5342c93c8908d3ccce9e62c669b957` | 1 | 130 B versioned | burned hash-to-key | D13: time-warp fix bumped the protocol version; only the version field differs from the current header. See `docs/DECISIONS.md` D13 and `docs/LWMA-REVIEW.md` D1 | 2026-12-02 |
| `609b9a2fa5e6085deb3be898f11cb006c4a953ce3357e2b0ba13daa9ec323a92` | 1 | 130 B versioned | spendable derived wallet | L-8 burn (owner decision 2026-12-01): the allocation became a hash-to-key output with no secret, so the anchor changed. The header layout and protocol version were unchanged | 2026-12-01 |
| `04b947060138f31d464e69da99f75ebec8243a109d5011dcf2d002db5ba4e57d` | — | 128 B pre-version | spendable derived wallet | L-9 added the 2-byte protocol version as header field 0; every block hash moved by two bytes. `docs/GENESIS.md` still records this hash as `04b947060138f31d…` | 2026-12-01 |
| `34365ea1ba52230bafb4ee56bf2dddb47e6323c5224a30a41f88ac5705905c0e` | — | 128 B pre-version | BIP-39 test-vector wallet | L-8 genesis tooling replaced the BIP-39 test-vector mnemonic (the phrase in every tutorial) with a versioned raw seed, so the allocation keys and the anchor changed. `docs/GENESIS.md` records the `34365ea1ba52230b…` prefix; the full digest is recovered by reconstruction | 2026-12-01 |

The pre-version header is the L-9 layout: no version field, so the fixed fields start at `height` and
the genesis header is 128 bytes (`docs/CONSENSUS-SPEC.md` section 15 note B). It is retained in the
record **only** for the history; no current node accepts a block in that layout.

Two consequences worth stating plainly:

* D13 changed **every** block hash, not only genesis. Any pre-D13 `chain.json` is a different chain
  identity and is refused at load by name (`radix_testnet/store.py`, `docs/CONSENSUS-SPEC.md`
  section 15).
* `docs/RUNBOOKS.md` still carried the pre-D13 hash in several "observed output" sections when this
  document was written; they are corrected in that document. `audit/AUDIT-3-OPERATIONAL.md` records
  an observation of the pre-D13 hash `6945c9d5bb28ca1f…`; it is left as a historical audit artefact
  and is evidence that the old hash was used, not that the current one has been reproduced.

## Independent verification: what has actually happened

This section is deliberately about the difference between *reproducible* and *reproduced*.

**What has happened.** On the machine that produced this record: three separate Python interpreter
processes derive the same genesis
(`tests/test_testnet_genesis_tooling.py`), `scripts/genesis.py` derives it through the node's own
code and compares it with the record, and `scripts/verify_genesis.py` derives it from the
specification with the standard library only and compares that. Those show determinism, and they
show the record is not circular around `chain.py`. They are **not** an independent party: same
author, same machine, same repository.

**What has not happened.** No third party has reproduced this hash. No independent implementation
has been written from `docs/CONSENSUS-SPEC.md` alone and reported the hash. No external party has
confirmed that the published inputs produce the published digest. That is the honest status, and it
is machine-readable in the record's `third_party_reproduction` object so it cannot be quietly
upgraded to "verified" by prose.

**What would count.**

1. An independent person or organisation runs `scripts/verify_genesis.py` (or writes the derivation
   themselves from `docs/CONSENSUS-SPEC.md`) and obtains the same hash on their own hardware.
2. Their report is public: machine, Python version, commit, date, and the hash they got.
3. Ideally, the launch owner signs the hash announcement and publishes it through a channel that is
   not this repository, so the value cannot be changed retroactively without the change being
   visible. A git commit is a weak publication channel for a value whose whole purpose is to be
   immutable.

**What does not count.** Three subprocesses on one machine; a test that compares a function with
itself; this document saying "verified". `docs/GENESIS.md` used to describe the three-process test as
"three independent parties"; that phrasing was wrong and has been corrected there to point here.

## Operator startup check — the LOCAL case

A peer handshake already refuses a peer on a different genesis
(`radix_testnet/node.py::Node.sync_from` — `"that peer is on a different chain: its genesis does not
match ours"`), and checkpoint replay refuses a snapshot whose allocation does not hash to its
recorded genesis (`radix_testnet/checkpoint.py`). What was missing is the case with **no peer
involved**: a node that starts from local state, or derives a fresh genesis, has nothing to compare
its block zero against. It will mine, gossip and report healthy on the wrong network until it meets
somebody.

### Runnable today (no node change)

```powershell
# before starting a node, or while it is stopped:
python scripts/genesis.py preflight --data-dir <data-dir>
# with an explicit expectation instead of the published current hash:
python scripts/genesis.py preflight --data-dir <data-dir> --expect f48109e4…17eb
```

It loads the data directory (or derives the genesis a fresh directory would get), recomputes block
zero, and exits non-zero with the two hashes if they differ. It is a pre-flight check, not a
refusal inside the node process.

### The node refuses at startup (APPLIED)

This was recorded as a patch when X-2's write scope excluded `radix_testnet/`; the lead applied it after
the reviewing agent finished, and the tests below pin it. It is two
hunks. Line numbers are as of commit `b5b0ed4`; the anchors are the surrounding code.

**Hunk 1** — beside the other `RADIX_*` constants near the top of `radix_testnet/node.py` (the
`CHECKPOINT_*_ENV` pair is a good neighbour):

```python
#: PLAN X-2: the genesis block hash this node must find at block zero. When set, a node whose
#: chain is anchored to a different genesis refuses to start: running on another network is worse
#: than not starting, because the node would mine and gossip a chain nobody expects. The published
#: testnet value is in `docs/GENESIS-HASH.md`.
EXPECTED_GENESIS_ENV = "RADIX_EXPECTED_GENESIS_HASH"
```

**Hunk 2** — in `Node.__init__`, immediately after the block that creates genesis (currently
`self.chain.genesis(P.genesis_allocations(self.parameters))`) and before
`self.faucet.scan(self.chain)`. This point is deliberate: the check runs after a loaded chain or a
fresh genesis exists, and **before** `_persist()` can write any CHAIN state.

**What "untouched" means, corrected by the X-4 abort drill:** a refused start does NOT leave the data
directory empty. The node has already created `node.key`, `wallet.keystore`, `wallet-nonces.sqlite3`
and `node.log` by then, and with a wrong seed the wallet phrase is derived from that seed. So the
guarantee is "no persisted CHAIN", not "an empty directory" -- and the recovery procedure reseats a
whole new data directory rather than assuming the old one is virgin. `tests/test_genesis_publication.py`
asserts the correct claim.

```python
        # PLAN X-2 (LOCAL genesis identity). `sync_from` refuses a PEER whose genesis differs; this
        # is the same rule for the chain this node loaded or just derived, with no peer involved. A
        # node on the wrong network otherwise has no way to notice until it meets a peer -- by which
        # time it may have mined and told its operator it is healthy.
        configured = os.environ.get(EXPECTED_GENESIS_ENV)
        expected = (configured or "").strip().lower()
        genesis = self.chain.blocks[0].block_hash().hex()
        if configured is not None and not expected:
            raise StateError(
                f"{EXPECTED_GENESIS_ENV} is set but empty; it must be the 64-character hex "
                "genesis hash this node expects, or be unset. An empty value is a configuration "
                "error, not 'no check'."
            )
        if expected:
            if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
                raise StateError(
                    f"{EXPECTED_GENESIS_ENV} must be a 64-character hex genesis hash; "
                    f"got {expected!r}"
                )
            if expected != genesis:
                raise StateError(
                    f"genesis hash {genesis} does not match {EXPECTED_GENESIS_ENV}={expected}: "
                    "this chain is anchored to a different genesis (a different seed, genesis "
                    "version, protocol version or allocation), so this node would run on a "
                    "different network. Refusing to start. Compare against docs/GENESIS-HASH.md; "
                    "unset the variable only if you intend to run that other chain."
                )
        self.log.event("genesis.identity", genesis=genesis, expected=expected or None)
```

What the patch gives an operator:

* a wrong `RADIX_GENESIS_SEED`, a different `GENESIS_VERSION` or a pre-D13 chain file becomes a
  **startup refusal with both hashes in the message**, not a node that looks healthy on a different
  network;
* the genesis hash and the expected value are in `node.log` on every start, so an operator can see
  which network a healthy node is on without querying it;
* an unset expectation preserves today's behaviour — but a **set-but-empty** value and a
  **malformed non-empty** value are both refused rather than read as "no check", because a guard
  defeated by a trailing newline or an empty environment variable is not a guard.

`tests/test_genesis_publication.py` pins the guard logic (`require_expected_genesis` and
`scripts/genesis.py preflight`) that the patch copies in. It cannot test the patch itself while the
patch is unapplied; the test for that is: apply the patch, then start a node with
`RADIX_EXPECTED_GENESIS_HASH` set to the wrong hash and assert it exits non-zero with the message.

**One related gap, found while writing this.** `store._load_chain_database` validates the recorded
`tip_hash` against the last block row but does **not** validate the recorded `genesis_hash` against
block zero's recomputed hash. A self-consistent state database from another network would load, and
only a peer handshake (or the patch above) would catch it. The load-time check would be one line
next to the tip check; it is recorded here rather than added because `radix_testnet/store.py` is out
of this item's write scope.

## What to do when the genesis changes

A genesis change is never an edit to a published hash; it is a new version plus a superseded entry.

1. Run `python scripts/genesis.py check`. It prints the derived hash, the published hash, marks the
   published one **SUPERSEDED**, and names the input difference (protocol version, allocation,
   genesis version, seed). The test suite runs the same comparison, so an unpublished change is a red
build rather than a release note.
2. Decide whether the change is intended. If it is not, fix the checkout or the environment — do not
   publish the new hash.
3. If it is intended: add a superseded entry to the record's `history` (variant, full hash, header,
   anchor, `superseded_by`, date, and a reason a reader can follow) and update `current`. The entry
   must be recomputable by `python scripts/genesis.py history`; a history entry that cannot be
   recomputed is not a record.
4. Re-run `python scripts/genesis.py check`, `python scripts/verify_genesis.py`,
   `python scripts/genesis.py history`, and `tests/test_genesis_publication.py`.
5. Announce the new hash. A changed network identity is an incident for anyone running the old one:
   their node will refuse peers, and that refusal is correct.

## Where the pieces live

| path | what it is |
|---|---|
| `docs/GENESIS-HASH.md` | this publication: the record, the inputs, the history, the honest status |
| `scripts/genesis.py` | deterministic generation, publication check, history recomputation, local preflight |
| `scripts/verify_genesis.py` | independent specification re-implementation, standard library only |
| `tests/test_genesis_publication.py` | determinism, record currency, history reproduction, supersession reporting, operator refusal, verifier tamper detection |
| `docs/GENESIS.md` | what the allocation *is* — derivation, burned key, why it is unspendable |

Related but historical: `docs/CONSENSUS-SPEC.md` section 4 (normative derivation), section 5 (header
layout), section 6 (block hash); `docs/vectors/consensus-v1.json` `genesis` (the executable vector,
which the cross-check test also compares against).
