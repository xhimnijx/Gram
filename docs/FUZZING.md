# Fuzzing coverage (PLAN.md T-3)

**Status:** all four surfaces T-3 names have a committed corpus and a deterministic
fuzz target that runs in CI. No coverage-guided engine is used: `atheris` is a
libFuzzer target and does not install on Windows, and the item asks for a fixed budget
per build, not a wall-clock run. Every case count is a constant and every generator is
seeded, so a failure reproduces from the seed alone.

The done-when is *"a corpus and a fuzz target run in CI"*. A target is only a corpus if
the hostile input was committed and known to be hostile when it was committed; a corpus
generated at test time is a seed. Each directory below is checked in with a
`manifest.json` that pins the bytes and the expected outcome, and each test fails if the
files drift, disappear or grow an unlisted sibling.

## The four surfaces

| T-3 surface | Decoder under test | Committed corpus | CI target | Fixed budget |
|---|---|---|---|---|
| Wire decoder | `radix_core.wire.parse_statement_v1` (including the nested `parse_output_v1`) | `tests/corpus/wire_decoder/` — 22 files, 78,403 bytes, `manifest.json` | `tests/test_adversarial_parsing.py` (9 tests) | 2,530 generated cases (`1,000` random + `130` single-byte + `1,400` mutations) + 22 corpus entries + length/argument contract cases |
| Proof decoder | `radix_testnet.codec.decode_proof`, `setmembership.decode_bounded`, `ring.decode`, `sigma.OpeningProof.decode`, `aggregation.AggregationProof.decode` | `tests/corpus/proof_decoder/` — 8 files, `manifest.json` | `tests/test_proof_fuzz.py` (8 tests, PLAN C-11) | 2,962 generated cases |
| RPC | HTTP request parser and route dispatch in `radix_testnet.node` (`/rpc/v1` and the legacy `/api`) | `tests/corpus/io_fuzz/rpc/` — 16 files, `manifest.json` | `tests/test_io_fuzz.py` (20 tests) | 1,820 generated cases (`220` body mutations + `900` query strings + `700` cursors) + 16 corpus/table probes |
| p2p parser | `radix_testnet.p2p` frame, handshake and encrypted-session parsers | `tests/corpus/io_fuzz/p2p/` — 14 files, `manifest.json` | `tests/test_io_fuzz.py` (same module, same job) | 2,440 generated cases (`1,200` frame mutations + `400` random frames + `320` handshakes + `200` client replies + `320` session receives) + 14 corpus probes |

CI runs these in `.github/workflows/ci.yml`, job `python`, on Python 3.11, 3.12 and
3.13 with `python -m pytest -q -m "not slow"`. None of the four modules carries the
`slow` marker, so a push runs all of them; the corpora are committed, so the targets do
not depend on a generated file surviving between jobs.

## Corpus convention

One convention across all three directories:

* `tests/corpus/<surface>/` holds the files plus a `manifest.json` beside them. Single
  surfaces (`wire_decoder`, `proof_decoder`) list `entries` flat; the multi-surface
  `io_fuzz` corpus groups entries under `p2p`/`rpc` and says which of several consumers
  (`surface`, `limit`) a file is used by.
* Every entry names `file`, `bytes`, the expected outcome (`accept`/`reject`, a status
  for RPC, a `uses` list for p2p), a human `note` saying why the input is interesting,
  and where useful the documented `reason` fragment so a refusal for the wrong reason is
  caught too.
* The corresponding test asserts that the file set on disk is exactly the manifest set
  (a deleted entry and an unlisted straggler both fail), that each size matches, that
  every derived entry equals its documented derivation (so bytes cannot drift), and that
  the corpus stays small enough to review by eye (at most 32 entries and 128 KiB in
  `io_fuzz`, 32 entries and 128 KiB in `wire_decoder`).
* A defect entry (`expect: defect`, or RPC `expect: drop`) means the test asserts the
  *current wrong* answer in a named test and carries flip instructions. There are none
  left: all six defects these targets found are fixed and their pins were flipped to the
  documented behaviour.
* `tests/corpus/wire_decoder/` additionally pins the two ends of the format: a canonical
  statement (`valid_statement.bin`) and the largest encodable one
  (`maximum_statement.bin`, exactly `MAX_STATEMENT_BYTES` = 32,385 bytes). A decoder that
  refused the format's own maximum, or accepted a non-canonical encoding of the seed,
  fails the replay.

## Defects these targets found (all fixed)

All six were one class: hostile peer/client input escaping the documented contract
(PLAN.md T-3's evidence paragraph). Each is still pinned by a named test, and reverting a
fix fails that test and the corpus entry.

1. `p2p.read_frame`: deeply nested JSON raised `RecursionError` into callers that catch
   only `(p2p.PeerError, OSError)`. Fixed in `p2p._parse_json_body`
   (`PeerViolation`); pinned by
   `tests/test_io_fuzz.py::test_p2p_hostile_frames_never_escape_the_error_contract`.
2. `p2p.read_frame`: an integer literal over CPython's 4,300-digit limit raised a plain
   `ValueError` the same way. Fixed in the same parser; same pin.
3. RPC body parser: invalid UTF-8, a >4,300-digit integer and deep nesting escaped the
   `JSONDecodeError`-only catch, so the client got **no HTTP status at all**
   (67 of 220 mutated bodies). Fixed in `rpc_read_json_body`; pinned by
   `test_rpc_hostile_bodies_and_giant_limits_get_the_documented_400`.
4. `limit` with more than 4,300 digits passed `isdigit()` then raised in `int()`, dropping
   the GET. Fixed by bounding the length before conversion in `rpc_page_params`; same pin.
5. `/rpc/v1/send` and `/api/send`: a JSON array/object where an integer belongs raised
   `TypeError` outside the typed catch, answered `500` instead of `400 rejected`. Fixed
   by adding `TypeError` to the typed refusal; pinned by
   `test_rpc_client_typed_fields_get_the_documented_400`.
6. Legacy `/api`: a >4,300-digit explorer number answered `500` instead of `400` (fixed
   by the length bound), and QR text too large to encode answered `500` instead of `400`
   (fixed by catching the encoder's `ValueError` in the `/api/qr` and `/api/qr.png`
   routes); both pinned by the same test.

The wire-decoder target found no defect worth pinning: its committed 2,530-case budget produced
only `ValueError` or a canonical round-trip. That is a statement about those shapes, not proof of
absence.

## Honest limits

* These are seeded mutators over reviewed corpora, not coverage-guided fuzzers. They
  prove the refusal contract for the shapes encoded; they do not explore new states.
* The deep-nesting outcome is platform-dependent (the same bytes raise on Windows and
  parse on Linux, because the C JSON decoder's depth handling differs). The manifest
  accepts either outcome and the named test asserts the platform-independent part:
  nothing escapes as a non-`PeerError`.
* RPC statuses that need time or a second node deliberately stay in their own suites:
  `408` (body never arrives) in `tests/test_testnet_rpc_hardening.py`, `429` (rate
  limits) in `tests/test_testnet_rpc_limits.py`, `503` (auth unconfigured) in
  `tests/test_testnet_rpc_auth.py`. Duplicating them here would buy seconds or a second
  node, not coverage.
* No surface in this list needs a live external socket to be corpus-testable. The RPC
  target drives an in-process loopback server; the p2p target uses an in-memory socket
  for the parser and a real in-process listener for the end-to-end containment test; the
  encrypted-session cases use a known session key so a crafted frame can reach
  `Session.receive`. A corpus that needed a live third-party node would be flaky, not
  hostile-input coverage.
* `tests/corpus/**/*.bin` is skipped by `tests/test_no_bom.py`'s `BINARY_SUFFIXES`. The
  committed payloads either contain NUL bytes (git's `text=auto` classifies them binary)
  or contain no line endings, so a checkout cannot rewrite them; `manifest.json` is
  covered by the `*.json text eol=lf` rule and checked for a BOM once committed. A new
  corpus file that is pure ASCII *and* contains an LF would need an explicit
  `.gitattributes` binary rule.

## Adding to a corpus

1. Add the file under the surface directory and an entry to its `manifest.json`
   (`file`, `bytes`, `expect`, `note`, and `reason` where the message is stable).
2. If it is derived, add the derivation assertion in the module's corpus test so the
   bytes cannot drift from their generator.
3. If it pins a defect, add it as `defect`/`drop` **and** a named test that asserts the
   current wrong answer, with the flip instructions in that test's docstring. Never delete
   an entry to make a change pass.
