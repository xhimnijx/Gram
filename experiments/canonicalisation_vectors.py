"""Generate `docs/vectors/canonicalisation-v1.json`: the canonical-encoding rule, pinned by examples.

The C-15 review found that the committed consensus vectors cannot detect a wrong canonicaliser: every one of their
payloads has keys already in sorted order and ASCII-only strings, so a checker without `sort_keys` still agrees with
the whole file (reproduced: a copy with the sort removed reports 15/15).

These vectors are the ones that bite:

* keys written in an order that is **not** sorted;
* non-ASCII text, which Python's `json.dumps` escapes as `\\uXXXX` and JavaScript's `JSON.stringify` does not;
* an astral character, which Python escapes as a surrogate pair;
* control characters and nested objects;
* negative and zero integers.

The expected `canonical` and `id` are produced by **Python's own encoder** (`radix_testnet.chain.canonical_payload`),
which is the definition the project's transaction id is specified against. A third implementation must match it byte
for byte; the vectors are what makes "it agrees" mean something for inputs the normal traffic does not exercise.

Run from the repository root: `python experiments/canonicalisation_vectors.py`.
"""

from __future__ import annotations

import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from radix_testnet.chain import canonical_payload, transaction_id  # noqa: E402


CASES: list[tuple[str, dict]] = [
    (
        "unsorted_keys",
        # Written fee-first; canonical order must be anchor, fee, outputs. Built with explicit insertion order.
        {"fee": 7, "anchor": "11" * 32, "outputs": [{"value": 5, "key": "22" * 32}]},
    ),
    (
        "nested_unsorted",
        {"z": {"b": 2, "a": 1}, "a": [{"y": 1, "x": 2}]},
    ),
    (
        "non_ascii_latin",
        {"memo": "café", "fee": 1},
    ),
    (
        "non_ascii_greek",
        {"memo": "λόγος", "fee": 0},
    ),
    (
        "astral_emoji",
        {"memo": "pay me 😀", "fee": 3},
    ),
    (
        "control_characters",
        {"memo": "line\nbreak\ttab\u0001bell", "fee": 1},
    ),
    (
        "negative_and_zero",
        {"fee": 0, "delta": -42, "values": [0, -1, 1]},
    ),
    (
        "booleans_and_null",
        {"ok": True, "gone": False, "nothing": None},
    ),
    (
        "unicode_key",
        {"kéy": 1, "fee": 2},
    ),
]


def main() -> int:
    entries = []
    for name, payload in CASES:
        canonical = canonical_payload(payload)
        entries.append(
            {
                "name": name,
                "payload": payload,
                "canonical": canonical.decode("utf-8"),
                "canonical_bytes": len(canonical),
                "id": transaction_id(payload).hex(),
            }
        )
    document = {
        "generated_by": "experiments/canonicalisation_vectors.py",
        "definition": (
            "canonical_json(value) = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)"
        ),
        "entries": entries,
    }
    path = REPO / "docs" / "vectors" / "canonicalisation-v1.json"
    path.write_text(json.dumps(document, indent=1, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {path} ({len(entries)} vectors)")
    for entry in entries:
        print(f"  {entry['name']}: {entry['canonical'][:70]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
