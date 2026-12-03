"""Index the new review record and record the C-5 review outcome in PLAN."""

from __future__ import annotations

import pathlib

# ---- docs/README index ------------------------------------------------------------------------------
r = pathlib.Path("docs/README.md")
text = r.read_text(encoding="utf-8")
if "C-SECTION-REVIEW-2026-12-03.md" not in text:
    anchor = "| [`C15-THIRD-IMPLEMENTATION.md`](C15-THIRD-IMPLEMENTATION.md)"
    index = text.find(anchor)
    if index < 0:
        raise SystemExit("REFUSING: index anchor not found")
    end = text.find("\n", index) + 1
    row = (
        "| [`C-SECTION-REVIEW-2026-12-03.md`](C-SECTION-REVIEW-2026-12-03.md) | An adversarial pass over the "
        "C-section: three reviewers' findings, what was reproduced, fixed, and left open |\n"
    )
    text = text[:end] + row + text[end:]
    r.write_text(text, encoding="utf-8", newline="\n")
    print("docs/README: review record indexed")
else:
    print("index already has the record")

# ---- PLAN C-5 ----------------------------------------------------------------------------------------
p = pathlib.Path("PLAN.md")
lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
NOTE = (
    " **2026-12-03 (adversarial pass):** an independent reviewer refuted two claims in `docs/SOUNDNESS-PROOFS.md`,"
    " both reproduced and fixed: S1 had stated un-relaxed knowledge (`A\u00b7s = pk`) where the extraction gives"
    " `A_ext\u00b7s* = c*\u00b7E_\u03b9` (plus SMILE's M-SIS branch); and L3's tag-uniqueness ignored that the tag is"
    " determined only where `c*` is a unit, quoted the commitment instance (B0, 2^153.9) for key-opening uniqueness"
    " instead of the `A` instance (2^158.0), and cited a 2^-181 error term where the project's own slot accounting gives"
    " \u22482^-123 for a non-unit `c*` (now open item 9 in \u00a78). Ten further documentation findings were fixed, and"
    " the Rust boundary was found accepting non-constant class components -- closed in `rust_backend.py` with 7 tests."
    " Full record: `docs/C-SECTION-REVIEW-2026-12-03.md`. **C-5 stays open**: its done-when is an external"
    " cryptographer's review, and nothing in this pass substitutes for that."
)
for index, line in enumerate(lines):
    if line.startswith("- [ ] **C-5**"):
        if "adversarial pass" in line:
            print("PLAN C-5 already annotated")
            break
        lines[index] = line.rstrip("\n") + NOTE + "\n"
        p.write_text("".join(lines), encoding="utf-8", newline="\n")
        print("PLAN C-5: adversarial pass recorded")
        break
else:
    raise SystemExit("REFUSING: C-5 item not found")
