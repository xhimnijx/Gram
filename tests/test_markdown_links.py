"""Documentation links must resolve.

This is a small guard with a specific history: four root documents were moved into `docs/` during a cleanup, and
every relative link in them had to be rewritten. A repository whose front page promises a document that is not there
is the same species of problem as a doc that describes a proof system the project does not use -- it is a claim the
tree does not support.

Runs the same checker the CI job runs, so there is one implementation of the rule.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def test_every_relative_markdown_link_resolves():
    result = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "check_markdown_links.py")],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (
        "broken markdown links:\n" + result.stdout + result.stderr
    )
