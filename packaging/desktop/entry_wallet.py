"""Entry point for the packaged wallet application.

A packaged build gets its own stub per application because the window to open is decided by which binary was started,
not by an argument. Arguments are passed through: `gram-wallet --selftest` must run the selftest, not open a window
and wait for a user who is not there.
"""

from __future__ import annotations

import sys

from radix_desktop.__main__ import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["wallet"]))
