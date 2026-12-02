"""Make the archived `stealth_leaking` module importable for its own tests.

The archive deliberately sits outside every installed package, so nothing puts
`archive/stealth-leaking-meta-address/` on `sys.path` for us. This conftest is loaded
by pytest when it is pointed at this directory and does it explicitly. It is the same
mechanism as `archive/tag-withdrawn/conftest.py` and `archive/classical-lsag/conftest.py`.
"""

import sys
from pathlib import Path

ARCHIVE_ROOT = Path(__file__).resolve().parent
if str(ARCHIVE_ROOT) not in sys.path:
    sys.path.insert(0, str(ARCHIVE_ROOT))
