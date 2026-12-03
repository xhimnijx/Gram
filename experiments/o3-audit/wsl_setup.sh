#!/usr/bin/env bash
# Install the repository's pinned runtime/test versions into a WSL Python user site.
# Only used by scripts/o3-linux-audit.sh when the distro's cryptography is older than the
# project's pin (the Linux check needs a Python that can import radix_core).
set -euo pipefail
python3 -m pip install --user --quiet --break-system-packages \
  "cryptography==50.0.2" "segno==1.6.6" "pytest==9.1.1" "pytest-xdist==3.8.0"
python3 - <<'PY'
import cryptography, pytest, sys
print("installed:", "cryptography", cryptography.__version__, "pytest", pytest.__version__,
      "python", sys.version.split()[0])
PY
