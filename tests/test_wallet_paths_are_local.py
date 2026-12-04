"""The wallet paths are local and browser-independent: pin the property so it cannot regress silently.

The objective's first phase: *"make every wallet path local-only and browser-independent where possible."* The wallet
lives in the node and the signer service, the CLI drives it over loopback, and the desktop wallet is a Tk program that
talks to the same seam -- nothing needs a browser, and the node's HTML GUI is optional. That is an architectural claim,
so it gets a test rather than a sentence: if a future wallet path starts a web server or drives a browser, this fails
and the claim stops being true.
"""

from __future__ import annotations

import ast
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent

WALLET_MODULES = [
    REPO / "radix_testnet" / "wallet.py",
    REPO / "radix_testnet" / "cli.py",
    REPO / "radix_testnet" / "stealth.py",
    REPO / "radix_core" / "wallet_keystore.py",
    *sorted((REPO / "radix_desktop").glob("*.py")),
]

#: A wallet path may not pull in a browser driver or stand up an HTTP server. The node's HTML GUI lives in
#: `radix_testnet/node.py` and is opt-in; it is not on any wallet path.
FORBIDDEN = {"webbrowser", "selenium", "playwright", "pyppeteer", "http.server", "http.server.SimpleHTTPRequestHandler"}


def imported_modules(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def test_no_wallet_path_imports_a_browser_or_starts_a_web_server():
    problems: list[str] = []
    for path in WALLET_MODULES:
        assert path.exists(), f"wallet module moved: {path}"
        for module in imported_modules(path):
            if module in FORBIDDEN or module.split(".")[0] in {"webbrowser", "selenium", "playwright", "pyppeteer"}:
                problems.append(f"{path.name}: imports {module}")
    assert not problems, "a wallet path gained a browser/web-server dependency: " + "; ".join(problems)


def test_the_desktop_wallet_is_a_local_program():
    """The desktop app's entry point is a Tk program over the same local seam, not a browser wrapper."""
    source = (REPO / "radix_desktop" / "wallet_app.py").read_text(encoding="utf-8")
    lowered = source.lower()
    for word in ("browser", "webbrowser", "chromium", "webview"):
        assert word not in lowered, (
            f"the desktop wallet mentions {word!r}; the wallet path must stay browser-independent "
            "(the node's HTML GUI is optional and separate)"
        )
