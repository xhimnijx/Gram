# Desktop applications: wallet, node and miner

Three programs for Windows, macOS and Linux. Each is a window you open, each has its own data directory, and **none
of them starts, finds or talks to another**. They share the engine in this repository — the node, the miner and the
wallet are launched as child processes — but the applications are separate products rather than three tabs of one
application. That is a deliberate decision, explained below.

These are **prototype applications**: unsigned, unnotarised, and they move a testnet token. Nothing here is an
installer, an auto-updater or an exchange listing. See `STATUS.md` for what the network itself is and is not.

---

## Run them from a checkout

The applications need this repository (they run its engine) and Tk, which ships with the python.org and Windows
installers:

```bash
python -m pip install -e .
python -m radix_desktop node      # the node panel
python -m radix_desktop wallet    # the wallet panel
python -m radix_desktop miner     # the miner panel
python -m radix_desktop --selftest
```

If Tk is missing, the application tells you how to install it rather than failing with a traceback. On Debian and
Ubuntu that is `sudo apt-get install python3-tk`.

## Build the installable binaries

```bash
python scripts/build_desktop.py --all
```

That builds the Rust prover and verifier, then produces `dist/gram-wallet`, `dist/gram-node`, `dist/gram-miner`
(`.exe` on Windows), runs each one's `--selftest`, and refuses to finish if a binary cannot start. CI does the same on
all three platforms: `.github/workflows/desktop.yml`, artifacts named `gram-desktop-<OS>`.

## What CI produces

Each platform gets the form its users expect, built with tools already on the runner -- no packaging vendor and no
paid account:

| platform | artifact | what it is |
|---|---|---|
| Windows | `gram-desktop-Windows.zip` | the three `.exe` files and a README |
| macOS | `gram-desktop-macOS.dmg` (and `.tar.gz`) | a disk image to double-click, and a portable tarball |
| Linux | `gram-desktop-Linux.deb` (and `.tar.gz`) | an installable package putting the three programs in `/usr/local/bin`, and a portable tarball |

Every artifact carries a `README.txt` that says, in as many words, that the build is unsigned, that there is no
auto-update, and that the token is a testnet token with no value. An unsigned prototype is honest; an unsigned
prototype that looks official is not.

Installing the deb puts `gram-wallet`, `gram-node` and `gram-miner` on the PATH; each creates its own data directory
the first time it runs. Uninstalling removes the programs and leaves the data (and says so).

The binaries are **not attached to a release on purpose**. This project's release gate is closed until the
cryptography has been audited (`docs/BLOCKED.md`, `docs/FORK-POLICY.md`); shipping a signed-looking installer for an
unaudited consensus system would be the most misleading thing this repository could do. The artifacts are for testing
and demonstration.

## What each application actually does

| application | runs | can | cannot (yet) |
|---|---|---|---|
| **node** | the node engine on `127.0.0.1:8642`, P2P on `127.0.0.1:8643` | start and stop the node, show its log, open its data directory | no peer configuration UI, no wallet, no mining |
| **miner** | the mining engine against **its own chain** | mine continuously, show the log and the blocks it produces | does not attach to the node application; see below |
| **wallet** | one-shot `status` and `accounts` reads | show the accounts and balances in its data directory | no sending: in this build the **node is the signer** (see below) |

The wallet window is read-only, and the reason is architectural rather than unfinished: **the node signs.**
`gram send` posts to a node's `/api/send`, and the node signs from the wallet it holds, so a standalone window has
nothing to sign with and a "Send" button in it would submit a request that spends someone else's wallet.

The designed way to separate them is the **`gram signer` service** (PLAN W-4): it holds the wallet and signs for other
processes over a loopback descriptor, and a node delegates to it with `--signer` after checking the fingerprints match.
That link is written by the operator on purpose, which is the opposite of the implicit coupling this design avoids.
Until the wallet application grows that role, it reads accounts and says plainly why it cannot spend.

## Why the applications are not interconnected

"Just don't interconnect them" is the design, and it is also the right one:

* a **wallet** that silently starts a node is a wallet whose network behaviour the user cannot see;
* a **miner** that attaches to whichever node is running is a miner whose chain the user did not choose;
* a **node** that opens a wallet window is a node whose signing surface grew a GUI.

So: the miner mines the chain in its own data directory. That is useful — you can watch the consensus loop run at
full speed on your machine — and it is **not** a way to earn anything on anyone else's chain. Wiring a miner to a node
would be a deliberate feature with its own review, not an accident of packaging.

## Where the data lives

One directory per application, following each platform's convention (`radix_desktop/paths.py`):

| platform | root |
|---|---|
| Windows | `%APPDATA%\Gram\<app>` |
| macOS | `~/Library/Application Support/Gram/<app>` |
| Linux | `$XDG_DATA_HOME/gram/<app>` (or `~/.local/share/gram/<app>`) |

`<app>` is `wallet`, `node` or `miner`. The engine's output is kept in `<app>/engine.log` so a crash is still readable
after the window is gone. The **Open folder** button in each window reveals it.

Each application passing its own `--data-dir` also means a window never writes into the directory a command-line user
is using. The cost is that a wallet and a node do not share a keystore; the benefit is that they cannot corrupt one
another.

## The passphrase

The wallet needs a passphrase and the node may ask for one. The window asks for it once, before starting the engine,
and writes it to the child process **over a pipe** — it is not put on a command line, not written to disk, and not
retained by the window. `getpass` reads it from stdin when it has no terminal, which is exactly this situation.

## Platform notes

* **Unsigned everywhere.** macOS will refuse the first launch until *System Settings → Privacy & Security → Open
  Anyway*; Windows SmartScreen will warn. Signing needs paid developer accounts and belongs with the release gate, not
  before it.
* **Linux needs Tk** (`python3-tk`) and, for a headless machine, an X/Wayland display; the CI build uses
  `--system-site-packages` to pick up the distribution's Tk.
* **macOS builds are per-architecture.** CI builds for the runner's architecture; a universal binary needs
  `--target-arch universal2` and both Rust targets.
* **No auto-update.** An updater in an unaudited network client is a supply chain, and this does not have one yet.

## Tests

`tests/test_desktop_apps.py` covers the parts that do not need a display: the three platform path rules, the engine
command for each application, that no application imports another, that nothing uses a shell, and that `--selftest`
passes. CI runs it on all three platforms and then builds and self-tests the real binaries, so the packaging is
tested where it is built.
