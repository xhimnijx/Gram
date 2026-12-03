"""Feed the wallet window's passphrase to its one-shot engine commands.

`refresh()` ran `status` and `accounts` with `subprocess.run(...)` and no stdin. On a wallet that does not exist yet,
`accounts` asks for a passphrase; with no stdin to read it gets EOF and the window shows a failure that looks like a
corrupt wallet. The window already knows how to ask for a passphrase, so it now answers the same way the long-running
engines are answered: over the pipe, twice (unlock, or create-and-confirm).
"""

from __future__ import annotations

import pathlib

p = pathlib.Path("radix_desktop/wallet_app.py")
t = p.read_text(encoding="utf-8")

OLD = '''    def refresh(self) -> None:
        """Run a one-shot engine command and show its output. No process is left running."""
        for label, argv in (("status", status_argv(self.data_dir)), ("accounts", self.accounts_argv())):
            try:
                completed = subprocess.run(
                    argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=120, cwd=str(self.data_dir), shell=False,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                self._append([f"{label}: could not run the engine: {error}"])
                continue
            self._append([f"$ {' '.join(argv)}"])
            output = (completed.stdout or "") + (completed.stderr or "")
            self._append(output.rstrip("\\n").splitlines() or ["(no output)"])
        self._say("refreshed", MUTED)'''
NEW = '''    def refresh(self) -> None:
        """Run a one-shot engine command and show its output. No process is left running.

        The passphrase is piped, twice: the engine reads one line to unlock, and two when the wallet does not exist
        yet (passphrase, then confirmation). A child with no stdin gets EOF, which reads as a corrupt wallet.
        """
        passphrase = self.ask_passphrase()
        stdin_text = f"{passphrase}\\n{passphrase}\\n" if passphrase else None
        for label, argv in (("status", status_argv(self.data_dir)), ("accounts", self.accounts_argv())):
            try:
                completed = subprocess.run(
                    argv,
                    input=stdin_text,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                    cwd=str(self.data_dir),
                    shell=False,
                ) if stdin_text else subprocess.run(
                    argv,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=120,
                    cwd=str(self.data_dir),
                    shell=False,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                self._append([f"{label}: could not run the engine: {error}"])
                continue
            self._append([f"$ {' '.join(argv)}"])
            output = (completed.stdout or "") + (completed.stderr or "")
            self._append(output.rstrip("\\n").splitlines() or ["(no output)"])
        self._say("refreshed", MUTED)'''
if OLD not in t:
    raise SystemExit("REFUSING: refresh() not found verbatim")
t = t.replace(OLD, NEW, 1)
p.write_text(t, encoding="utf-8", newline="\n")
print("wallet_app.py: refresh() feeds the passphrase over a pipe, or NULL stdin when there is none")
