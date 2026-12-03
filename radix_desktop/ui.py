"""Shared window furniture: one look, one log pane, one start/stop pattern.

Tk is imported here and nowhere else, lazily, so that the rest of the package -- data directories, engine commands,
process control -- can be tested without a display and imported on a machine with no Tk at all. The applications
that need a window fail with a sentence a user can act on rather than a stack trace from `import tkinter`.

The design rule for all three windows is the same: a status line, a log, and buttons that start and stop one engine.
A desktop application for a research prototype should make it obvious what it is running, not hide it behind
automation.
"""

from __future__ import annotations

import queue
import sys
import time

from . import APP_NAME
from .engine import EngineProcess
from .paths import DesktopError, ensure_app_data_dir, log_file

#: Colours in one place. Dark, because a log is the main content and a white log at midnight is hostile.
BACKGROUND = "#11151c"
SURFACE = "#1a2028"
TEXT = "#e6e9ef"
MUTED = "#8b94a3"
ACCENT = "#7bd88f"
WARNING = "#f3c969"
DANGER = "#e58585"


def load_tkinter():
    """Return the `tkinter` module, or raise a DesktopError that says how to fix it."""
    try:
        import tkinter  # noqa: PLC0415 - imported here so the package works without Tk
    except Exception as error:  # pragma: no cover - depends on the platform's Tk build
        raise DesktopError(
            "this application needs Tk, which this Python does not have. On Debian/Ubuntu install it with "
            "`sudo apt-get install python3-tk`; on macOS use the python.org installer rather than the system "
            f"Python; on Windows re-run the Python installer and keep the Tcl/Tk option. ({error})"
        ) from None
    return tkinter


class AppWindow:
    """A window with a title, a status line, a log pane, and a start/stop pair.

    Subclasses implement `engine_argv()`, `describe()`, and optionally `extra_lines()` for the status panel.
    """

    app = "app"
    title = APP_NAME
    headline = ""
    #: True when the engine may ask for a wallet passphrase. The window then asks for it before starting and
    #: writes it to the child's stdin; `getpass` falls back to stdin when it has no terminal.
    needs_passphrase = False

    def __init__(self) -> None:
        self.tk = load_tkinter()
        self.data_dir = ensure_app_data_dir(self.app)
        self.engine: EngineProcess | None = None
        self._status_queue: "queue.Queue[str]" = queue.Queue()
        self._build()
        self._tick()

    # ------------------------------------------------------------------ lifecycle
    def _build(self) -> None:
        tk = self.tk
        self.root = tk.Tk()
        self.root.title(f"{APP_NAME} {self.title} -- {self.app}")
        self.root.geometry("900x620")
        self.root.minsize(640, 420)
        self.root.configure(background=BACKGROUND)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        header = tk.Frame(self.root, background=BACKGROUND, padx=18, pady=12)
        header.pack(fill="x")
        tk.Label(
            header, text=f"{APP_NAME} {self.title}", background=BACKGROUND, foreground=TEXT,
            font=("Segoe UI", 17, "bold"), anchor="w",
        ).pack(anchor="w")
        tk.Label(
            header, text=self.headline, background=BACKGROUND, foreground=MUTED, anchor="w",
            justify="left", wraplength=820,
        ).pack(anchor="w", pady=(2, 0))

        self.status = tk.Label(
            self.root, text="stopped", background=SURFACE, foreground=MUTED, anchor="w",
            padx=14, pady=6, font=("Consolas", 10),
        )
        self.status.pack(fill="x", padx=18)

        self.facts = tk.Label(
            self.root, text=self.describe(), background=BACKGROUND, foreground=MUTED, anchor="w",
            justify="left", padx=18, pady=6, font=("Consolas", 9),
        )
        self.facts.pack(fill="x")

        controls = tk.Frame(self.root, background=BACKGROUND, padx=18, pady=4)
        controls.pack(fill="x")
        self.start_button = tk.Button(
            controls, text="Start", command=self.on_start, background=ACCENT, foreground="#0b0f14",
            activebackground=ACCENT, relief="flat", padx=18, pady=6, font=("Segoe UI", 10, "bold"),
        )
        self.start_button.pack(side="left")
        self.stop_button = tk.Button(
            controls, text="Stop", command=self.on_stop, background=SURFACE, foreground=TEXT,
            activebackground=DANGER, relief="flat", padx=18, pady=6, font=("Segoe UI", 10),
        )
        self.stop_button.pack(side="left", padx=8)
        for label, command in self.extra_buttons():
            tk.Button(
                controls, text=label, command=command, background=SURFACE, foreground=TEXT,
                activebackground=SURFACE, relief="flat", padx=12, pady=6, font=("Segoe UI", 10),
            ).pack(side="left", padx=(8, 0))

        body = tk.Frame(self.root, background=BACKGROUND, padx=18, pady=10)
        body.pack(fill="both", expand=True)
        scrollbar = tk.Scrollbar(body)
        scrollbar.pack(side="right", fill="y")
        self.log = tk.Text(
            body, background="#0d1117", foreground=TEXT, insertbackground=TEXT, relief="flat",
            font=("Consolas", 9), wrap="none", padx=10, pady=8, yscrollcommand=scrollbar.set,
            state="disabled",
        )
        self.log.pack(side="left", fill="both", expand=True)
        scrollbar.config(command=self.log.yview)

    # ------------------------------------------------------------------ subclass hooks
    def engine_argv(self) -> list[str]:  # pragma: no cover - overridden
        raise NotImplementedError

    def describe(self) -> str:
        return f"data directory: {self.data_dir}"

    def extra_buttons(self) -> list[tuple[str, object]]:
        return []

    def on_engine_exit(self, code: int) -> None:
        """Called from the Tk loop when the engine exits on its own (a crash or a clean stop)."""
        self._say(f"engine exited with code {code}", WARNING if code else MUTED)

    # ------------------------------------------------------------------ actions
    def ask_passphrase(self) -> str | None:
        """Prompt for the wallet passphrase. Returns None if the user cancelled or left it empty."""
        if not self.needs_passphrase:
            return None
        from tkinter import simpledialog  # noqa: PLC0415 - only needed when a window exists

        return simpledialog.askstring(
            f"{APP_NAME} {self.title}",
            "Wallet passphrase for this application's data directory.\n\n"
            "It is sent to the engine over a pipe and is never stored by this window.",
            show="\u2022",
            parent=self.root,
        )

    def on_start(self) -> None:
        if self.engine is not None and self.engine.is_running():
            return
        passphrase = self.ask_passphrase()
        try:
            self.engine = EngineProcess(argv=self.engine_argv(), data_dir=self.data_dir, app=self.app)
            self.engine.start()
            if passphrase:
                # Two lines on purpose: the engine reads one to unlock, two when creating the keystore. An
                # unread second line is harmless; the pipe closes with the process.
                self.engine.write_line(passphrase)
                self.engine.write_line(passphrase)
                self._append(["passphrase sent to the engine"])
        except DesktopError as error:
            self._say(str(error), DANGER)
            return
        self._say(f"started: {' '.join(self.engine.argv)}", ACCENT)
        self._update_buttons()

    def on_stop(self) -> None:
        if self.engine is None:
            return
        self._say("stopping...", MUTED)
        self.engine.stop()
        self._say("stopped", MUTED)
        self._update_buttons()

    def on_close(self) -> None:
        if self.engine is not None and self.engine.is_running():
            self.engine.stop()
        self.root.destroy()

    def run(self) -> int:
        self.root.mainloop()
        return 0

    # ------------------------------------------------------------------ plumbing
    def _say(self, text: str, colour: str = TEXT) -> None:
        self.status.configure(text=text, foreground=colour)

    def _append(self, lines: list[str]) -> None:
        if not lines:
            return
        self.log.configure(state="normal")
        for line in lines:
            self.log.insert("end", line + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _update_buttons(self) -> None:
        running = self.engine is not None and self.engine.is_running()
        self.start_button.configure(state="disabled" if running else "normal")
        self.stop_button.configure(state="normal" if running else "disabled")

    def _tick(self) -> None:
        """One Tk timer for everything: log lines, exit notices, button state. No threads touch widgets."""
        engine = self.engine
        if engine is not None:
            for line in engine.drain():
                if line.startswith("__engine_exit__ "):
                    try:
                        code = int(line.split(" ", 1)[1])
                    except ValueError:
                        code = -1
                    self.on_engine_exit(code)
                else:
                    self._append([line])
            self._update_buttons()
            if engine.is_running():
                self.status.configure(text=f"running (pid {engine._process.pid})", foreground=ACCENT)  # noqa: SLF001
        self.root.after(120, self._tick)


def open_log_folder(window: AppWindow) -> None:
    """Reveal the application's data directory in the platform's file manager."""
    import subprocess

    directory = str(window.data_dir)
    try:
        if sys.platform.startswith("win"):
            subprocess.Popen(["explorer", directory], shell=False)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", directory], shell=False)
        else:
            subprocess.Popen(["xdg-open", directory], shell=False)
    except OSError as error:
        window._say(f"could not open {directory}: {error}", DANGER)  # noqa: SLF001


def log_location(app: str) -> str:
    return str(log_file(app))
