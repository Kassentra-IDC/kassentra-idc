"""Platform differences of the device service (Linux / Windows), C209.

Linux keeps the original strict checks: owner uid and no group/other bits.
Windows has no uid or mode bits: privacy comes from the per-user ACL of the
profile folders (%LOCALAPPDATA%), so only the file kind is checked there, and
the service must not run elevated.
"""
import os
import subprocess
import stat
import sys
from pathlib import Path

IS_WIN = os.name == "nt"
# A console program started without the flag gets a new console. On Windows 11 the default
# console host is Windows Terminal: its window takes the focus from the window of the owner,
# and the keyboard of the agent goes to the terminal instead of the window it clicked into.
NO_WINDOW_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WIN else 0
SHELL = "cmd" if IS_WIN else "/bin/sh"
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
O_BINARY = getattr(os, "O_BINARY", 0)


def is_private(info, kind=stat.S_ISDIR):
    """True when a stat result is of the right kind and private to the current user."""
    if not kind(info.st_mode):
        return False
    if IS_WIN:
        return True
    return info.st_uid == os.getuid() and not info.st_mode & 0o077


def ordinary_user():
    """Not root on Linux; not an elevated (administrator) process on Windows."""
    if IS_WIN:
        try:
            import ctypes
            return not ctypes.windll.shell32.IsUserAnAdmin()
        except Exception:
            return True
    return os.geteuid() != 0


def app_dirs(home=None):
    """(config, state, lib) folders of the service."""
    home = Path(home or Path.home())
    if IS_WIN:
        base = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local") / "KassentraIDC"
        return base / "config", base / "state", base
    return home / ".config/kassentra-idc", home / ".local/state/kassentra-idc", home / ".local/lib/kassentra-idc"


def agent_binary(lib):
    return Path(lib) / ("idc-agent.exe" if IS_WIN else "idc-agent")


def agent_argv(agent, cfg):
    """Linux: no_new_privs through setpriv (missing setpriv fails closed). Windows: direct."""
    tail = [str(agent), "mcp", "--config", str(cfg)]
    return tail if IS_WIN else ["/usr/bin/setpriv", "--no-new-privs", "--", *tail]


def agent_env(base, user_env):
    """Environment of the Rust agent; on Windows cmd/powershell need the system variables."""
    if not IS_WIN:
        return base
    env = {k: v for k, v in os.environ.items() if k.upper() in WIN_KEEP}
    env.update({k: v for k, v in base.items() if k.startswith("IDC_") or k in ("JAVA_HOME", "ANDROID_HOME")})
    if not user_env:
        env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


WIN_KEEP = {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PATH", "PATHEXT", "TEMP", "TMP",
            "USERPROFILE", "USERNAME", "USERDOMAIN", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
            "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES",
            "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS", "PSMODULEPATH", "COMPUTERNAME"}


class PipeReader:
    """Bounded wait for bytes from a child's stdout. Linux: select. Windows: a reader thread."""

    def __init__(self, stream):
        self.stream = stream
        self.queue = None
        if IS_WIN:
            import queue
            import threading
            self.queue = queue.Queue()
            threading.Thread(target=self._pump, daemon=True, name="idc-agent-stdout").start()

    def _pump(self):
        try:
            while True:
                part = os.read(self.stream.fileno(), 65536)
                self.queue.put(part)
                if not part:
                    return
        except OSError:
            self.queue.put(b"")

    def read(self, timeout):
        """Bytes (b"" at EOF) or None on timeout."""
        if timeout <= 0:
            return None
        if self.queue is not None:
            import queue
            try:
                return self.queue.get(timeout=timeout)
            except queue.Empty:
                return None
        import select
        if not select.select([self.stream], [], [], timeout)[0]:
            return None
        return os.read(self.stream.fileno(), 65536)


class FileLock:
    """Exclusive non-blocking lock on an open descriptor (flock / msvcrt.locking)."""

    @staticmethod
    def acquire(fd):
        if IS_WIN:
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


if __name__ == "__main__":
    print(IS_WIN, SHELL, ordinary_user(), app_dirs(), file=sys.stdout)
