import base64
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


class Error(Exception):
    pass


def require(condition, code="invalid_input"):
    if not condition:
        raise Error(code)


def run(argv, timeout=4, payload=None, cwd=None, smart_status=False):
    with tempfile.TemporaryFile() as out:
        try:
            p = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE if payload else subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                cwd=cwd,
                env={
                    **os.environ,
                    "LC_ALL": "C",
                    "SYSTEMD_PAGER": "cat",
                    "PAGER": "cat",
                },
            )
            try:
                p.communicate(payload, timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
                raise Error("timeout")
        except OSError:
            raise Error("unavailable") from None
        require(
            not p.returncode
            or smart_status
            and 0 < p.returncode <= 255
            and not p.returncode & 7,
            "unavailable",
        )
        require(out.tell() <= 2**21, "output_limit")
        out.seek(0)
        return out.read().decode(errors="replace").strip()


def execute(t, args, timeout=4, smart_status=False):
    if t["kind"] == "windows":
        if t.get("scheme"):
            require(re.fullmatch("[0-9a-f-]{36}", t["scheme"]), "changed")
            args = args.replace("SCHEME_CURRENT", t["scheme"])
        ps = (
            "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
            + args
        )
        args = [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            base64.b64encode(ps.encode("utf-16le")).decode(),
        ]
    if t["reach"] == "ssh":
        args = [
            "ssh",
            "-T",
            "-oBatchMode=yes",
            "-oConnectTimeout=4",
            "-oStrictHostKeyChecking=yes",
            "-oUpdateHostKeys=no",
            "-oClearAllForwardings=yes",
            "-oForwardAgent=no",
            "--",
            t["alias"],
            shlex.join(args),
        ]
    elif t["reach"] == "adb":
        args = [
            shutil.which("adb") or "adb",
            "-s",
            t["serial"],
            "shell",
            shlex.join(args),
        ]
    return run(args, timeout, smart_status=smart_status)


def clean(s):
    require(isinstance(s, str))
    s = re.sub(
        r"(?is)-----BEGIN.*|(?:password|passwd|парол\w*|секрет\w*|токен\w*|ключ\w*|api[ _-]?key|\bkey\b|ssh-(?:rsa|ed25519)|authorization|bearer|token|secret|cookie|pwd|private.key|pin\b)\s*.*",
        "[hidden]",
        s,
    )
    return re.sub(
        r"(?i)(?:https?://|[/~]|[a-z]:\\|sk-|ghp_|AKIA|ssh-)[^\s]*|\S+@\S+|[\w+=.-]{20,}|[\x00-\x1f]",
        "[hidden]",
        s,
    )[:600]


def clean_note(s):
    """A note written by a person: hide secret values, but keep ordinary words.

    clean() is meant for command output and hides everything after a keyword even inside a word
    ("выключения" contains "ключ"); a note needs word boundaries.
    """
    require(isinstance(s, str))
    s = re.sub(r"(?s)-----BEGIN.*?(-----END[^-]*-----|$)", "[hidden]", s)
    s = re.sub(
        r"(?i)\b(password|passwd|pwd|парол\w*|секрет\w*|токен\w*|ключ|ключи|api[ _-]?key|token|secret|cookie|bearer|authorization|pin)\b(\s*[:=]\s*|\s+)\S+",
        lambda m: m.group(1) + m.group(2) + "[hidden]",
        s,
    )
    s = re.sub(r"(?i)\b(?:sk-|ghp_|github_pat_|AKIA|ssh-(?:rsa|ed25519)\s)\S*|https?://\S+|\S+@\S+\.\S+|\b[A-Za-z0-9+/=_-]{28,}\b", "[hidden]", s)
    return re.sub(r"[\x00-\x08\x0b-\x1f]", "", s)[:600]


def platform(t):
    return {"server": "linux", "steamos": "linux"}.get(t["kind"], t["kind"])
