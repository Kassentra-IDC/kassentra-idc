#!/usr/bin/env python3
"""Windows desktop helpers for IDC Stage C (C214): screenshot, mouse/keyboard, windows, clipboard, CLI agent.

The device service calls this through the Rust agent (cmd.exe). The screenshot and the
input are done by the Rust agent itself (idc-agent.exe desktop shot|input): GDI and
SendInput, no PowerShell. The PowerShell capture and the Add-Type user32 input path
were blocked by Windows Defender (AMSI: "This script contains malicious content"), so
they are gone: the mouse, the keyboard and the text now go through the agent as well.
The window list and the clipboard stay in PowerShell (.NET, no extra packages, no admin
rights): they passed the check on a real PC. The window activation moved to the agent
(C219): it must use the same state file as the input, otherwise the input of the agent
itself looks like the input of the owner and every activation is refused.

No child process may open a console window (C219): on Windows 11 the default console host
is Windows Terminal, and its window takes the focus from the window of the owner. The
keyboard of the agent would go to the terminal instead of the window it clicked into.

The owner-pause check lives in the agent (GetLastInputInfo): human input newer than
5 s pauses the AI, like the Linux HumanWatch (Linux uses 10 s). The agent refuses
with the exit code 3 and the line "IDC_PAUSED: owner is using the computer"; this
helper turns it into the exit code 75 of the service.

  idc_desktop_win.py [--agent <idc-agent.exe>] shot <file> [max_width]
  idc_desktop_win.py [--agent <idc-agent.exe>] input move|click|double_click|right_click <x> <y>
  idc_desktop_win.py [--agent <idc-agent.exe>] input scroll <x> <y> <amount>   amount -20..20, positive = up
  idc_desktop_win.py [--agent <idc-agent.exe>] input drag <x> <y> <x2> <y2>
  idc_desktop_win.py [--agent <idc-agent.exe>] input keys <combo>               ctrl+c, alt+tab, enter, ...
  idc_desktop_win.py [--agent <idc-agent.exe>] input text <file>                UTF-8 file with the text to type
  idc_desktop_win.py windows                                                    visible windows + screen geometry
  idc_desktop_win.py activate <window_id>                                       focus a window by id
  idc_desktop_win.py clip-get                                                   clipboard text as JSON
  idc_desktop_win.py clip-set <file>                                            clipboard from a UTF-8 file
  idc_desktop_win.py agent <config.json>                                        run a CLI coding agent (codex/claude/mcode)

stdout: one JSON document. exit 75: paused (owner at the keyboard). exit 2: failure on stderr.
exit 4: the agent refuses to report ok: Windows dropped the synthetic input, or the keyboard
would go to another window (IDC_FOCUS_FAILED). The diagnostics of the agent are on stderr,
so that the AI sees the reason.
"""
import base64
import hashlib
import json
import ntpath
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib
from pathlib import Path

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")

PAUSE_EXIT = 75
FAIL_EXIT = 2
DROPPED_EXIT = 4             # Windows dropped the synthetic input (the agent says so)
AGENT_PAUSE_EXIT = 3          # the exit code of the agent when the owner is using the computer
AGENT_DROPPED_EXIT = 4        # the exit code of the agent when the input was not applied
IDLE_LIMIT_MS = 5000          # human input newer than this pauses the AI (Linux: HUMAN_PAUSE_S=10)
MAX_WIDTH = 1280              # the same scale as the Linux screenshot
MAX_TEXT = 1000
BLOB_CHUNK = 49152            # the upload limit: 64 chunks of 49152 base64 characters
BLOB_CHUNKS = 64
MAX_PNG_BYTES = (BLOB_CHUNK * BLOB_CHUNKS) * 3 // 4
SHOT_WIDTHS = (1280, 960, 800)  # the smaller widths if the PNG does not fit into the upload

CS = r'''
using System;
using System.Text;
using System.Runtime.InteropServices;
public struct IDCLastInputInfo { public uint cbSize; public uint dwTime; }
public struct IDCRect { public int Left; public int Top; public int Right; public int Bottom; }
public static class IDC {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);
  [DllImport("user32.dll")] public static extern bool GetLastInputInfo(ref IDCLastInputInfo plii);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out IDCRect lpRect);
  [DllImport("user32.dll")] public static extern int GetWindowTextLength(IntPtr hWnd);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool IsZoomed(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern IntPtr GetThreadDpiAwarenessContext();
  [DllImport("shcore.dll")] public static extern int GetAwarenessFromDpiAwarenessContext(IntPtr value);
}
'''

DPI = """try{[void][IDC]::SetProcessDpiAwarenessContext([IntPtr]::new(-4))}catch{}
try{[void][IDC]::SetProcessDPIAware()}catch{}
$aware=$false
try{$aware=([IDC]::GetAwarenessFromDpiAwarenessContext([IDC]::GetThreadDpiAwarenessContext()) -ne 0)}catch{}
"""

GUARD = """$li=New-Object IDCLastInputInfo
$li.cbSize=[System.Runtime.InteropServices.Marshal]::SizeOf([type]'IDCLastInputInfo')
if([IDC]::GetLastInputInfo([ref]$li)){
  $idle=([int64][Environment]::TickCount64)-[int64]$li.dwTime
  if($idle -lt __LIMIT__){[Console]::Error.WriteLine(__MESSAGE__); exit 75}
}
"""


def no_window_flags():
    """The creation flags of the child processes: no console window.

    A console program (cmd, python, the agent, PowerShell) started without the flag gets a
    new console. On Windows 11 the default console host is Windows Terminal, and the new
    window takes the focus from the window of the owner: the keyboard of the agent then goes
    to the terminal instead of the window the agent clicked into.
    """
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


def ps_str(value):
    """PowerShell single-quoted literal (only ' needs escaping)."""
    return "'" + str(value).replace("'", "''") + "'"


def guard_block():
    message = "IDC_PAUSED: owner is using the computer (paused %d s after the last human input)" % (IDLE_LIMIT_MS // 1000)
    return GUARD.replace("__LIMIT__", str(IDLE_LIMIT_MS)).replace("__MESSAGE__", ps_str(message))


def ps_head(extra="", csharp=True, guard=False):
    """Common PowerShell preamble: UTF-8 console, terminating errors, user32 types, DPI awareness, owner pause."""
    head = "try { [Console]::OutputEncoding=[Text.Encoding]::UTF8 } catch {}\n$ErrorActionPreference='Stop'\n"
    if csharp:
        head += "Add-Type @'\n" + CS + "\n'@\n" + DPI
    if guard:
        head += guard_block()
    return head + extra


def powershell(script, timeout=90):
    """Run a PowerShell script as the current user: -File (process-scoped Bypass), -EncodedCommand as a fallback."""
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        return None, b"", b"powershell not found"
    tmp = Path(tempfile.mkdtemp(prefix="idc-desktop-win-"))
    try:
        path = tmp / "script.ps1"
        path.write_bytes(b"\xef\xbb\xbf" + script.encode("utf-8"))
        r = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(path)],
                           capture_output=True, timeout=timeout, creationflags=no_window_flags())
        if r.returncode != 0 and (b"ExecutionPolicy" in r.stderr or b"cannot be loaded" in r.stderr):
            encoded = base64.b64encode(script.encode("utf-16-le")).decode()
            r = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                               capture_output=True, timeout=timeout, creationflags=no_window_flags())
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return None, b"", b"powershell timeout"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def fail(message):
    sys.stderr.write("IDC_DESKTOP_FAILED " + str(message).strip()[:300] + "\n")
    return FAIL_EXIT


def emit(data):
    print(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    return 0


def pause(stderr):
    """The agent refuses to act while the owner is at the keyboard: the same exit code 75 as on Linux."""
    message = (stderr or b"").decode("utf-8", "replace").strip() or "IDC_PAUSED: owner is using the computer"
    sys.stderr.write(message + "\n")
    return PAUSE_EXIT


def dropped(stderr, stdout):
    """Windows took the events and did not apply them: the diagnostics of the agent are the reason.

    The agent writes the diagnostics into its stdout (the "diag" field of the JSON). They go to
    stderr here: the service passes the stderr of the helper to the AI as the reason of the error.
    """
    message = (stderr or b"").decode("utf-8", "replace").strip() or "IDC_INPUT_DROPPED: Windows dropped the synthetic input"
    sys.stderr.write(message + "\n")
    diag = ""
    try:
        data = json.loads((stdout or b"").decode("utf-8", "replace") or "{}")
    except ValueError:
        data = {}
    if isinstance(data, dict) and isinstance(data.get("diag"), dict):
        diag = json.dumps(data["diag"], ensure_ascii=False, separators=(",", ":"))
    if diag:
        sys.stderr.write("diag " + diag[:1600] + "\n")
    return DROPPED_EXIT


def agent_diag(stdout):
    """The result of the input with the diagnostics of the agent (the "diag" field)."""
    try:
        data = json.loads((stdout or b"").decode("utf-8", "replace") or "{}")
    except ValueError:
        return {"ok": True}
    if not isinstance(data, dict) or not isinstance(data.get("diag"), dict):
        return {"ok": True}
    return {"ok": True, "diag": data["diag"]}


def parse_options(argv):
    """--agent <path to idc-agent.exe> may stand before the command."""
    agent = ""
    argv = list(argv)
    while argv and argv[0].startswith("--agent"):
        if argv[0] == "--agent":
            if len(argv) < 2:
                raise ValueError("--agent needs the path of the agent")
            agent = argv[1]
            argv = argv[2:]
        elif argv[0].startswith("--agent="):
            agent = argv[0][len("--agent="):]
            argv = argv[1:]
        else:
            break
    return agent, argv


def run_idc_agent(agent, args, timeout=60):
    """Run the Rust agent: (exit code, stdout, stderr)."""
    if not agent:
        return None, b"", b"no agent path"
    try:
        result = subprocess.run([agent] + [str(arg) for arg in args], capture_output=True, timeout=timeout,
                                creationflags=no_window_flags())
    except OSError as exc:
        return None, b"", str(exc).encode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return None, b"", b"agent timeout"
    return result.returncode, result.stdout, result.stderr


def parse_idcrgb1(data):
    """The raw capture of the agent: the header line with the sizes and then the RGB rows."""
    if not data.startswith(b"IDCRGB1\n"):
        raise ValueError("bad IDCRGB1 header")
    end = data.find(b"\n", 8)
    if end < 0:
        raise ValueError("bad IDCRGB1 header")
    header = data[8:end].decode("ascii", "replace").split()
    if len(header) != 6:
        raise ValueError("bad IDCRGB1 header")
    try:
        width, height, src_width, src_height, origin_x, origin_y = [int(value) for value in header]
    except ValueError:
        raise ValueError("bad IDCRGB1 header")
    pixels = data[end + 1:]
    if width <= 0 or height <= 0 or len(pixels) != width * height * 3:
        raise ValueError("bad IDCRGB1 payload")
    return {"width": width, "height": height, "src_width": src_width, "src_height": src_height,
            "origin_x": origin_x, "origin_y": origin_y}, pixels


def sub_filter(row):
    """The PNG Sub filter: every byte minus the byte three positions to the left."""
    out = bytearray(row)
    for index in range(3, len(row)):
        out[index] = (row[index] - row[index - 3]) & 0xFF
    return bytes(out)


def png_chunk(kind, payload):
    """A chunk of a PNG file: the length, the kind, the data and the CRC."""
    return (struct.pack(">I", len(payload)) + kind + payload
            + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))


def png_bytes(width, height, pixels):
    """PNG (8 bit RGB) from the raw RGB rows: only the standard library (zlib + struct)."""
    stride = width * 3
    if len(pixels) != stride * height:
        raise ValueError("the pixels do not match the size")
    raw = bytearray()
    for y in range(height):
        row = bytes(pixels[y * stride:(y + 1) * stride])
        raw.append(0 if y == 0 else 1)
        raw += row if y == 0 else sub_filter(row)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr)
            + png_chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + png_chunk(b"IEND", b""))


def shot(agent, argv):
    """The agent captures the virtual screen (IDCRGB1), the helper builds a PNG out of it."""
    if not argv:
        return fail("usage: shot <file> [max_width]")
    target = argv[0]
    try:
        max_width = int(argv[1]) if len(argv) > 1 else MAX_WIDTH
    except ValueError:
        return fail("max_width must be a number")
    if max_width <= 0:
        return fail("max_width must be positive")
    if not agent:
        return fail("no agent path: pass --agent <idc-agent.exe>")
    widths = [max_width] + [width for width in SHOT_WIDTHS if width < max_width]
    for width in widths:
        raw_path = Path(str(target) + ".idcrgb1")
        code, out, err = run_idc_agent(agent, ["desktop", "shot", "--out", str(raw_path), "--max-width", str(width)])
        if code == AGENT_PAUSE_EXIT:
            return pause(err)
        if code != 0:
            return fail(err.decode("utf-8", "replace").strip() or "screenshot failed")
        try:
            data = raw_path.read_bytes()
        except OSError as exc:
            return fail("cannot read the capture: %s" % exc)
        finally:
            raw_path.unlink(missing_ok=True)
        try:
            meta, pixels = parse_idcrgb1(data)
        except ValueError as exc:
            return fail(str(exc))
        try:
            reported = json.loads(out.decode("utf-8", "replace") or "{}")
        except ValueError:
            return fail("the agent returned no data")
        if (reported.get("width"), reported.get("height")) != (meta["width"], meta["height"]):
            return fail("the agent and the capture disagree")
        png = png_bytes(meta["width"], meta["height"], pixels)
        if len(png) > MAX_PNG_BYTES:
            continue  # too large for the upload: try a smaller width
        try:
            Path(target).write_bytes(png)
        except OSError as exc:
            return fail("cannot write %s: %s" % (target, exc))
        return emit({"path": target, "mime": "image/png", "width": meta["width"], "height": meta["height"],
                     "original_width": meta["src_width"], "original_height": meta["src_height"],
                     "origin_x": meta["origin_x"], "origin_y": meta["origin_y"], "bytes": len(png)})
    return fail("screenshot too large")


def batch_action(action, screen, origin):
    """Convert both endpoints using the same inclusive pixel mapping as single input."""
    if "x" not in action:
        return action
    if screen is None:
        raise ValueError("IDC_NEED_SCREENSHOT")
    ow, oh, w, h = screen
    result = dict(action)
    for suffix in ("", "2"):
        if "x" + suffix in action:
            result["x" + suffix] = origin[0] + round(action["x" + suffix] * (ow - 1) / max(1, w - 1))
            result["y" + suffix] = origin[1] + round(action["y" + suffix] * (oh - 1) / max(1, h - 1))
    return result


def run_batch(agent, path, count, active, env):
    """Grant one step at a time. Closing the pipe never authorizes another action."""
    from idc_platform import PipeReader
    with subprocess.Popen([agent, "desktop", "batch", "--file", str(path)], env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          creationflags=no_window_flags()) as child:
        reader = PipeReader(child.stdout)
        try:
            for index in range(count + 1):
                line = b""
                while b"\n" not in line:
                    chunk = reader.read(30)
                    if not chunk or len(line) > 65536:
                        return {"index":min(index,count-1),"error":"IDC_BATCH_INTERRUPTED"}
                    line += chunk
                if line.startswith(b"{"):
                    return json.loads(line)
                if index >= count or line.strip() != f"READY {index}".encode():
                    return {"index":min(index,count-1),"error":"IDC_BATCH_PROTOCOL"}
                if not active():
                    return {"index": index, "error": "IDC_STOPPED"}
                child.stdin.write(f"GO {index}\n".encode())
                child.stdin.flush()
        finally:
            if child.poll() is None:
                child.kill()


class LaunchJob:
    """One private kill-on-close Job per launch, owned by the shift service."""
    def __init__(self, exe, env):
        import _winapi
        import ctypes as c
        from ctypes import wintypes as w

        class Basic(c.Structure):
            _fields_ = [("times", c.c_longlong * 2), ("flags", w.DWORD),
                        ("working_set", c.c_size_t * 2), ("active", w.DWORD),
                        ("affinity", c.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD)]

        class Extended(c.Structure):
            _fields_ = [("basic", Basic), ("io", c.c_ulonglong * 6), ("memory", c.c_size_t * 4)]

        kernel = c.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.restype = w.HANDLE
        kernel.SetInformationJobObject.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD]
        kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
        kernel.ResumeThread.argtypes = [w.HANDLE]
        self.handle = kernel.CreateJobObjectW(None, None)
        if not self.handle:
            raise c.WinError(c.get_last_error())
        try:
            limits = Extended()
            limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not kernel.SetInformationJobObject(self.handle, 9, c.byref(limits), c.sizeof(limits)):
                raise c.WinError(c.get_last_error())
            # CREATE_SUSPENDED closes the race with helpers spawned before assignment.
            process, thread, self.pid, _ = _winapi.CreateProcess(
                exe, subprocess.list2cmdline([exe]), None, None, False,
                0x4 | no_window_flags(), env, str(Path(exe).parent), subprocess.STARTUPINFO())
            try:
                if not kernel.AssignProcessToJobObject(self.handle, process) or kernel.ResumeThread(thread) == -1:
                    error = c.WinError(c.get_last_error())
                    _winapi.TerminateProcess(process, 1)
                    raise error
            finally:
                _winapi.CloseHandle(thread)
                _winapi.CloseHandle(process)
        except BaseException:
            self.close()
            raise

    def close(self):
        import _winapi
        _winapi.CloseHandle(self.handle)


def input_args(argv):
    """The arguments of the agent for the input command."""
    if not argv:
        raise ValueError("usage: input <action> ...")
    action = argv[0]
    if action == "keys":
        if len(argv) != 2:
            raise ValueError("usage: input keys <combo>")
        return ["desktop", "input", "--action", "key", "--key", argv[1]]
    if action == "text":
        if len(argv) != 2:
            raise ValueError("usage: input text <file>")
        return ["desktop", "input", "--action", "text", "--text-file", argv[1]]
    if action in ("move", "click", "double_click", "right_click"):
        if len(argv) != 3:
            raise ValueError("usage: input " + action + " <x> <y>")
        return ["desktop", "input", "--action", action, "--x", argv[1], "--y", argv[2]]
    if action == "scroll":
        if len(argv) != 4:
            raise ValueError("usage: input scroll <x> <y> <amount>")
        return ["desktop", "input", "--action", "scroll", "--x", argv[1], "--y", argv[2], "--amount", argv[3]]
    if action == "drag":
        if len(argv) != 5:
            raise ValueError("usage: input drag <x> <y> <x2> <y2>")
        return ["desktop", "input", "--action", "drag", "--x", argv[1], "--y", argv[2],
                "--x2", argv[3], "--y2", argv[4]]
    raise ValueError("unknown action")


def input_cmd(agent, argv):
    """The input goes to the agent (SendInput): the PowerShell path is gone."""
    try:
        args = input_args(argv)
    except ValueError as exc:
        return fail(exc)
    if not agent:
        return fail("no agent path: pass --agent <idc-agent.exe>")
    code, out, err = run_idc_agent(agent, args)
    if code == AGENT_PAUSE_EXIT:
        return pause(err)
    if code == AGENT_DROPPED_EXIT:
        return dropped(err, out)
    if code != 0:
        return fail(err.decode("utf-8", "replace").strip() or "input failed")
    return emit(agent_diag(out))


def window_id(hwnd):
    """Stable id of a window handle: the same id in idc_window_list and idc_window_activate."""
    return "{" + str(uuid.UUID(hashlib.md5(("idc-win:" + str(int(hwnd))).encode()).hexdigest())) + "}"


def window_data():
    """Visible top-level windows with geometry (screen pixels) and the screen of the virtual desktop."""
    extra = "Add-Type -AssemblyName System.Windows.Forms\n"
    body = """
$vs=[System.Windows.Forms.SystemInformation]::VirtualScreen
$items=@()
foreach($p in (Get-Process -ErrorAction SilentlyContinue)){
  if([string]::IsNullOrWhiteSpace($p.MainWindowTitle)){continue}
  $h=$p.MainWindowHandle
  if($h -eq [IntPtr]::Zero){continue}
  $r=New-Object IDCRect
  if(-not [IDC]::GetWindowRect($h,[ref]$r)){continue}
  $items+=[pscustomobject]@{pid=$p.Id;hwnd=$h.ToInt64();title=[string]$p.MainWindowTitle;app=[string]$p.ProcessName;
    x=[int]$r.Left;y=[int]$r.Top;width=[int]($r.Right-$r.Left);height=[int]($r.Bottom-$r.Top);
    minimized=[bool][IDC]::IsIconic($h);fullscreen=[bool][IDC]::IsZoomed($h)}
}
@{screen=@{outputs=[int][System.Windows.Forms.Screen]::AllScreens.Count;physical_width=[int]$vs.Width;
  physical_height=[int]$vs.Height;scale=1;logical_width=[int]$vs.Width;logical_height=[int]$vs.Height;
  x=[int]$vs.X;y=[int]$vs.Y};windows=$items} | ConvertTo-Json -Compress -Depth 5
"""
    code, out, err = powershell(ps_head(extra) + body)
    if code != 0:
        raise RuntimeError(err.decode("utf-8", "replace").strip() or "window list failed")
    data = json.loads(out.decode("utf-8", "replace") or "{}")
    rows = data.get("windows") or []
    if isinstance(rows, dict):
        rows = [rows]
    windows = []
    for row in rows[:40]:
        try:
            hwnd = int(row["hwnd"])
        except (KeyError, TypeError, ValueError):
            continue
        windows.append({"pid": int(row.get("pid") or 0), "id": window_id(hwnd), "hwnd": hwnd, "title": str(row.get("title") or "")[:200],
                        "app": str(row.get("app") or "")[:100], "x": int(row.get("x") or 0),
                        "y": int(row.get("y") or 0), "width": int(row.get("width") or 0),
                        "height": int(row.get("height") or 0), "minimized": bool(row.get("minimized")),
                        "fullscreen": bool(row.get("fullscreen"))})
    data["windows"] = windows
    return data


def public_window(window):
    return {k: v for k, v in window.items() if k != "hwnd"}


def windows_cmd(argv):
    try:
        data = window_data()
    except (RuntimeError, ValueError) as exc:
        return fail(exc)
    rows = data.get("windows") or []
    if argv:
        rows = [w for w in rows if w.get("pid") == int(argv[0])]
    windows = [public_window(w) for w in rows]
    # The transport keeps the result under 2 KB: drop the tail of the list instead of a broken JSON.
    while windows:
        data["windows"] = windows
        if len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) <= 1900:
            break
        windows.pop()
    data["windows"] = windows
    return emit(data)


def activate_cmd(agent, argv):
    """Activate a window: the agent does it.

    The PowerShell path is gone (C219): it had its own check of the owner, which did not
    know about the input of the agent itself and refused every activation with IDC_PAUSED.
    The agent uses the same state file as the input, so the activation and the input agree.
    """
    if len(argv) != 1:
        return fail("usage: activate <window_id>")
    if not agent:
        return fail("no agent path: pass --agent <idc-agent.exe>")
    wanted = argv[0]
    try:
        data = window_data()
    except (RuntimeError, ValueError) as exc:
        return fail(exc)
    target = next((w for w in data.get("windows") or [] if w.get("id") == wanted), None)
    if target is None:
        return fail("window not found")
    code, out, err = run_idc_agent(agent, ["desktop", "activate", "--hwnd", str(target["hwnd"])])
    if code == AGENT_PAUSE_EXIT:
        return pause(err)
    if code == AGENT_DROPPED_EXIT:
        return dropped(err, out)
    if code != 0:
        return fail(err.decode("utf-8", "replace").strip() or "activate failed")
    return emit(agent_diag(out))


def clip_get(argv):
    body = """
$text=''
try{$text=Get-Clipboard -Raw -ErrorAction Stop}catch{$text=''}
if($null -eq $text){$text=''}
$text=[string]$text
@{text=$text;truncated=($text.Length -gt 16384)} | ConvertTo-Json -Compress
"""
    code, out, err = powershell(ps_head(csharp=False) + body)
    if code != 0:
        return fail(err.decode("utf-8", "replace").strip() or "clipboard read failed")
    try:
        data = json.loads(out.decode("utf-8", "replace") or "{}")
    except ValueError:
        return fail("clipboard read failed")
    text = str(data.get("text") or "")
    # The transport keeps the result under 2 KB: the rest of the clipboard is not returned.
    if len(text) > 1000:
        text = text[:1000]
    return emit({"text": text, "truncated": bool(data.get("truncated")) or len(text) < len(str(data.get("text") or ""))})


def clip_set(argv):
    if len(argv) != 1:
        return fail("usage: clip-set <file>")
    try:
        text = Path(argv[0]).read_text(encoding="utf-8")
    except OSError as exc:
        return fail(exc)
    if len(text) > 10000:
        return fail("text too long")
    extra = "$text=" + ps_str(text) + "\n"
    body = "Set-Clipboard -Value $text\n"
    code, out, err = powershell(ps_head(extra, guard=True) + body)
    if code != 0:
        return fail(err.decode("utf-8", "replace").strip() or "clipboard write failed")
    return emit({"ok": True})


def agent_env():
    env = os.environ.copy()
    local = env.get("LOCALAPPDATA")
    alias = ntpath.join(local, "Microsoft", "WindowsApps") if local else ""
    paths = []
    for entry in env.get("PATH", "").split(";"):
        entry = entry.strip().strip('"')
        if entry and ntpath.normcase(ntpath.normpath(entry)) != ntpath.normcase(ntpath.normpath(alias)):
            paths.append(entry)
    if env.get("APPDATA"):
        npm = ntpath.join(env["APPDATA"], "npm")
        if npm not in paths:
            paths.append(npm)
    env["PATH"] = ";".join(paths)
    return env


def find_agent(name, env):
    # Avoid implicit Windows lookup in the (potentially untrusted) task directory.
    for folder in env["PATH"].split(";"):
        if ntpath.isabs(folder):
            for ext in (".exe", ".cmd", ".bat"):
                path = ntpath.join(folder, name + ext)
                if os.path.isfile(path):
                    return path
    return None


def agent_command(exe, args):
    if not exe.lower().endswith((".cmd", ".bat")):
        return [exe, *args]
    # Only fixed CLI switches reach cmd. Disable AutoRun and delayed expansion.
    if '"' in exe or '%' in exe:
        raise ValueError("unsafe shim path")
    cmd = ntpath.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    return subprocess.list2cmdline([cmd, "/d", "/v:off", "/s", "/c"]) + ' ""' + exe + '" ' + subprocess.list2cmdline(args) + '"'


def agent_cmd(argv):
    if len(argv) != 1:
        return fail("usage: agent <config.json>")
    path = Path(argv[0])
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return fail(exc)
    try:
        path.unlink()
    except OSError:
        pass
    name = str(cfg.get("agent") or "")
    prompt = str(cfg.get("prompt") or "")
    mode = str(cfg.get("mode") or "read")
    resume = bool(cfg.get("resume"))
    cwd = str(cfg.get("cwd") or os.getcwd())
    if name not in ("codex", "claude", "mcode"):
        return fail("unsupported agent: " + name)
    if not prompt.strip():
        return fail("empty prompt")
    if mode not in ("read", "edit") or (name == "mcode" and (mode != "edit" or resume)):
        return fail("unsupported agent mode")
    env = agent_env()
    exe = find_agent(name, env)
    if not exe:
        return fail(name + " not found in PATH")
    try:
        command = agent_command(exe, agent_args(name, mode, resume))
        # A finite UTF-8 input file supplies EOF even when the session stays open.
        with tempfile.TemporaryFile(dir=cwd) as source:
            source.write(prompt.encode("utf-8"))
            source.seek(0)
            return subprocess.run(command, cwd=cwd, env=env, stdin=source,
                                  creationflags=no_window_flags()).returncode
    except (OSError, ValueError) as exc:
        return fail(exc)


def agent_args(name, mode, resume):
    if name == "codex":
        args = ["exec", "--skip-git-repo-check", "--sandbox", "workspace-write" if mode == "edit" else "read-only",
                "-c", "approval_policy=never", "-c", "windows.sandbox=unelevated"]
        if resume:
            args += ["resume", "--last"]
        return args + ["-"]
    if name == "mcode":
        return ["exec", "--cwd", ".", "--permission", "smart", "--prompt-mode", "coding", "--output-format", "text"]
    args = ["-p", "--permission-mode", "acceptEdits" if mode == "edit" else "plan"]
    if resume:
        args += ["--continue"]
    return args


def main(argv):
    try:
        agent, argv = parse_options(argv)
    except ValueError as exc:
        return fail(exc)
    if not argv:
        return fail("usage")
    command, rest = argv[0], argv[1:]
    if command == "shot":
        return shot(agent, rest)
    if command == "input":
        return input_cmd(agent, rest)
    if command == "windows":
        return windows_cmd(rest)
    if command == "activate":
        return activate_cmd(agent, rest)
    if command == "clip-get":
        return clip_get(rest)
    if command == "clip-set":
        return clip_set(rest)
    if command == "agent":
        return agent_cmd(rest)
    return fail("unknown command")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        sys.exit(fail(type(exc).__name__ + ": " + str(exc)))
