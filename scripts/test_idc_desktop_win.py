#!/usr/bin/env python3
"""Checks of the pure logic of the Windows desktop helper (no Windows needed).

The capture and the input are done by the Rust agent (idc-agent.exe desktop shot|input):
the PowerShell parts can only be checked on a real PC. Here we pin the parts that
are easy to get wrong: the assembly of the PNG out of the raw capture of the agent,
the arguments of the input, the refusal of the agent while the owner is at the
keyboard, the dropped input with the diagnostics of the agent, the window ids and
the agent command lines.
"""
import contextlib
import io
import json
import os
import random
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import idc_desktop_win as W
from sites_linux_info import TerminalAgent


def idcrgb1(width, height, src_width, src_height, origin_x, origin_y, pixels):
    """The raw capture of the agent: the header line and the RGB rows."""
    header = "IDCRGB1\n%d %d %d %d %d %d\n" % (width, height, src_width, src_height, origin_x, origin_y)
    return header.encode("ascii") + pixels


def png_chunks(data):
    """The chunks of a PNG file: the kind and the payload of every chunk."""
    assert data.startswith(b"\x89PNG\r\n\x1a\n"), "the PNG signature"
    pos = 8
    chunks = []
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        kind = data[pos + 4:pos + 8]
        payload = data[pos + 8:pos + 8 + length]
        crc = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])[0]
        assert crc == zlib.crc32(kind + payload) & 0xFFFFFFFF, "the CRC of " + kind.decode()
        chunks.append((kind, payload))
        pos += 12 + length
    return chunks


def png_pixels(data):
    """The pixels of a PNG file with the filters 0 and 1 (None and Sub)."""
    chunks = png_chunks(data)
    header = dict(chunks)[b"IHDR"]
    width, height, depth, color, _, _, interlace = struct.unpack(">IIBBBBB", header)
    assert (depth, color, interlace) == (8, 2, 0), "8 bit RGB without an interlace"
    raw = zlib.decompress(b"".join(payload for kind, payload in chunks if kind == b"IDAT"))
    stride = width * 3
    pixels = bytearray()
    pos = 0
    for _ in range(height):
        kind = raw[pos]
        pos += 1
        row = bytearray(raw[pos:pos + stride])
        pos += stride
        if kind == 1:
            for index in range(3, stride):
                row[index] = (row[index] + row[index - 3]) & 0xFF
        elif kind != 0:
            raise AssertionError("unexpected filter: %d" % kind)
        pixels += row
    return width, height, bytes(pixels)


@contextlib.contextmanager
def stub_agent(result):
    """Replace the run of the agent and capture what the helper writes to stderr."""
    original = W.run_idc_agent
    W.run_idc_agent = lambda agent, args, timeout=60: result
    stream = io.StringIO()
    try:
        with contextlib.redirect_stderr(stream):
            yield stream
    finally:
        W.run_idc_agent = original


class TestRawCapture(unittest.TestCase):
    def test_the_header_is_parsed(self):
        data = idcrgb1(2, 1, 4, 2, -1920, 0, bytes(range(6)))
        meta, pixels = W.parse_idcrgb1(data)
        self.assertEqual(meta, {"width": 2, "height": 1, "src_width": 4, "src_height": 2,
                                "origin_x": -1920, "origin_y": 0})
        self.assertEqual(pixels, bytes(range(6)))

    def test_a_broken_capture_is_refused(self):
        for data in (b"NOPE\n1 1 1 1 0 0\n", b"IDCRGB1\n1 1 1 1 0 0\n", b"IDCRGB1\n1 1 1 1 0\n"):
            with self.assertRaises(ValueError):
                W.parse_idcrgb1(data)


class TestPng(unittest.TestCase):
    def test_the_png_has_the_signature_the_size_and_the_pixels(self):
        pixels = bytes((index * 7) % 256 for index in range(4 * 2 * 3))
        png = W.png_bytes(4, 2, pixels)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        kinds = [kind for kind, _ in png_chunks(png)]
        self.assertEqual(kinds[0], b"IHDR")
        self.assertEqual(kinds[-1], b"IEND")
        width, height, back = png_pixels(png)
        self.assertEqual((width, height), (4, 2))
        self.assertEqual(back, pixels)

    def test_the_filters_are_none_and_sub(self):
        pixels = bytes((index * 7) % 256 for index in range(4 * 2 * 3))
        png = W.png_bytes(4, 2, pixels)
        raw = zlib.decompress(dict(png_chunks(png))[b"IDAT"])
        self.assertEqual(raw[0], 0)
        self.assertEqual(raw[13], 1)

    def test_the_sub_filter_is_the_difference_to_the_left(self):
        row = bytes([10, 20, 30, 40, 50, 60])
        self.assertEqual(W.sub_filter(row), bytes([10, 20, 30, 30, 30, 30]))

    def test_a_wrong_size_is_refused(self):
        with self.assertRaises(ValueError):
            W.png_bytes(2, 2, bytes(6))


class TestInputArguments(unittest.TestCase):
    def test_the_mouse_actions_go_to_the_agent(self):
        for action in ("move", "click", "double_click", "right_click"):
            self.assertEqual(W.input_args([action, "10", "20"]),
                             ["desktop", "input", "--action", action, "--x", "10", "--y", "20"])

    def test_the_scroll_and_the_drag_go_to_the_agent(self):
        self.assertEqual(W.input_args(["scroll", "1", "2", "-3"]),
                         ["desktop", "input", "--action", "scroll", "--x", "1", "--y", "2", "--amount", "-3"])
        self.assertEqual(W.input_args(["drag", "1", "2", "3", "4"]),
                         ["desktop", "input", "--action", "drag", "--x", "1", "--y", "2", "--x2", "3", "--y2", "4"])

    def test_the_keys_and_the_text_go_to_the_agent(self):
        self.assertEqual(W.input_args(["keys", "ctrl+c"]),
                         ["desktop", "input", "--action", "key", "--key", "ctrl+c"])
        self.assertEqual(W.input_args(["text", "C:\\tmp\\a.txt"]),
                         ["desktop", "input", "--action", "text", "--text-file", "C:\\tmp\\a.txt"])

    def test_broken_arguments_are_refused(self):
        for argv in ([], ["click", "10"], ["nonsense"], ["keys"], ["keys", "a", "b"], ["text"]):
            with self.assertRaises(ValueError, msg=argv):
                W.input_args(argv)


class TestPause(unittest.TestCase):
    def test_the_pause_of_the_agent_is_the_refusal_of_the_service(self):
        with stub_agent((3, b"", b"IDC_PAUSED: owner is using the computer\n")) as stderr:
            code = W.input_cmd("idc-agent.exe", ["click", "10", "20"])
        self.assertEqual(code, W.PAUSE_EXIT)
        self.assertIn("IDC_PAUSED", stderr.getvalue())
        self.assertIn("owner is using the computer", stderr.getvalue())

    def test_a_failure_of_the_agent_is_reported(self):
        with stub_agent((2, b"", b"IDC_DESKTOP_FAILED no virtual screen\n")) as stderr:
            code = W.input_cmd("idc-agent.exe", ["click", "10", "20"])
        self.assertEqual(code, W.FAIL_EXIT)
        self.assertIn("no virtual screen", stderr.getvalue())

    def test_the_agent_is_required_for_the_input(self):
        with stub_agent((0, b"", b"")) as stderr:
            code = W.input_cmd("", ["click", "10", "20"])
        self.assertEqual(code, W.FAIL_EXIT)
        self.assertIn("no agent path", stderr.getvalue())


class TestDroppedInput(unittest.TestCase):
    """The agent refuses to say ok when Windows dropped the input (the exit code 4)."""

    def test_the_dropped_input_is_an_error_with_the_diag(self):
        diag = {"window_station": "Service-0x0-3e7$", "self": {"pid": 1234},
                "desktop": {"input_desktop": "Default", "thread_desktop": "Default"}}
        payload = json.dumps({"ok": False, "error": "IDC_INPUT_DROPPED: Windows dropped the synthetic input",
                              "diag": diag}).encode()
        with stub_agent((4, payload, b"IDC_INPUT_DROPPED: Windows dropped the synthetic input\n")) as stderr:
            code = W.input_cmd("idc-agent.exe", ["click", "10", "20"])
        self.assertEqual(code, W.DROPPED_EXIT)
        text = stderr.getvalue()
        self.assertIn("IDC_INPUT_DROPPED", text)
        # The reason must be visible: the window station and the desktops of the agent.
        self.assertIn("window_station", text)
        self.assertIn("Service-0x0-3e7$", text)
        self.assertIn("diag", text)

    def test_the_diag_of_the_agent_goes_with_the_result(self):
        payload = json.dumps({"ok": True, "diag": {"window_station": "WinSta0"}}).encode()
        with stub_agent((0, payload, b"")):
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                code = W.input_cmd("idc-agent.exe", ["click", "10", "20"])
        self.assertEqual(code, 0)
        data = json.loads(stdout.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(data["diag"]["window_station"], "WinSta0")

    def test_an_old_agent_without_the_diag_still_works(self):
        with stub_agent((0, b"{\"ok\":true}", b"")):
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                code = W.input_cmd("idc-agent.exe", ["click", "10", "20"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout.getvalue()), {"ok": True})


@contextlib.contextmanager
def stub_windows(windows):
    """The list of the windows without PowerShell: only the plumbing is under test here."""
    original = W.window_data
    W.window_data = lambda: {"windows": list(windows)}
    try:
        yield
    finally:
        W.window_data = original


class TestActivate(unittest.TestCase):
    """The activation of a window goes through the agent (C219).

    The PowerShell path had its own check of the owner: it did not know about the input
    of the agent itself and refused every activation with IDC_PAUSED.
    """

    def test_the_activation_goes_to_the_agent(self):
        calls = []
        original = W.run_idc_agent
        W.run_idc_agent = lambda agent, args, timeout=60: (calls.append(list(args)),
                                                           (0, b'{"ok":true,"diag":{}}', b""))[1]
        try:
            with stub_windows([{"id": "{abc}", "hwnd": 12345, "title": "Paint"}]):
                with contextlib.redirect_stdout(io.StringIO()) as stdout:
                    code = W.activate_cmd("idc-agent.exe", ["{abc}"])
        finally:
            W.run_idc_agent = original
        self.assertEqual(code, 0)
        self.assertEqual(calls, [["desktop", "activate", "--hwnd", "12345"]])
        self.assertTrue(json.loads(stdout.getvalue())["ok"])

    def test_powershell_does_not_activate_the_window(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("the activation must not go through PowerShell")
        original_powershell = W.powershell
        original = W.run_idc_agent
        W.powershell = forbidden
        W.run_idc_agent = lambda agent, args, timeout=60: (0, b'{"ok":true}', b"")
        try:
            with stub_windows([{"id": "{abc}", "hwnd": 12345, "title": "Paint"}]):
                with contextlib.redirect_stdout(io.StringIO()):
                    code = W.activate_cmd("idc-agent.exe", ["{abc}"])
        finally:
            W.powershell = original_powershell
            W.run_idc_agent = original
        self.assertEqual(code, 0)

    def test_an_unknown_window_is_refused(self):
        with stub_windows([{"id": "{abc}", "hwnd": 12345, "title": "Paint"}]):
            code = W.activate_cmd("idc-agent.exe", ["{other}"])
        self.assertEqual(code, W.FAIL_EXIT)

    def test_the_agent_is_required(self):
        with stub_windows([{"id": "{abc}", "hwnd": 12345, "title": "Paint"}]):
            code = W.activate_cmd("", ["{abc}"])
        self.assertEqual(code, W.FAIL_EXIT)

    def test_the_pause_of_the_agent_is_the_refusal_of_the_service(self):
        with stub_agent((3, b"", b"IDC_PAUSED: owner is using the computer\n")) as stderr:
            with stub_windows([{"id": "{abc}", "hwnd": 12345, "title": "Paint"}]):
                code = W.activate_cmd("idc-agent.exe", ["{abc}"])
        self.assertEqual(code, W.PAUSE_EXIT)
        self.assertIn("IDC_PAUSED", stderr.getvalue())

    def test_the_focus_failure_is_reported_with_the_reason(self):
        payload = json.dumps({"ok": False,
                              "error": "IDC_FOCUS_FAILED: keyboard would go to Terminal",
                              "diag": {"foreground": {"window": "Terminal"}}}).encode()
        with stub_agent((4, payload, b"IDC_FOCUS_FAILED: keyboard would go to Terminal\n")) as stderr:
            with stub_windows([{"id": "{abc}", "hwnd": 12345, "title": "Paint"}]):
                code = W.activate_cmd("idc-agent.exe", ["{abc}"])
        self.assertEqual(code, W.DROPPED_EXIT)
        text = stderr.getvalue()
        self.assertIn("IDC_FOCUS_FAILED", text)
        self.assertIn("Terminal", text)


class TestNoConsoleWindow(unittest.TestCase):
    """No child process may open a console window (C219).

    On Windows 11 the default console host is Windows Terminal: the window of the new
    console takes the focus from the window of the owner and the keyboard of the agent
    goes to the terminal instead of the window it clicked into.
    """

    def test_the_flag_matches_the_platform(self):
        expected = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        self.assertEqual(W.no_window_flags(), expected)

    def test_the_agent_is_started_without_a_console_window(self):
        captured = {}
        original = subprocess.run

        def fake_run(argv, **kwargs):
            captured.update(kwargs)
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        subprocess.run = fake_run
        try:
            code, out, err = W.run_idc_agent("idc-agent.exe", ["desktop", "shot"])
        finally:
            subprocess.run = original
        self.assertEqual(code, 0)
        self.assertIn("creationflags", captured)
        self.assertEqual(captured["creationflags"], W.no_window_flags())

    def test_powershell_is_started_without_a_console_window(self):
        source = Path(W.__file__).read_text("utf-8")
        self.assertIn("creationflags=no_window_flags()", source)

    def test_the_agent_of_the_device_service_has_no_console_window(self):
        import sites_linux_info as S
        source = Path(S.__file__).read_text("utf-8")
        self.assertIn("creationflags=P.NO_WINDOW_FLAGS", source)


class TestShot(unittest.TestCase):
    def capture_agent(self, calls, pixels_for):
        """A stub of the agent: it writes the raw capture and answers with the JSON line."""
        def run(agent, args, timeout=60):
            calls.append(list(args))
            width = int(args[args.index("--max-width") + 1])
            height = width
            out = Path(args[args.index("--out") + 1])
            out.write_bytes(idcrgb1(width, height, width * 2, height * 2, 0, 0, pixels_for(width, height)))
            info = {"width": width, "height": height, "src_width": width * 2, "src_height": height * 2,
                    "origin_x": 0, "origin_y": 0}
            return 0, json.dumps(info).encode(), b""
        return run

    def test_the_png_is_built_out_of_the_capture_of_the_agent(self):
        calls = []
        pixels = bytes((index * 11) % 256 for index in range(64 * 64 * 3))
        original = W.run_idc_agent
        W.run_idc_agent = self.capture_agent(calls, lambda width, height: pixels[:width * height * 3])
        try:
            with tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / "shot.png"
                with contextlib.redirect_stdout(io.StringIO()) as stdout:
                    code = W.shot("idc-agent.exe", [str(target), "64"])
                self.assertEqual(code, 0)
                data = json.loads(stdout.getvalue())
                self.assertEqual(data["mime"], "image/png")
                self.assertEqual(data["width"], 64)
                width, height, back = png_pixels(target.read_bytes())
                self.assertEqual((width, height), (64, 64))
                self.assertEqual(back, pixels[:64 * 64 * 3])
                self.assertEqual(calls[0][:2], ["desktop", "shot"])
        finally:
            W.run_idc_agent = original

    def test_the_width_is_reduced_when_the_png_does_not_fit(self):
        calls = []
        random_source = random.Random(7)
        original_agent = W.run_idc_agent
        original_limit = W.MAX_PNG_BYTES
        original_widths = W.SHOT_WIDTHS
        W.run_idc_agent = self.capture_agent(calls, lambda width, height: random_source.randbytes(width * height * 3))
        W.MAX_PNG_BYTES = 5000
        W.SHOT_WIDTHS = (64, 32, 16)
        try:
            with tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / "shot.png"
                with contextlib.redirect_stdout(io.StringIO()):
                    code = W.shot("idc-agent.exe", [str(target), "64"])
                self.assertEqual(code, 0)
                widths = [int(call[call.index("--max-width") + 1]) for call in calls]
                self.assertEqual(widths, [64, 32])
                width, _, _ = png_pixels(target.read_bytes())
                self.assertEqual(width, 32)
        finally:
            W.run_idc_agent = original_agent
            W.MAX_PNG_BYTES = original_limit
            W.SHOT_WIDTHS = original_widths

    def test_the_raw_capture_is_removed(self):
        calls = []
        original = W.run_idc_agent
        W.run_idc_agent = self.capture_agent(calls, lambda width, height: bytes(width * height * 3))
        try:
            with tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / "shot.png"
                with contextlib.redirect_stdout(io.StringIO()):
                    W.shot("idc-agent.exe", [str(target), "32"])
                self.assertEqual(sorted(p.name for p in Path(directory).iterdir()), ["shot.png"])
        finally:
            W.run_idc_agent = original


class TestWindowId(unittest.TestCase):
    def test_id_is_a_uuid_like_braced_string(self):
        value = W.window_id(123456)
        self.assertTrue(re.fullmatch(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}", value), value)

    def test_id_is_stable_per_handle(self):
        self.assertEqual(W.window_id(99), W.window_id(99))
        self.assertNotEqual(W.window_id(99), W.window_id(100))


class TestAgentArgs(unittest.TestCase):
    def test_agent_modes(self):
        for mode, sandbox in (("read", "read-only"), ("edit", "workspace-write")):
            self.assertEqual(W.agent_args("codex", mode, True),
                             ["exec", "--skip-git-repo-check", "--sandbox", sandbox,
                              "-c", "approval_policy=never", "-c", "windows.sandbox=unelevated",
                              "resume", "--last", "-"])
        self.assertEqual(W.agent_args("claude", "read", False), ["-p", "--permission-mode", "plan"])
        self.assertEqual(W.agent_args("claude", "edit", True), ["-p", "--permission-mode", "acceptEdits", "--continue"])
        self.assertEqual(W.agent_args("mcode", "edit", False),
                         "exec --cwd . --permission smart --prompt-mode coding --output-format text".split())

    def test_versions_from_npm_and_stderr(self):
        import runpy
        probe = str(Path(W.__file__).with_name("idc_health_probe_win.py"))
        env = {"APPDATA": r"C:\User Data", "PATH": r"C:\Tools"}
        def installed(path):
            return path in [rf"C:\User Data\npm\{name}.cmd" for name in ("codex", "claude", "mcode")]
        def version(command, **kw):
            self.assertIn(r'"C:\User Data\npm', command)
            self.assertTrue(command.endswith('.cmd" --version"'))
            self.assertEqual(kw["stdin"], subprocess.DEVNULL)
            return subprocess.CompletedProcess(command, 0, "", "1.2.3\nextra")
        output = io.StringIO()
        output.reconfigure = lambda **kw: None
        with patch.dict(os.environ, env, clear=True), patch.object(sys, "argv", [probe, "agents"]), \
                patch("os.path.isfile", installed), patch.object(subprocess, "run", version), \
                contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as result:
            runpy.run_path(probe)
        self.assertEqual(result.exception.code, 0)
        self.assertEqual(output.getvalue().splitlines(), ["codex 1.2.3", "claude 1.2.3", "mcode 1.2.3"])

    def test_agent_path_and_prompt(self):
        env = {"APPDATA": r"C:\Roaming", "LOCALAPPDATA": r"C:\Local",
               "PATH": r'C:\Tools;"c:\local\Microsoft\WindowsApps\"'}
        prompt = 'тест & "%PATH%" | echo\n!'
        with tempfile.TemporaryDirectory() as cwd, patch.dict(os.environ, env, clear=True):
            cfg = Path(cwd) / "cfg.json"
            for name in ("codex", "claude", "mcode"):
                cfg.write_text(json.dumps(dict(agent=name, prompt=prompt, cwd=cwd, mode="edit")))
                def run(command, **kw):
                    self.assertNotIn(prompt, str(command))
                    self.assertNotIn(cwd, str(command))
                    self.assertEqual(kw["stdin"].read(), prompt.encode())
                    self.assertEqual(kw["cwd"], cwd)
                    self.assertEqual(kw["env"]["PATH"], r"C:\Tools;C:\Roaming\npm")
                    return subprocess.CompletedProcess(command, 0)
                with patch.object(W, "find_agent", return_value=name+".cmd"), patch.object(subprocess, "run", run):
                    self.assertEqual(W.agent_cmd([str(cfg)]), 0)
                self.assertFalse(cfg.exists())
                self.assertEqual(os.environ["PATH"], env["PATH"])


class TestOptions(unittest.TestCase):
    def test_the_agent_path_may_stand_before_the_command(self):
        self.assertEqual(W.parse_options(["--agent", "C:\\idc-agent.exe", "shot", "a.png"]),
                         ("C:\\idc-agent.exe", ["shot", "a.png"]))
        self.assertEqual(W.parse_options(["--agent=C:\\idc-agent.exe", "input", "click", "1", "2"]),
                         ("C:\\idc-agent.exe", ["input", "click", "1", "2"]))
        self.assertEqual(W.parse_options(["windows"]), ("", ["windows"]))


class TestPowerShellLiterals(unittest.TestCase):
    def test_quotes_are_doubled(self):
        self.assertEqual(W.ps_str("a'b"), "'a''b'")
        self.assertEqual(W.ps_str("C:\\Users\\Bob"), "'C:\\Users\\Bob'")

    def test_guard_block_is_placed_after_the_user32_types(self):
        head = W.ps_head(guard=True)
        self.assertLess(head.index("Add-Type @'"), head.index("GetLastInputInfo"))
        self.assertIn("IDC_PAUSED", head)
        self.assertIn(str(W.IDLE_LIMIT_MS), head)

    def test_the_input_api_of_user32_is_gone(self):
        """The mouse and the keyboard of user32 were the reason of the AMSI block."""
        self.assertNotIn("mouse_event", W.CS)
        self.assertNotIn("keybd_event", W.CS)
        self.assertNotIn("SetCursorPos", W.CS)


class StubAgent(TerminalAgent):
    """Real TerminalAgent methods with a stubbed Rust agent: only the Windows plumbing is checked here."""

    def __init__(self, directory, outputs=None):
        TerminalAgent.__new__(TerminalAgent)  # no Rust agent: the service start is not under test here
        self.data = Path(directory)
        self.data.mkdir(parents=True, exist_ok=True)
        self.screen = None
        self.win_origin = (0, 0)
        self.gui_tools = {}
        self.root = self.data
        self.agent = "idc-agent.exe"
        self.calls = []
        self.outputs = list(outputs or [])

    def _run(self, command, background, timeout_ms=2500, cwd=None):
        self.calls.append({"command": command, "background": background, "cwd": cwd})
        if self.outputs:
            return self.outputs.pop(0)
        return {"exit_code": 0, "output": "", "stderr": "", "truncated": False}


class TestParentWindowsPlumbing(unittest.TestCase):
    def test_input_without_screenshot_asks_for_one(self):
        with tempfile.TemporaryDirectory() as directory:
            agent = StubAgent(directory)
            result = agent._win_input({"action": "click", "x": 10, "y": 10})
            self.assertEqual(result["exit_code"], 64)
            self.assertIn("IDC_NEED_SCREENSHOT", result["stderr"])
            self.assertEqual(agent.calls, [])

    def test_input_maps_screenshot_pixels_to_screen_pixels(self):
        with tempfile.TemporaryDirectory() as directory:
            agent = StubAgent(directory)
            agent.screen = (1920, 1080, 1280, 720)
            agent.win_origin = (0, 0)
            agent._win_input({"action": "click", "x": 640, "y": 360})
            agent._win_input({"action": "drag", "x": 0, "y": 0, "x2": 1279, "y2": 719})
            agent._win_input({"action": "scroll", "x": 1279, "y": 719, "amount": -3})
            self.assertIn("input click 960 540", agent.calls[0]["command"])
            self.assertIn("input drag 0 0 1919 1079", agent.calls[1]["command"])
            self.assertIn("input scroll 1919 1079 -3", agent.calls[2]["command"])

    def test_the_path_of_the_agent_goes_to_the_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            agent = StubAgent(directory)
            agent.screen = (1920, 1080, 1280, 720)
            agent._win_input({"action": "click", "x": 10, "y": 10})
            self.assertIn("--agent idc-agent.exe", agent.calls[0]["command"])

    def test_input_keeps_the_virtual_screen_origin(self):
        with tempfile.TemporaryDirectory() as directory:
            agent = StubAgent(directory)
            agent.screen = (1920, 1080, 960, 540)
            agent.win_origin = (-1920, 0)
            agent._win_input({"action": "right_click", "x": 0, "y": 0})
            self.assertIn("input right_click -1920 0", agent.calls[0]["command"])

    def test_pause_of_the_helper_is_a_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            agent = StubAgent(directory, [{"exit_code": 75, "output": "",
                                           "stderr": "IDC_PAUSED: owner is using the computer (paused 5 s after the last human input)\n",
                                           "truncated": False}])
            result = agent._win_input({"action": "keys", "keys": "enter"})
            self.assertEqual(result["exit_code"], 75)
            self.assertEqual(result["output"], "")
            self.assertIn("owner is using the computer", result["stderr"])

    def test_screenshot_returns_blob_and_meta_like_linux(self):
        with tempfile.TemporaryDirectory() as directory:
            agent = StubAgent(directory)
            def run(command, background, timeout_ms=2500, cwd=None):
                agent.calls.append({"command": command})
                target = Path(command.split()[-1])
                target.write_bytes(b"\x89PNG\r\n\x1a\npng-bytes")
                return {"exit_code": 0,
                        "output": json.dumps({"mime": "image/png", "width": 1280, "height": 720,
                                              "original_width": 1920, "original_height": 1080,
                                              "origin_x": -1920, "origin_y": 0}),
                        "stderr": "", "truncated": False}
            agent._run = run
            result = agent._win_shot()
            self.assertEqual(sorted(result), ["_blob", "meta"])
            self.assertEqual(result["meta"], {"mime": "image/png", "width": 1280, "height": 720})
            self.assertEqual(agent.screen, (1920, 1080, 1280, 720))
            self.assertEqual(agent.win_origin, (-1920, 0))
            self.assertEqual(list((Path(directory) / "shots").iterdir()), [])

    def test_window_list_adds_image_rect_in_screenshot_pixels(self):
        with tempfile.TemporaryDirectory() as directory:
            agent = StubAgent(directory)
            agent.screen = (1920, 1080, 1280, 720)
            agent.win_origin = (0, 0)
            agent.outputs = [{"exit_code": 0,
                              "output": json.dumps({"screen": {"logical_width": 1920, "logical_height": 1080},
                                                    "windows": [{"id": "{x}", "title": "k", "app": "k", "x": 246, "y": 74,
                                                                 "width": 929, "height": 601, "minimized": False}]}),
                              "stderr": "", "truncated": False}]
            result = agent._win_desktop("idc_window_list", {})
            window = json.loads(result["output"])["windows"][0]
            self.assertEqual(window["image_rect"], [164, 49, 619, 401])

    def test_agent_start_runs_in_the_task_folder_and_keeps_the_prompt_out_of_the_command_line(self):
        with tempfile.TemporaryDirectory() as directory:
            agent = StubAgent(directory)
            (Path(directory) / "proj").mkdir()
            agent.outputs = [{"exit_code": None, "output": "", "stderr": "", "truncated": False,
                              "running": True, "session_id": "s-" + "0" * 32}]
            agent._win_agent_start({"agent": "codex", "prompt": "do $(id) & more", "workdir": "proj"})
            call = agent.calls[0]
            self.assertTrue(call["background"])
            self.assertEqual(call["cwd"], str(Path(directory) / "proj"))
            self.assertIn("agent", call["command"])
            self.assertNotIn("do $(id) & more", call["command"])
            config = json.loads([p for p in (Path(directory) / "win").iterdir()][0].read_text("utf-8"))
            self.assertEqual(config["prompt"], "do $(id) & more")
            self.assertEqual(config["agent"], "codex")




class BatchTests(unittest.TestCase):
    def test_origin_and_drag(self):
        action=dict(action="drag",x=0,y=0,x2=99,y2=49)
        self.assertEqual(W.batch_action(action,(200,100,100,50),(-100,5)),
                         dict(action="drag",x=-100,y=5,x2=99,y2=104))

    def test_batch_stops_before_second_permit(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            helper=Path(directory)/"fake-agent"
            helper.write_text("#!/usr/bin/python3\nprint('READY 0',flush=True)\nassert input()=='GO 0'\nprint('READY 1',flush=True)\ninput()\n")
            helper.chmod(0o700)
            self.assertEqual(W.run_batch(str(helper),"unused",2,iter([True,False]).__next__,{}),
                             {"index":1,"error":"IDC_STOPPED"})

if __name__ == "__main__":
    unittest.main()
