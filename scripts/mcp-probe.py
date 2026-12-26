#!/usr/bin/env python3
"""Скриптовый MCP-клиент для фактической проверки idc-agent по stdio.

Только стандартная библиотека Python. Скрипт запускает агент как дочерний процесс,
выполняет рукопожатие MCP, вызывает инструменты и проверяет результат.
Это проверка протокола и политики, а не проверка клиентов Claude Code / Codex:
их должен проверить владелец на своих машинах.

Использование:
    python3 scripts/mcp-probe.py --agent target/release/idc-agent
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

PROTOCOL = "2025-11-25"
EXPECTED_TOOLS = {
    "idc_read_file", "idc_write_file", "idc_edit_file", "idc_list_dir", "idc_search",
    "idc_move", "idc_file_info", "idc_run", "idc_process_output", "idc_process_input",
    "idc_kill", "idc_list_sessions", "idc_system_info", "idc_list_processes",
    "idc_list_devices",
}


class Client:
    """Минимальный клиент MCP поверх stdio: JSON-RPC по строкам."""

    def __init__(self, cmd, env):
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            bufsize=1,
        )
        self.next_id = 0

    def request(self, method, params=None):
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read()
            raise RuntimeError(f"сервер закрыл соединение на {method}: {err}")
        resp = json.loads(line)
        if "error" in resp:
            raise RuntimeError(f"{method}: {resp['error']}")
        return resp["result"]

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def initialize(self):
        result = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "idc-probe", "version": "1.0"},
            },
        )
        self.notify("notifications/initialized", {})
        return result

    def tools(self):
        return self.request("tools/list", {})["tools"]

    def call(self, name, arguments):
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        text = "\n".join(
            block.get("text", "") for block in result.get("content", []) if block.get("type") == "text"
        )
        return bool(result.get("isError", False)), text

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


class Checks:
    def __init__(self):
        self.failed = 0
        self.total = 0

    def check(self, name, ok, detail=""):
        self.total += 1
        if ok:
            print(f"PASS  {name}")
        else:
            self.failed += 1
            print(f"FAIL  {name}: {detail}")

    def starts_with(self, name, text, prefix):
        self.check(name, text.startswith(prefix), f"ожидался код {prefix}, получено: {text[:200]}")


def write_config(path, root, trusted):
    if trusted:
        body = f'''
profile = "trusted"
roots = ["{root}"]
policy_default = "deny"
shell_enabled = true

[policy.tools]
idc_list_dir = "allow"
idc_read_file = "allow"
idc_write_file = "allow"
idc_edit_file = "allow"
idc_move = "allow"
idc_file_info = "allow"
idc_search = "allow"
idc_run = "allow"
idc_kill = "allow"
idc_list_sessions = "allow"
'''
    else:
        body = f'''
profile = "restricted"
roots = ["{root}"]
policy_default = "deny"

[policy.tools]
idc_list_dir = "allow"
idc_read_file = "allow"
idc_file_info = "allow"
idc_search = "allow"
idc_list_sessions = "allow"
'''
    with open(path, "w", encoding="utf-8") as f:
        f.write(body)


def agent_env(data_dir):
    env = dict(os.environ)
    env["IDC_DATA_DIR"] = data_dir
    env["IDC_STATE_DIR"] = os.path.join(data_dir, "state")
    return env


def start(agent, config, data_dir):
    client = Client([agent, "mcp", "--config", config], agent_env(data_dir))
    info = client.initialize()
    return client, info


def run_cli(agent, args, data_dir):
    result = subprocess.run(
        [agent] + args, env=agent_env(data_dir), capture_output=True, text=True, timeout=30
    )
    return result.returncode, result.stdout, result.stderr

def main():
    parser = argparse.ArgumentParser(description="Проверка idc-agent по MCP stdio")
    parser.add_argument("--agent", required=True, help="путь к исполняемому файлу idc-agent")
    args = parser.parse_args()

    checks = Checks()
    base = tempfile.mkdtemp(prefix="idc-probe-")
    root = os.path.join(base, "workspace")
    outside = os.path.join(base, "outside")
    data_ro = os.path.join(base, "data-ro")
    data_tr = os.path.join(base, "data-trusted")
    for d in (root, outside, data_ro, data_tr):
        os.makedirs(d, exist_ok=True)
    os.chmod(data_ro, 0o700)
    os.chmod(data_tr, 0o700)

    with open(os.path.join(root, "hello.txt"), "w", encoding="utf-8") as f:
        f.write("hello from probe\n")
    with open(os.path.join(outside, "secret.txt"), "w", encoding="utf-8") as f:
        f.write("outside secret\n")
    os.symlink(os.path.join(outside, "secret.txt"), os.path.join(root, "link-outside"))

    ro_config = os.path.join(base, "readonly.toml")
    tr_config = os.path.join(base, "trusted.toml")
    write_config(ro_config, root, trusted=False)
    write_config(tr_config, root, trusted=True)

    # --- ограниченный профиль: чтение и отрицательные проверки ---
    client, info = start(args.agent, ro_config, data_ro)
    checks.check("initialize: версия протокола", info.get("protocolVersion") == PROTOCOL, str(info))
    checks.check("initialize: имя сервера", info.get("serverInfo", {}).get("name") == "idc-agent", str(info))

    names = {t["name"] for t in client.tools()}
    checks.check("tools/list: полный набор", EXPECTED_TOOLS <= names, f"нет: {sorted(EXPECTED_TOOLS - names)}")

    is_err, text = client.call("idc_list_dir", {"path": root})
    checks.check("idc_list_dir", (not is_err) and "hello.txt" in text, text[:200])

    is_err, text = client.call("idc_read_file", {"path": os.path.join(root, "hello.txt")})
    checks.check("idc_read_file", (not is_err) and "hello from probe" in text, text[:200])

    is_err, text = client.call("idc_file_info", {"path": os.path.join(root, "hello.txt"), "with_hash": True})
    checks.check("idc_file_info", (not is_err) and len(json.loads(text).get("sha256", "")) == 64, text[:200])

    is_err, text = client.call("idc_write_file", {"path": os.path.join(root, "x.txt"), "content": "x"})
    checks.starts_with("idc_write_file запрещён", text, "policy_denied:")
    checks.check("файл не создан", not os.path.exists(os.path.join(root, "x.txt")))

    is_err, text = client.call("idc_run", {"command": "echo probe-secret-command"})
    checks.starts_with("idc_run запрещён", text, "policy_denied:")

    is_err, text = client.call("idc_read_file", {"path": "/etc/passwd"})
    checks.starts_with("путь вне корня", text, "path_denied:")

    is_err, text = client.call("idc_read_file", {"path": os.path.join(root, "link-outside")})
    checks.starts_with("симлинк наружу", text, "path_denied:")

    is_err, text = client.call("idc_read_file", {"path": os.path.join(root, "hello.txt"), "offset": "abc"})
    checks.starts_with("неверный тип аргумента", text, "invalid_args:")

    is_err, text = client.call("idc_nope", {})
    checks.starts_with("неизвестный инструмент", text, "invalid_args:")

    client.close()
    checks.check("процесс завершился после закрытия соединения", client.proc.returncode is not None)

    # --- доверенный профиль: запись, shell, конфликт по хешу ---
    client, _ = start(args.agent, tr_config, data_tr)

    target = os.path.join(root, "written.txt")
    is_err, text = client.call("idc_write_file", {"path": target, "content": "one"})
    checks.check("idc_write_file", (not is_err) and os.path.exists(target), text[:200])
    checks.check("содержимое записано", open(target, encoding="utf-8").read() == "one")

    is_err, text = client.call(
        "idc_write_file", {"path": target, "content": "two", "expected_sha256": "0" * 64}
    )
    checks.starts_with("конфликт по expected_sha256", text, "conflict:")
    checks.check("файл не изменён при конфликте", open(target, encoding="utf-8").read() == "one")

    is_err, text = client.call(
        "idc_edit_file", {"path": target, "old_string": "one", "new_string": "two"}
    )
    checks.check("idc_edit_file", (not is_err) and open(target, encoding="utf-8").read() == "two", text[:200])

    is_err, text = client.call("idc_run", {"command": "echo probe-ok"})
    checks.check("idc_run", (not is_err) and "probe-ok" in text, text[:200])

    is_err, text = client.call(
        "idc_run", {"command": "echo $$ > bg.pid; sleep 30", "cwd": root, "background": True}
    )
    session_id = json.loads(text).get("session_id") if not is_err else None
    checks.check("фоновая сессия запущена", session_id is not None, text[:200])
    if session_id:
        is_err, text = client.call("idc_kill", {"session_id": session_id})
        checks.check("idc_kill", not is_err, text[:200])

    # --- аварийная остановка ---
    code, out, err = run_cli(args.agent, ["stop", "--config", tr_config], data_tr)
    checks.check("idc-agent stop", code == 0, err[:200])
    time.sleep(1.0)
    is_err, text = client.call("idc_list_dir", {"path": root})
    checks.starts_with("вызов при остановке", text, "stopped:")
    code, out, err = run_cli(args.agent, ["resume", "--config", tr_config], data_tr)
    checks.check("idc-agent resume", code == 0, err[:200])
    is_err, text = client.call("idc_list_dir", {"path": root})
    checks.check("вызов после снятия остановки", not is_err, text[:200])

    code, out, err = run_cli(args.agent, ["doctor", "--config", tr_config], data_tr)
    try:
        doctor = json.loads(out)
        checks.check("doctor: ok", code == 0 and doctor.get("ok") is True, out[:200])
        checks.check("doctor: профиль", doctor.get("profile") == "trusted", out[:200])
        checks.check("doctor: предупреждение о полномочиях", bool(doctor.get("warnings")), out[:200])
    except json.JSONDecodeError:
        checks.check("doctor: JSON", False, out[:200] + err[:200])

    client.close()

    # --- журнал аудита ---
    audit_path = os.path.join(data_tr, "audit.jsonl")
    events = []
    if os.path.exists(audit_path):
        with open(audit_path, encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()]
    intents = {e["request_id"] for e in events if e.get("phase") == "intent"}
    results = {e["request_id"] for e in events if e.get("phase") == "result"}
    checks.check("журнал: есть события", len(events) > 0, audit_path)
    checks.check("журнал: у каждого намерения есть результат", intents == results, f"{len(intents)} / {len(results)}")
    raw = open(audit_path, encoding="utf-8").read() if os.path.exists(audit_path) else ""
    checks.check("журнал: текст команды не записан", "probe-secret-command" not in raw and "probe-ok" not in raw)
    checks.check("журнал: содержимое файла не записано", "hello from probe" not in raw)

    print()
    print(f"Проверок: {checks.total}, ошибок: {checks.failed}")
    print(f"Рабочий каталог: {base}")
    sys.exit(1 if checks.failed else 0)


if __name__ == "__main__":
    main()
