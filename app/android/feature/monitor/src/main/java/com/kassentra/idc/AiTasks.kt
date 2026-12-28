package com.kassentra.idc

import android.content.Context
import android.util.Base64
import com.kassentra.idc.core.design.R

/** A long AI task on a machine (A2.3): an agent run in its own tmux session, log and exit code in the state folder. */
data class AiTask(
    val id: String, val agent: String, val dir: String, val work: String, val started: Long,
    val exit: String?, val running: Boolean, val tail: List<String>, val changes: List<String>, val copy: Boolean,
)

/**
 * Start / list / stop / review AI tasks over SSH. Everything lives on the machine:
 * ~/.local/state/kassentra-idc/tasks/<id>.{meta,prompt,run,log,exit}. With "separate copy" the agent works in a git
 * worktree on its own branch ai/<id>, so nothing reaches the working tree until the owner has looked at the changes.
 * Claude: `claude -p` with edits allowed and dangerous shell commands denied; Codex: `codex exec` in the workspace sandbox;
 * MiniMax: `mcode exec`. All three run behind the guard shims (assets/ai-guard.sh): no sudo, power, disks, package
 * managers, git push or recursive deletes outside the task folder.
 */
object AiTasks {
    private const val ST = "\$HOME/.local/state/kassentra-idc/tasks"
    private fun q(s: String) = "'" + s.replace("'", "'\\''") + "'"
    private fun b64(s: String) = Base64.encodeToString(s.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)

    /** Readable progress for Claude's stream-json: text, tool calls, final result. */
    private val CLAUDE_FMT = """
import sys, json
for line in sys.stdin:
    try: e = json.loads(line)
    except Exception: print(line.rstrip(), flush=True); continue
    t = e.get("type")
    if t == "assistant":
        for c in e.get("message", {}).get("content", []):
            if c.get("type") == "text" and c.get("text", "").strip(): print(c["text"].strip(), flush=True)
            elif c.get("type") == "tool_use":
                i = c.get("input", {}); arg = i.get("file_path") or i.get("path") or i.get("pattern") or i.get("command") or ""
                print("> " + c.get("name", "tool") + " " + str(arg)[:160], flush=True)
    elif t == "result":
        print("__RESULT__" % {"w": ("__DONE__" if not e.get("is_error") else "__ERR__"), "n": e.get("num_turns", "?")}, flush=True)
""".trimIndent()

    /** The last line of the log of Claude: the words are the ones of the interface language. */
    private fun claudeFmt(): String = CLAUDE_FMT
        .replace("__DONE__", str(R.string.task_log_done))
        .replace("__ERR__", str(R.string.task_log_error))
        .replace("__RESULT__", str(R.string.task_log_result).replace("%1\$s", "%(w)s").replace("%2\$d", "%(n)s"))

    suspend fun start(context: Context, deviceId: String, agent: String, dir: String, prompt: String, copy: Boolean): String {
        val id = java.text.SimpleDateFormat("MMdd-HHmmss", java.util.Locale.US).format(java.util.Date())
        val guard = context.assets.open("ai-guard.sh").use { String(it.readBytes(), Charsets.UTF_8) }
        val cmd = when (agent) {
            "claude" -> "claude -p --permission-mode acceptEdits --disallowedTools 'Bash(sudo *),Bash(su *),Bash(git push *),Bash(git reset --hard *),Bash(apt *),Bash(apt-get *),Bash(reboot *),Bash(shutdown *)' --output-format stream-json --verbose \"\$(cat \"\$ST/$id.prompt\")\" < /dev/null | python3 -u \"\$ST/$id.fmt\""
            "codex" -> "codex exec -s workspace-write --skip-git-repo-check \"\$(cat \"\$ST/$id.prompt\")\" < /dev/null"
            // MiniMax Code: one run without the TUI; "smart" lets it edit the project and asks no questions (none can be answered here).
            "minimax" -> "mcode exec --cwd . --permission smart --prompt-mode coding --output-format text \"\$(cat \"\$ST/$id.prompt\")\" < /dev/null"
            else -> throw RemoteError(str(R.string.task_error_agent, agent))
        }
        val script = """
set -e
ST="$ST"; mkdir -p "${'$'}ST"; ID=${q(id)}; DIR=${q(dir)}
cd "${'$'}DIR"
WORK="${'$'}DIR"
if [ ${if (copy) 1 else 0} = 1 ]; then
  TOP=${'$'}(git rev-parse --show-toplevel)
  WORK="${'$'}HOME/.local/state/kassentra-idc/worktrees/${'$'}ID"
  mkdir -p "${'$'}(dirname "${'$'}WORK")"
  git -C "${'$'}TOP" worktree add -q -b "ai/${'$'}ID" "${'$'}WORK" HEAD
  SUB=${'$'}(realpath --relative-to="${'$'}TOP" "${'$'}DIR"); [ "${'$'}SUB" != "." ] && WORK="${'$'}WORK/${'$'}SUB"
fi
echo ${q(b64(prompt))} | base64 -d > "${'$'}ST/${'$'}ID.prompt"
echo ${q(b64(claudeFmt()))} | base64 -d > "${'$'}ST/${'$'}ID.fmt"
echo ${q(b64(guard))} | base64 -d > "${'$'}ST/guard.sh" && bash "${'$'}ST/guard.sh" "${'$'}ST/guard" >/dev/null
printf 'agent=%s\ndir=%s\nwork=%s\nstarted=%s\ncopy=%s\n' ${q(agent)} "${'$'}DIR" "${'$'}WORK" "${'$'}(date +%s)" ${if (copy) 1 else 0} > "${'$'}ST/${'$'}ID.meta"
cat > "${'$'}ST/${'$'}ID.run" <<'RUN'
ST="${'$'}HOME/.local/state/kassentra-idc/tasks"
# Agents are installed per user (~/.local/bin); tmux may have been started without that PATH.
export PATH="${'$'}HOME/.local/bin:${'$'}HOME/.npm-global/bin:${'$'}HOME/.minimax-code/bin:${'$'}HOME/bin:${'$'}PATH"
# Guard (C203): shims for dangerous commands come first for every agent; recursive deletes stay inside the task folder.
export PATH="${'$'}ST/guard/bin:${'$'}PATH"; export IDC_TASK_DIR="${'$'}PWD"
set -o pipefail
{ $cmd ; } 2>&1 | tee -a "${'$'}ST/$id.log"
echo ${'$'}? > "${'$'}ST/$id.exit"
RUN
tmux new-session -d -s "idc-task-${'$'}ID" -c "${'$'}WORK" "bash -l \"${'$'}ST/${'$'}ID.run\""
echo "OK ${'$'}ID"
""".trimIndent()
        val out = ShellChannel.run(context, deviceId, "bash -c ${q(script)} 2>&1")
        if (!out.trim().endsWith("OK $id")) throw RemoteError(out.trim().lines().lastOrNull()?.ifBlank { null } ?: str(R.string.task_error_start))
        return id
    }

    suspend fun list(context: Context, deviceId: String): List<AiTask> {
        val script = """
ST="$ST"; [ -d "${'$'}ST" ] || exit 0
for m in ${'$'}(ls -t "${'$'}ST"/*.meta 2>/dev/null | head -20); do
  ID=${'$'}(basename "${'$'}m" .meta); echo "---TASK ${'$'}ID"; cat "${'$'}m"
  [ -f "${'$'}ST/${'$'}ID.exit" ] && echo "exit=${'$'}(cat "${'$'}ST/${'$'}ID.exit")"
  tmux has-session -t "idc-task-${'$'}ID" 2>/dev/null && echo "running=1"
  W=${'$'}(sed -n 's/^work=//p' "${'$'}m")
  [ -d "${'$'}W" ] && git -C "${'$'}W" status --short 2>/dev/null | head -12 | sed 's/^/C /'
  tail -n 6 "${'$'}ST/${'$'}ID.log" 2>/dev/null | cut -c1-200 | sed 's/^/L /'
done
""".trimIndent()
        val out = ShellChannel.run(context, deviceId, "bash -c ${q(script)}")
        return out.split("---TASK ").drop(1).map { block ->
            val lines = block.lines()
            val kv = lines.drop(1).filter { '=' in it && !it.startsWith("L ") && !it.startsWith("C ") }
                .associate { it.substringBefore('=') to it.substringAfter('=') }
            AiTask(lines[0].trim(), kv["agent"].orEmpty(), kv["dir"].orEmpty(), kv["work"].orEmpty(),
                kv["started"]?.toLongOrNull() ?: 0, kv["exit"], kv["running"] == "1",
                lines.filter { it.startsWith("L ") }.map { it.drop(2) }, lines.filter { it.startsWith("C ") }.map { it.drop(2) },
                kv["copy"] == "1")
        }
    }

    suspend fun exists(context: Context, deviceId: String, dir: String): Boolean =
        ShellChannel.run(context, deviceId, "[ -d ${q(dir)} ] && echo yes || echo no").trim() == "yes"

    suspend fun mkdir(context: Context, deviceId: String, dir: String) {
        val out = ShellChannel.run(context, deviceId, "mkdir -p -- ${q(dir)} 2>&1 && echo OK")
        if (!out.trim().endsWith("OK")) throw RemoteError(out.trim().ifBlank { str(R.string.task_error_mkdir) })
    }

    suspend fun stop(context: Context, deviceId: String, id: String) {
        ShellChannel.run(context, deviceId, "tmux kill-session -t ${q("idc-task-$id")} 2>/dev/null; echo stopped > \"$ST/$id.exit\"")
    }

    /** Full log (last 400 lines) or the diff of the task's copy (capped). */
    suspend fun log(context: Context, deviceId: String, id: String): String =
        ShellChannel.run(context, deviceId, "tail -n 400 \"$ST/$id.log\" 2>/dev/null", 200_000)

    suspend fun diff(context: Context, deviceId: String, work: String): String =
        ShellChannel.run(context, deviceId, "cd ${q(work)} && git add -N . 2>/dev/null; git diff --stat; echo; git diff", 200_000)

    /** Removes the separate copy (worktree + branch) and the task files. */
    suspend fun discard(context: Context, deviceId: String, t: AiTask) {
        val script = """
ST="$ST"; ID=${q(t.id)}
tmux kill-session -t "idc-task-${'$'}ID" 2>/dev/null || true
if [ ${if (t.copy) 1 else 0} = 1 ]; then
  W="${'$'}HOME/.local/state/kassentra-idc/worktrees/${'$'}ID"
  TOP=${'$'}(git -C ${q(t.dir)} rev-parse --show-toplevel)
  git -C "${'$'}TOP" worktree remove --force "${'$'}W" && git -C "${'$'}TOP" branch -D "ai/${'$'}ID" >/dev/null
fi
rm -f "${'$'}ST/${'$'}ID".*
echo OK
""".trimIndent()
        val out = ShellChannel.run(context, deviceId, "bash -c ${q(script)} 2>&1")
        if (!out.trim().endsWith("OK")) throw RemoteError(out.trim().lines().lastOrNull() ?: str(R.string.task_error_discard))
    }
}
