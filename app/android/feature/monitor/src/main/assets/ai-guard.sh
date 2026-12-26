#!/bin/bash
# Kassentra IDC: guard for AI tasks started from the app (C203). Creates command shims in "$1/bin"; the task's run file
# puts that folder first in PATH, so Claude, Codex and MiniMax all meet the same rules. A safety net against mistakes,
# not a sandbox: an absolute path (/usr/bin/rm) bypasses it. Blocked: admin rights, power, disks, package managers,
# recursive deletes outside the task folder, git push / history rewrites.
set -e
B="$1/bin"; mkdir -p "$B"
deny() {  # name, reason
  cat > "$B/$1" <<SH
#!/bin/bash
echo "[Kassentra IDC] заблокировано в задаче ИИ: $1 — $2. Если это действительно нужно, попросите владельца сделать это вручную." >&2
exit 126
SH
  chmod 755 "$B/$1"
}
for c in sudo su doas pkexec run0; do deny "$c" "права администратора"; done
for c in reboot shutdown poweroff halt; do deny "$c" "перезагрузка и выключение"; done
for c in mkfs mkfs.ext4 mkfs.vfat mkfs.btrfs mkfs.xfs fdisk sfdisk gdisk sgdisk parted wipefs blkdiscard; do deny "$c" "диски и разделы"; done
for c in apt apt-get dpkg dnf yum pacman zypper snap flatpak; do deny "$c" "установка и удаление программ"; done

# rm: recursive deletes only inside the task folder (where the agent works).
cat > "$B/rm" <<'SH'
#!/bin/bash
REAL=$(PATH=/usr/bin:/bin command -v rm)
rec=0; for a in "$@"; do case "$a" in --) break;; --recursive) rec=1;; --*) ;; -*[rR]*) rec=1;; esac; done
if [ $rec = 1 ]; then
  top=$(realpath -m "${IDC_TASK_DIR:-$PWD}")
  for a in "$@"; do
    case "$a" in -*) continue;; esac
    t=$(realpath -m -- "$a")
    case "$t" in "$top"/*) ;; *) echo "[Kassentra IDC] заблокировано в задаче ИИ: rm -r вне папки задачи ($a)." >&2; exit 126;; esac
  done
fi
exec "$REAL" "$@"
SH
# git: no push and no history rewrites; everything else as usual.
cat > "$B/git" <<'SH'
#!/bin/bash
REAL=$(PATH=/usr/bin:/bin:/usr/local/bin command -v git)
args=" $* "
case "$args" in
  *" push "*) why="git push (отправку делает владелец)";;
  *" reset --hard"*) why="git reset --hard";;
  *" branch -D "*) why="git branch -D";;
  *" filter-branch "*|*" filter-repo "*) why="перезапись истории";;
esac
[ -n "$why" ] && { echo "[Kassentra IDC] заблокировано в задаче ИИ: $why." >&2; exit 126; }
exec "$REAL" "$@"
SH
chmod 755 "$B/rm" "$B/git"
echo "guard ok"
