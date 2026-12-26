"""Executed with python3 -I on the target. No paths supplied by the caller."""

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time


def operate(action, group, token="", case=""):
    root, pattern = {
        "temporary": (Path("/tmp"), "kassentra-*.tmp"),
        "packages": (Path("/var/cache/apt/archives"), "*.deb"),
        "thumbnails": (Path.home() / ".cache/thumbnails/normal", "*.png"),
    }[group]
    if not root.exists() or root.resolve() != root:
        return []
    dest = root / (".kassentra-quarantine-" + str(os.getuid()))

    def fingerprint(p):
        st = p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
            return None
        key = f"{p.name}/{st.st_dev}/{st.st_ino}/{st.st_size}/{st.st_mtime_ns}"
        return dict(
            item=hashlib.sha256(os.fsencode(key)).hexdigest()[:24], bytes=st.st_size
        )

    if action == "list":
        out = []
        for path in root.glob(pattern):
            row = fingerprint(path)
            if row and time.time() - path.lstat().st_mtime > 86400:
                out.append(row)
            if len(out) >= 50:
                break
        return out
    if not case.isalnum() or not token.isalnum():
        raise ValueError()
    if action == "move":
        dest.mkdir(mode=0o700, exist_ok=True)
    if not dest.exists():
        return False
    st = dest.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError()
    slot = dest / (case + "-" + token)
    if action == "move":
        slot.mkdir(mode=0o700)
        source = next(
            p for p in root.glob(pattern) if (fingerprint(p) or {}).get("item") == token
        )
        if time.time() - source.lstat().st_mtime < 86400:
            raise ValueError()
        source.rename(slot / source.name)
        return True
    if not slot.is_dir() or slot.is_symlink():
        return False
    path = next(slot.glob(pattern), None)
    if not path or (fingerprint(path) or {}).get("item") != token:
        return False
    if action == "eligible":
        return time.time() - slot.stat().st_mtime >= 604800
    if action == "restore":
        # Atomic no-clobber even in a shared /tmp.
        os.link(path, root / path.name, follow_symlinks=False)
        path.unlink()
        slot.rmdir()
    elif action == "expire":
        if time.time() - slot.stat().st_mtime < 604800:
            return False
        path.unlink()
        slot.rmdir()
    return True


if __name__ == "__main__":
    print(json.dumps(operate(*sys.argv[1:])))
