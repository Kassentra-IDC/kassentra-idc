"""Reconnect-safe single-flight transport for the two existing C26 fixture reads."""
from collections.abc import Mapping
import re
import time
import os
import stat
import idc_platform as P
import json

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
def canonical_op(op):
    """Translate legacy D1 leases before policy and argument checks."""
    return "idc_" + op[4:] if op.startswith("rdc_") else op

OPS = frozenset({"idc_list_devices", "idc_read_test_marker"})
POLL, RESULT = "/pilot-agent/poll", "/pilot-agent/result"
BLOB = "/pilot-agent/blob"
BLOB_CHUNK = 49152
TTL_MS = 30_000


class Outbox:
    """Single fixture result, durable before network send; never stores credentials."""
    MAX = 16384

    def __init__(self, directory, scope):
        if not re.fullmatch(r"[0-9a-f]{64}", scope):
            raise ValueError("invalid outbox scope")
        self.directory, self.scope = directory, scope
        self.fd = self.lock = None

    @staticmethod
    def private(info, kind):
        if not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise PermissionError("outbox must be private and owned by current uid")

    def __enter__(self):
        self.directory.mkdir(mode=0o700, exist_ok=True)
        try:
            self.fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            self.private(os.fstat(self.fd), stat.S_ISDIR)
            self.lock = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=self.fd)
            self.private(os.fstat(self.lock), stat.S_ISREG)
            P.FileLock.acquire(self.lock)
            # A crash before rename may have left only a temporary copy.
            try:
                os.unlink(".pending.tmp", dir_fd=self.fd)
            except FileNotFoundError:
                pass
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        for name in ("lock", "fd"):
            fd = getattr(self, name)
            if fd is not None:
                os.close(fd)
                setattr(self, name, None)

    def validate(self, record):
        if (not isinstance(record, dict) or set(record) != {"scope", "expires", "payload"}
                or record["scope"] != self.scope or type(record["expires"]) is not int
                or record["expires"] <= 0):
            raise ValueError("invalid or mismatched outbox")
        p = record["payload"]
        if (not isinstance(p, dict) or set(p) != {"id", "lease", "outcome"}
                or not all(isinstance(p[k], str) and UUID.fullmatch(p[k]) for k in ("id", "lease"))
                or not isinstance(p["outcome"], dict)):
            raise ValueError("invalid outbox payload")
        return p, record["expires"]

    def load(self):
        try:
            fd = os.open("pending.json", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=self.fd)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as f:
            self.private(os.fstat(f.fileno()), stat.S_ISREG)
            raw = f.read(self.MAX + 1)
        if len(raw) > self.MAX:
            raise ValueError("oversized outbox")
        return self.validate(json.loads(raw))

    def save(self, payload, expires):
        record = {"scope": self.scope, "expires": expires, "payload": payload}
        self.validate(record)
        raw = json.dumps(record, allow_nan=False, separators=(",", ":")).encode()
        if len(raw) > self.MAX:
            raise ValueError("oversized outbox")
        fd = os.open(".pending.tmp", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
            os.replace(".pending.tmp", "pending.json", src_dir_fd=self.fd, dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            try:
                os.unlink(".pending.tmp", dir_fd=self.fd)
            except FileNotFoundError:
                pass

    def clear(self):
        try:
            os.unlink("pending.json", dir_fd=self.fd)
        except FileNotFoundError:
            pass
        os.fsync(self.fd)


class _WinOutbox(Outbox):
    """Windows: no dir_fd/O_NOFOLLOW; same files and semantics by path, msvcrt lock."""

    def __enter__(self):
        self.directory.mkdir(exist_ok=True)
        if self.directory.is_symlink() or not self.directory.is_dir():
            raise PermissionError("outbox must be a real directory")
        try:
            self.lock = os.open(str(self.directory / "lock"), os.O_RDWR | os.O_CREAT | P.O_BINARY, 0o600)
            P.FileLock.acquire(self.lock)
            (self.directory / ".pending.tmp").unlink(missing_ok=True)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def load(self):
        f = self.directory / "pending.json"
        if f.is_symlink():
            raise PermissionError("outbox file must be regular")
        try:
            with open(f, "rb") as h:
                raw = h.read(self.MAX + 1)
        except FileNotFoundError:
            return None
        if len(raw) > self.MAX:
            raise ValueError("oversized outbox")
        return self.validate(json.loads(raw))

    def save(self, payload, expires):
        record = {"scope": self.scope, "expires": expires, "payload": payload}
        self.validate(record)
        raw = json.dumps(record, allow_nan=False, separators=(",", ":")).encode()
        if len(raw) > self.MAX:
            raise ValueError("oversized outbox")
        tmp = self.directory / ".pending.tmp"
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | P.O_BINARY, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.directory / "pending.json")
        finally:
            tmp.unlink(missing_ok=True)

    def clear(self):
        (self.directory / "pending.json").unlink(missing_ok=True)


if P.IS_WIN:
    Outbox = _WinOutbox


class Bridge:
    def __init__(self, remote, operation, monotonic=time.monotonic, wall=time.time, *, outbox=None, allowed_ops=OPS, terminal_command=False, terminal_session=False):
        self.remote, self.operation = remote, operation
        # A moving deadline never changes the outbox or grants a second START.
        self.shift_id = getattr(remote, "shift_id", None)
        self.monotonic, self.wall = monotonic, wall
        self.outbox = outbox
        self.allowed_ops = frozenset(canonical_op(op) for op in allowed_ops)
        self.terminal_command = terminal_command
        # Session mode implies exact per-task command hashes for idc_run.
        self.terminal_session = terminal_session
        if terminal_session and not terminal_command:
            raise ValueError("terminal session requires exact command hashes")
        self.storage_failed = False
        self.pending = None
        restored = outbox.load() if outbox is not None else None
        if restored is not None:
            payload, expires = restored
            left = min(TTL_MS, expires - int(self.wall() * 1000))
            if left <= 0:
                outbox.clear()
            else:
                self.pending = payload, self.monotonic() + left / 1000

    def persist(self, fn, *args):
        try:
            fn(*args)
        except Exception:
            self.storage_failed = True
            raise

    def clear_pending(self):
        if self.outbox is not None:
            self.persist(self.outbox.clear)
        self.pending = None

    def flush(self):
        payload, deadline = self.pending
        if self.monotonic() >= deadline:
            self.clear_pending()
            return "result_expired"
        # An exception leaves the exact same payload queued, not the operation.
        reply = self.remote(RESULT, payload)
        if not isinstance(reply, Mapping) or type(reply.get("accepted")) is not bool:
            raise ValueError("invalid result acknowledgement")
        self.clear_pending()
        return "accepted" if reply["accepted"] else "result_rejected"

    def upload(self,key,outcome):
        """Send image bytes in bounded chunks before the small result; any failure → error result."""
        import base64,hashlib
        try:
            raw=outcome["_blob"]
            text=base64.b64encode(raw).decode()
            chunks=[text[i:i+BLOB_CHUNK] for i in range(0,len(text),BLOB_CHUNK)]
            if not 1<=len(chunks)<=64:raise ValueError("image too large")
            for seq,data in enumerate(chunks):
                reply=self.remote(BLOB,{**key,"seq":seq,"data":data})
                if not isinstance(reply,Mapping) or reply.get("stored") is not True:raise ValueError("chunk rejected")
            meta=dict(outcome["meta"]);meta.update(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),chunks=len(chunks))
            return {"image":meta}
        except Exception:
            return {"error":True}
    def step(self):
        if getattr(self.remote, "shift_id", None) != self.shift_id:
            raise RuntimeError("shift changed; reopen bridge")
        if self.storage_failed:
            raise RuntimeError("outbox unavailable; restart required")
        if self.pending is not None:
            return self.flush()
        reply = self.remote(POLL, {})
        if not isinstance(reply, Mapping) or "job" not in reply:
            raise ValueError("invalid poll response")
        job = reply["job"]
        if job is None:
            return "idle"
        if isinstance(job, Mapping) and isinstance(job.get("op"), str):
            job = {**job, "op": canonical_op(job["op"])}
        if (not isinstance(job, Mapping)
                or not isinstance(job.get("op"), str) or job["op"] not in self.allowed_ops
                or type(job.get("expires")) is not int
                or not all(isinstance(job.get(k), str) and UUID.fullmatch(job[k])
                           for k in ("id", "lease"))):
            raise ValueError("invalid lease")
        if job["op"]=="idc_read_file" and (not isinstance(job.get("args"),Mapping) or set(job["args"])!={"path","offset_bytes"}):
            raise ValueError("invalid file lease arguments")
        approved_hash=None
        from sites_linux_info import SESSION_OPS
        session_op=job["op"] in SESSION_OPS
        if session_op:
            from sites_linux_info import session_args
            if not self.terminal_session or "command_hash" in reply or not isinstance(job.get("args"),Mapping):
                raise ValueError("invalid session lease")
            session_args(job["op"],dict(job["args"]))
        if job["op"]=="idc_run":
            args=job.get("args")
            if self.terminal_command:
                from sites_linux_info import command_hash
                approved_hash=reply.get("command_hash")
                shape={"command","background"} if self.terminal_session and isinstance(args,Mapping) and "background" in args else {"command"}
                if not isinstance(args,Mapping) or set(args)!=shape or args.get("background",True) is not True or not isinstance(approved_hash,str) or command_hash(args["command"])!=approved_hash:
                    raise ValueError("invalid exact terminal approval")
            elif "command_hash" in reply or not isinstance(args,Mapping) or dict(args)!={"command":"git status"}:
                raise ValueError("invalid terminal lease arguments")
        left = min(90_000 if job["op"]=="idc_screen_batch" else TTL_MS, job["expires"] - int(self.wall() * 1000))
        if left <= 0:
            return "lease_expired"
        deadline = self.monotonic() + left / 1000
        key = {k: job[k] for k in ("id", "lease")}
        # Do not retry START: a lost response may have spent the only execution permit.
        decision = self.remote(RESULT, {**key, "start": True})
        if not isinstance(decision, Mapping) or type(decision.get("execute")) is not bool:
            raise ValueError("invalid start acknowledgement")
        if not decision["execute"] or self.monotonic() >= deadline:
            return "start_denied"
        try:
            outcome = self.operation(job["op"],job["args"],approved_hash) if approved_hash is not None else self.operation(job["op"],job["args"]) if job["op"] in {"idc_read_file","idc_run"} or session_op else self.operation(job["op"])
        except Exception:
            outcome = {"error": True}
        if isinstance(outcome,Mapping) and "_blob" in outcome:
            outcome=self.upload(key,outcome)
        payload = {**key, "outcome": outcome}
        if self.outbox is not None:
            self.persist(self.outbox.save, payload, job["expires"])
        self.pending = payload, deadline
        return self.flush()
