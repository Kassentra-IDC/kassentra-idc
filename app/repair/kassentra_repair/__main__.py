import json
import os
import sys
import signal
from .engine import Engine, Error, require


def read_request():
    # Some SSH channels remain open until stdout arrives.
    limit = 12 * 1024 * 1024
    raw = bytearray()
    while len(raw) <= limit:
        chunk = os.read(0, 65536)
        if not chunk:
            break
        raw.extend(chunk)
        require(len(raw) <= limit, "input_limit")
        if chunk.rstrip().endswith(b"}"):
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                pass
    return json.loads(raw)


def deadline(*_):
    raise Error("timeout")


def main():
    os.umask(0o077)
    args = sys.argv[1:]
    data = {}
    if " ".join(args[:2]) in (
        "catalog search",
        "case new",
        "case photo",
        "case consent",
        "targets add",
        "targets remove",
        "memory import",
        "memory add",
        "memory forget",
        "settings set",
    ):
        data = read_request()
    result = Engine().call(args, data)
    return dict(ok=True, data=result)


try:
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(18)
    response = main()
except Exception as ex:
    code = (
        str(ex)
        if isinstance(ex, Error)
        else "invalid_input"
        if isinstance(ex, (ValueError, KeyError, TypeError, IndexError))
        else "internal_error"
    )
    response = dict(
        ok=False, error=dict(code=code, message=code.replace("_", " ").capitalize())
    )
signal.alarm(0)
print(json.dumps(response, ensure_ascii=False, separators=(",", ":")))
