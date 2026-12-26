"""Explicit opt-in smoke test. No model, target discovery or fixes."""

from pathlib import Path
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from kassentra_repair.engine import Engine, LOCAL, PROBES


def main():
    with tempfile.TemporaryDirectory() as home:
        os.environ["HOME"] = home
        app = Engine()
        try:
            for quick in (True, False):
                start = time.monotonic()
                report = (
                    app.call(["quick", "--target", "local"], {})
                    if quick
                    else app.scan(LOCAL)
                )
                if not quick:
                    assert {r["skill"] for r in report} == {
                        k for k in PROBES if k.startswith("linux_")
                    }
                print(
                    json.dumps(
                        dict(
                            mode="quick" if quick else "all",
                            seconds=round(time.monotonic() - start, 2),
                            count=len(report),
                            status={
                                s: [r["skill"] for r in report if r["status"] == s]
                                for s in ("ok", "warn", "bad", "unknown")
                            },
                        )
                    )
                )
        finally:
            app.db.close()


if __name__ == "__main__":
    main()
