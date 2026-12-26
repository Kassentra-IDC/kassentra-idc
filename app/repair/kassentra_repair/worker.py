import os
import sys
from .engine import Engine

if __name__ == "__main__":
    os.umask(0o077)
    Engine().work(*sys.argv[1:])
