"""`python -m frostpy`, for when the script is not on the path.

On code you do not trust use the `frostpy` command, or `python -I -m frostpy`.
"""

import sys

# `python -m` puts the current directory first on the import path. That
# directory is usually the code being judged, and a `json.py` in it would run
# in place of the real one the moment this tool imported json. By now Python
# has already looked there for `frostpy` itself, which only `-I` prevents.
if not getattr(sys.flags, "safe_path", False) and sys.path:
    del sys.path[0]

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
