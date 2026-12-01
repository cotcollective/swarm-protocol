"""Rend le harness importable depuis n'importe quel cwd.

Deux modes supportés :
  - depuis la racine du repo : `python3 -m pytest wargame_harness/tests/`
  - depuis wargame_harness/   : `python3 -m pytest tests/`
"""

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_ROOT, _HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)
