"""Root entrypoint shim so `python -m uvicorn api:app` works with the backend/ layout."""

import importlib
import sys
from pathlib import Path

_BACKEND_DIR = str(Path(__file__).resolve().parent / "backend")
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

_backend_api = importlib.import_module("backend.api")
app = _backend_api.app
