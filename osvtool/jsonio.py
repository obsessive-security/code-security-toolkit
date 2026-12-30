"""JSON files of the pipeline: atomic writes and tolerant reads."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path


def write_json_atomic(path: Path, obj, *, sort_keys: bool = False, ensure_ascii: bool = False) -> None:
    """Write obj as JSON (indent 1, UTF-8) via a unique temp file + rename, so readers and parallel
    workers never see a partial file."""
    path = Path(path)
    data = json.dumps(obj, indent=1, sort_keys=sort_keys, ensure_ascii=ensure_ascii)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data.encode("utf-8", "surrogateescape"))
        os.chmod(tmp, 0o644)  # mkstemp creates 0600; keep the usual file mode
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def read_json(path: Path, default=None):
    """Parsed JSON, or `default` if the file is missing or not valid JSON."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8", errors="surrogateescape"))
    except (OSError, ValueError):
        return default
