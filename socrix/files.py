"""Crash-safe file writes: write a temporary file in the same folder, flush it to disk, then rename over the target."""
from __future__ import annotations
import os, tempfile
from pathlib import Path


def atomic_write_text(path: Path, text: str, mode: int | None = None) -> Path:
    """Write text crash-safely. The temporary file is private (0600); `mode` sets the final permissions."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    return path


class PathRefused(Exception):
    """A delete was asked for outside SOCRIX_HOME. `code` is a fixed reason code."""
    code = "path_outside_home"


def inside_home(path: Path) -> bool:
    from . import config as C
    home = Path(C.ROOT).resolve()
    p = Path(path).resolve()
    return p != home and home in p.parents


def safe_unlink(path: Path) -> None:
    """Delete a file only if it lies inside SOCRIX_HOME."""
    if not inside_home(path):
        raise PathRefused("Refusing to delete a file outside SOCRIX_HOME.")
    Path(path).unlink(missing_ok=True)


def check_replace(path: Path) -> None:
    """Refuse to overwrite an existing file outside SOCRIX_HOME."""
    if Path(path).exists() and not inside_home(path):
        raise PathRefused("Refusing to replace a file outside SOCRIX_HOME.")


def atomic_replace(tmp: Path, path: Path) -> None:
    """Flush a finished file to disk, then rename it over the target in one step."""
    check_replace(path)
    with open(tmp, "rb+") as f:
        os.fsync(f.fileno())
    os.replace(tmp, path)


def safe_rmtree(path: Path) -> None:
    """Delete a folder only if it lies inside SOCRIX_HOME."""
    import shutil
    if not inside_home(path):
        raise PathRefused("Refusing to delete a folder outside SOCRIX_HOME.")
    shutil.rmtree(path, ignore_errors=False)
