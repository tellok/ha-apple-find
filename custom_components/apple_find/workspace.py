"""Compatibility migration for the integration's private workspace."""

import errno
from pathlib import Path


def _has_entries(directory: Path) -> bool:
    try:
        return next(directory.iterdir(), None) is not None
    except FileNotFoundError:
        return False


def prepare_workspace(destination: Path, legacy: Path) -> bool:
    """Move the legacy workspace once when the destination is empty."""
    if _has_entries(destination):
        return False
    if not legacy.is_dir():
        destination.mkdir(mode=0o700, exist_ok=True)
        return False

    try:
        legacy.replace(destination)
    except OSError as error:
        # Renaming over an existing nonempty directory will not replace it.
        if error.errno in (errno.EEXIST, errno.ENOTEMPTY) and _has_entries(destination):
            return False
        raise
    if not destination.is_symlink():
        destination.chmod(0o700)
    return True
