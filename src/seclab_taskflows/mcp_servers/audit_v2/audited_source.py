# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Read the audited source exactly as it was fetched.

Report permalinks need line ranges that are true of the audited commit. The
extracted working tree is not a safe source for them: the reproduce stage
mounts it read-write and is allowed to build in it and add instrumentation.
The zipball the survey downloaded is the audited commit byte for byte, so
code citations are read from it.

The archive is ``<data_dir>/<owner>/<repo>.zip``, as written by the source
fetch step, with every entry under one top-level directory that GitHub names
after the commit.
"""

import zipfile
from pathlib import Path, PurePosixPath

__all__ = ["MAX_FILE_BYTES", "AuditedSourceError", "archive_path", "normalise_path", "read_lines"]

MAX_FILE_BYTES = 2_000_000


class AuditedSourceError(ValueError):
    """The requested file cannot be read from the audited source."""


def archive_path(data_dir, repo: str) -> Path:
    owner, name = repo.split("/", 1)
    return Path(data_dir) / owner / f"{name}.zip"


def normalise_path(path: str) -> str:
    candidate = PurePosixPath((path or "").strip().replace("\\", "/"))
    if candidate.is_absolute() or not candidate.parts or ".." in candidate.parts:
        msg = f"{path!r} is not a path inside the repository"
        raise AuditedSourceError(msg)
    return "/".join(p for p in candidate.parts if p != ".")


def read_lines(archive: Path, path: str) -> list[str]:
    """The lines of *path* in the audited archive, without line endings.

    The path is matched against archive entries with their top-level
    directory removed; nothing is extracted to disk.
    """
    wanted = normalise_path(path)
    if not archive.is_file():
        msg = f"the audited source archive {archive} is not available"
        raise AuditedSourceError(msg)
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            parts = PurePosixPath(info.filename).parts
            if info.is_dir() or len(parts) < 2 or "/".join(parts[1:]) != wanted:
                continue
            if info.file_size > MAX_FILE_BYTES:
                msg = f"{wanted} is too large to cite"
                raise AuditedSourceError(msg)
            data = z.read(info)
            if b"\x00" in data:
                msg = f"{wanted} is not a text file"
                raise AuditedSourceError(msg)
            return data.decode("utf-8", errors="replace").splitlines()
    msg = f"{wanted} is not in the audited source"
    raise AuditedSourceError(msg)
