# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Collect a project's own statements about its security, from code.

Plenty of findings that are real in the narrow sense are not reportable,
because the project already says the behaviour is intended: a file format
that is documented to execute code, a protocol that is documented as being
for trusted networks only. The contest stage needs those statements in front
of it, quoted exactly, so that a defense or an adjudication resting on them
can be checked.

This module reads the documentation itself and stores excerpts with their
file paths and line ranges in the survey store. No model writes or edits an
excerpt; later stages can only refer to one by its id. Run it as a shell step:

    python -m seclab_taskflows.mcp_servers.audit_v2.security_statements owner/repo

It reads the source tree from ``AUDIT_V2_SOURCE_DIR`` (default
``$DATA_DIR/repo_under_test``) and writes to the survey store in
``REPO_SURVEY_DIR``. It always exits 0 once the arguments are valid: a tree
with no security documentation records nothing, which is a result.
"""

import json
import os
import re
import sys
from pathlib import Path

from ..utils import normalize_repo
from .repo_survey import backend as survey_backend
from .repo_survey_models import (
    DOCUMENTATION_SUFFIXES,
    STATEMENT_DOC_SECTION,
    STATEMENT_SECURITY_DOCS,
    STATEMENT_SECURITY_POLICY,
    STATEMENT_THREAT_MODEL,
)

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 400
MAX_STATEMENTS = 200
MAX_STATEMENT_CHARS = 4000

# Directories that hold someone else's code or generated output. Their
# documentation describes a different project.
SKIP_DIRS = {
    "node_modules",
    "vendor",
    "third_party",
    "third-party",
    "thirdparty",
    "external",
    "deps",
    "venv",
    "dist",
    "build",
    "target",
    "site-packages",
    "__pycache__",
}
DOC_DIRS = {"doc", "docs", "documentation"}
DOC_SUFFIXES = DOCUMENTATION_SUFFIXES

_SECURITY_POLICY = re.compile(r"^security(\.[a-z]+)?$", re.IGNORECASE)
_THREAT_MODEL = re.compile(r"^threat[-_ ]?model", re.IGNORECASE)
_SECURITY_NAME = re.compile(r"^security", re.IGNORECASE)
_README = re.compile(r"^readme", re.IGNORECASE)
# Headings in general documentation that introduce a statement about security.
_SECURITY_HEADING = re.compile(r"secur|threat|trust|vulnerab", re.IGNORECASE)

_ATX_HEADING = re.compile(r"^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
_UNDERLINE = re.compile(r"^([=\-~^*+#\"'`])\1{2,}\s*$")
_FENCE = re.compile(r"^ {0,3}(```|~~~)")

# The order a dedicated file's statements are listed in, before any section
# lifted out of general documentation.
_SOURCE_ORDER = (
    STATEMENT_SECURITY_POLICY,
    STATEMENT_THREAT_MODEL,
    STATEMENT_SECURITY_DOCS,
    STATEMENT_DOC_SECTION,
)


def classify(relpath: Path) -> str | None:
    """Which kind of security statement a file may hold, or None to skip it."""
    if relpath.suffix.lower() not in DOC_SUFFIXES:
        return None
    name = relpath.name
    parents = [p.lower() for p in relpath.parts[:-1]]
    in_docs = any(p in DOC_DIRS for p in parents)
    if _SECURITY_POLICY.match(name):
        return STATEMENT_SECURITY_POLICY
    if _THREAT_MODEL.match(name):
        return STATEMENT_THREAT_MODEL
    if in_docs and (_SECURITY_NAME.match(name) or any(_SECURITY_NAME.match(p) for p in parents)):
        return STATEMENT_SECURITY_DOCS
    if _README.match(name) or in_docs:
        return STATEMENT_DOC_SECTION
    return None


def find_headings(lines: list[str]) -> list[tuple[int, int, str]]:
    """Return ``(line_index, level, title)`` for each Markdown or reStructuredText heading.

    Code fences are skipped, so a shell comment in an example is not mistaken
    for a heading. Underlined headings take their level from the order their
    underline character first appears, which is how reStructuredText assigns
    levels and agrees with Markdown's ``=`` before ``-``.
    """
    headings = []
    underline_levels: dict[str, int] = {}
    in_fence = False
    index = 0
    while index < len(lines):
        line = lines[index]
        if _FENCE.match(line):
            in_fence = not in_fence
            index += 1
            continue
        if in_fence:
            index += 1
            continue
        atx = _ATX_HEADING.match(line)
        if atx:
            headings.append((index, len(atx.group(1)), atx.group(2)))
            index += 1
            continue
        if index + 1 < len(lines) and line.strip() and not _UNDERLINE.match(line):
            under = _UNDERLINE.match(lines[index + 1])
            if under:
                char = under.group(1)
                level = underline_levels.setdefault(char, len(underline_levels) + 1)
                headings.append((index, level, line.strip()))
                index += 2
                continue
        index += 1
    return headings


def _trimmed(lines: list[str], start: int, end: int) -> tuple[int, int]:
    """Drop trailing blank lines from the half-open range ``[start, end)``."""
    while end > start and not lines[end - 1].strip():
        end -= 1
    return start, end


def _chunks(lines: list[str], start: int, end: int):
    """Split ``[start, end)`` on line boundaries into pieces of bounded size."""
    chunk_start, size = start, 0
    for index in range(start, end):
        size += len(lines[index]) + 1
        if size > MAX_STATEMENT_CHARS and index > chunk_start:
            yield chunk_start, index
            chunk_start, size = index, len(lines[index]) + 1
    yield chunk_start, end


def _statements(relpath: str, source: str, lines: list[str], ranges) -> list[dict]:
    out = []
    for heading, raw_start, raw_end in ranges:
        start, end = _trimmed(lines, raw_start, raw_end)
        body = "\n".join(lines[start:end])
        # A heading with nothing under it says nothing.
        rest = [line for line in lines[start + 1 : end] if line.strip() and not _UNDERLINE.match(line)]
        if not body.strip() or (heading and not rest):
            continue
        pieces = list(_chunks(lines, start, end))
        for part, (piece_start, piece_end) in enumerate(pieces, 1):
            out.append(
                {
                    "path": relpath,
                    "source": source,
                    "heading": heading if len(pieces) == 1 else f"{heading} (part {part})",
                    "start_line": piece_start + 1,
                    "end_line": piece_end,
                    "text": "\n".join(lines[piece_start:piece_end]),
                }
            )
    return out


def statements_from_text(relpath: str, source: str, text: str) -> list[dict]:
    """Excerpts of one file, as statement dicts with 1-based inclusive line ranges.

    A file that exists to describe security contributes every section. Any
    other document contributes only the sections whose heading is about
    security, each with its subsections.
    """
    lines = text.splitlines()
    headings = find_headings(lines)
    ranges = []
    if source != STATEMENT_DOC_SECTION:
        if not headings:
            ranges.append(("", 0, len(lines)))
        else:
            ranges.append(("", 0, headings[0][0]))
            for position, (index, _, title) in enumerate(headings):
                end = headings[position + 1][0] if position + 1 < len(headings) else len(lines)
                ranges.append((title, index, end))
        return _statements(relpath, source, lines, ranges)
    covered_until = -1
    for position, (index, level, title) in enumerate(headings):
        if index < covered_until or not _SECURITY_HEADING.search(title):
            continue
        end = len(lines)
        for later_index, later_level, _ in headings[position + 1 :]:
            if later_level <= level:
                end = later_index
                break
        ranges.append((title, index, end))
        covered_until = end
    return _statements(relpath, source, lines, ranges)


def _candidate_files(root: Path):
    """Documentation files under *root*, in a stable order, never following a symlink.

    The tree is the project under audit, so it is untrusted input to this
    host-side step: a symlink named SECURITY.md could point anywhere on the
    host. Symlinked files and directories are skipped outright.
    """
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.lower() not in SKIP_DIRS
            and (not d.startswith(".") or d == ".github")
            and not (Path(directory) / d).is_symlink()
        )
        for filename in sorted(filenames):
            path = Path(directory) / filename
            if path.is_symlink() or not path.is_file():
                continue
            relpath = path.relative_to(root)
            source = classify(relpath)
            if source:
                yield relpath, source, path


def collect_statements(source_dir) -> list[dict]:
    """Read the tree at *source_dir* and return its security statements."""
    root = Path(source_dir)
    if not root.is_dir():
        return []
    found = []
    for files_seen, (relpath, source, path) in enumerate(_candidate_files(root)):
        if files_seen >= MAX_FILES:
            break
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        text = raw.decode("utf-8", errors="replace")
        found.extend(statements_from_text(relpath.as_posix(), source, text))
    found.sort(key=lambda s: _SOURCE_ORDER.index(s["source"]))
    return found[:MAX_STATEMENTS]


def record(repo: str, source_dir, backend) -> dict:
    """Collect the statements for *repo* and replace whatever the survey held."""
    repo = normalize_repo(repo)
    stored = backend.record_security_statements(repo, collect_statements(source_dir))
    by_source: dict[str, int] = {}
    for statement in stored:
        by_source[statement["source"]] = by_source.get(statement["source"], 0) + 1
    return {
        "repo": repo,
        "source_dir": str(source_dir),
        "source_dir_found": Path(source_dir).is_dir(),
        "statements": len(stored),
        "by_source": by_source,
        "paths": sorted({s["path"] for s in stored}),
    }


def _source_dir() -> Path:
    explicit = os.environ.get("AUDIT_V2_SOURCE_DIR")
    if explicit:
        return Path(explicit)
    return Path(os.environ.get("DATA_DIR", ".")) / "repo_under_test"


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0].count("/") != 1:
        print("usage: security_statements <owner/repo>", file=sys.stderr)
        return 2
    print(json.dumps(record(args[0], _source_dir(), survey_backend)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
