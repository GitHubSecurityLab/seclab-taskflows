# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Extract trust claims from code comments and docstrings, from code.

A comment that says "internal only", "input already sanitized" or "trusted
callers only" describes what its author intended. It may be wrong, stale, or
true only for the callers the author had in mind, and a model reading it can
take it as evidence and stop looking. Audit v2 treats such text as a claim to
check, never as evidence that lowers a finding.

This step finds those claims with a conservative pass over comments and
docstrings and records each one in the survey store with its path, line, the
kind of claim and the function it sits next to, so the hunt and the contest
see them as claims. No model writes or edits a claim; models can only mark one
verified or contradicted in the ledger, and only by citing code.

The pass is deliberately simple: it reads line comments (``#``, ``//``), block
comments (``/* */`` and Javadoc or JSDoc), and Python triple-quoted strings,
and matches a fixed list of phrases. It errs towards missing a claim rather
than recording ordinary comments as claims. Run it as a shell step:

    python -m seclab_taskflows.mcp_servers.audit_v2.trust_claims owner/repo
"""

import json
import os
import re
import sys
from pathlib import Path

from ..utils import normalize_repo
from .repo_survey import backend as survey_backend
from .security_statements import SKIP_DIRS

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 5000
MAX_CLAIMS = 500
MAX_TEXT_CHARS = 300

HASH_COMMENTS = {".py", ".rb", ".sh", ".pl", ".pm", ".r"}
SLASH_COMMENTS = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java", ".kt", ".kts", ".scala",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rs", ".swift", ".php", ".dart",
}

# Kinds of trust claim, each a conservative set of phrasings.
CLAIM_PATTERNS = {
    "internal_only": r"\b(?:for\s+)?internal(?:\s+use)?\s+only\b|\bnot\s+(?:a\s+)?public\s+api\b",
    "not_exposed": (
        r"\bnot\s+(?:exposed|reachable|accessible)\s+(?:to|by|from)\s+"
        r"(?:the\s+)?(?:users?|clients?|external|untrusted|public|attackers?|outside)"
        r"|\bnot\s+user[- ]?(?:facing|controlled|reachable|supplied)\b"
        r"|\bcannot\s+be\s+(?:reached|called|controlled)\s+(?:by|from)\s+"
        r"(?:the\s+)?(?:users?|attackers?|clients?|untrusted)"
    ),
    "already_sanitized": (
        r"\b(?:already|previously|upstream)\s+(?:been\s+)?"
        r"(?:sanitized|sanitised|validated|escaped|checked|verified|filtered)\b"
        r"|\b(?:input|data|value|values|path|paths|params?|arguments?|args)\s+(?:is|are|was|were)\s+"
        r"(?:already\s+)?(?:sanitized|sanitised|validated|escaped|trusted|safe)\b"
        r"|\bno\s+need\s+to\s+(?:sanitize|sanitise|validate|escape|check)\b"
    ),
    "trusted_callers": (
        r"\btrusted\s+(?:callers?|users?|input|sources?|admins?|code)\s+only\b"
        r"|\bonly\s+(?:ever\s+)?(?:called|used|invoked|reached)\s+(?:by|from)\s+"
        r"(?:trusted|internal|admin|administrators?)\b"
        r"|\badmins?\s+only\b|\badministrators?\s+only\b"
    ),
    "safe_assertion": (
        r"\b(?:this|it|input|value|query|path|call|command)\s+is\s+(?:always\s+)?safe\b"
        r"|\bsafe\s+to\s+(?:use|call|pass|trust|ignore)\b"
        r"|\b(?:not|no)\s+(?:a\s+)?(?:security\s+)?(?:risk|concern|vulnerability|issue)\b"
    ),
}
_CLAIMS = {kind: re.compile(pattern, re.IGNORECASE) for kind, pattern in CLAIM_PATTERNS.items()}
_STATEMENT = r"(?:return|if|else|elif|while|for|switch|new|throw|case|await|yield|catch|raise|assert)\b"
_SYMBOL = re.compile(
    rf"^(?!\s*{_STATEMENT})\s*"
    r"(?:(?:export\s+)?(?:async\s+)?(?:def|function|func|fn|class)\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"
    r"|(?:public|private|protected|static|final|override|async|\s)*[\w<>\[\],.?]+\s+([A-Za-z_]\w*)\s*\([^;]*$"
    r"|(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?(?:\(|function))"
)


def comments(text: str, suffix: str):
    """Yield ``(line_number, comment_text)`` for each comment line in *text*.

    Line comments, block comments and Python triple-quoted strings each
    contribute their lines with markers stripped. String contents other than
    Python's triple-quoted ones are not tracked, so a ``//`` inside a string
    can be read as a comment; the phrase list is narrow enough that this
    rarely matters.
    """
    in_block = None
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if in_block:
            end = stripped.find(in_block)
            yield number, (stripped if end < 0 else stripped[:end]).lstrip("*").strip()
            if end >= 0:
                in_block = None
            continue
        if suffix == ".py":
            for quote in ('"""', "'''"):
                start = stripped.find(quote)
                if start >= 0:
                    rest = stripped[start + 3 :]
                    end = rest.find(quote)
                    yield number, (rest if end < 0 else rest[:end]).strip()
                    if end < 0:
                        in_block = quote
                    break
            else:
                if "#" in stripped:
                    yield number, stripped.split("#", 1)[1].strip()
            continue
        if suffix in HASH_COMMENTS and "#" in stripped:
            yield number, stripped.split("#", 1)[1].strip()
        if suffix in SLASH_COMMENTS:
            if "/*" in stripped:
                rest = stripped.split("/*", 1)[1].lstrip("*")
                end = rest.find("*/")
                yield number, (rest if end < 0 else rest[:end]).strip()
                if end < 0:
                    in_block = "*/"
            elif "//" in stripped:
                yield number, stripped.split("//", 1)[1].strip()
            elif suffix == ".php" and stripped.startswith("#"):
                yield number, stripped[1:].strip()


def has_code(text: str, path: str) -> bool:
    """Whether *text* from *path* has at least one line that is not a comment or docstring.

    Used by the ledger to refuse evidence that is only a comment: a citation
    of a reassuring comment is a claim, not a guard.
    """
    suffix = Path(path).suffix.lower()
    if suffix not in HASH_COMMENTS | SLASH_COMMENTS:
        # Configuration and data files are evidence as they are; only their
        # own comment lines are skipped.
        return any(line.strip() and not line.strip().startswith("#") for line in text.splitlines())
    in_block = None
    for line in text.splitlines():
        stripped = line.strip()
        if in_block:
            end = stripped.find(in_block)
            if end < 0:
                continue
            in_block, stripped = None, stripped[end + len("*/" if in_block == "*/" else 3) :].strip()
        if not stripped:
            continue
        if suffix == ".py" and stripped[:3] in ('"""', "'''"):
            quote = stripped[:3]
            if stripped.count(quote) < 2 or stripped == quote:
                in_block = quote
            continue
        if suffix in HASH_COMMENTS and stripped.startswith("#"):
            continue
        if suffix in SLASH_COMMENTS and stripped.startswith(("//", "*")):
            continue
        if suffix in SLASH_COMMENTS and stripped.startswith("/*"):
            if "*/" not in stripped:
                in_block = "*/"
            elif stripped.split("*/", 1)[1].strip():
                return True
            continue
        return True
    return False


def _symbol_at(line: str) -> str:
    match = _SYMBOL.match(line)
    return next((g for g in match.groups() if g), "") if match else ""


def _symbol_near(lines: list[str], line_number: int) -> str:
    """The function or class the comment at *line_number* describes, if one is close.

    First the next line of code, for a comment written above a definition; if
    that is not a definition, the closest definition above, for a comment or
    docstring inside one.
    """
    for index in range(line_number, min(line_number + 6, len(lines))):
        text = lines[index].strip()
        if not text or text.startswith(("#", "//", "*", "/*", '"""', "'''", "@")):
            continue
        found = _symbol_at(lines[index])
        if found:
            return found
        break
    for index in range(line_number - 2, max(line_number - 9, -1), -1):
        found = _symbol_at(lines[index])
        if found:
            return found
    return ""


def claims_from_text(path: str, text: str) -> list[dict]:
    """The trust claims in one file, as ``{path, line, kind, symbol, text}``."""
    suffix = Path(path).suffix.lower()
    if suffix not in HASH_COMMENTS | SLASH_COMMENTS:
        return []
    lines = text.splitlines()
    found = []
    for number, comment in comments(text, suffix):
        if not comment:
            continue
        for kind, pattern in _CLAIMS.items():
            if pattern.search(comment):
                found.append(
                    {
                        "path": path,
                        "line": number,
                        "kind": kind,
                        "symbol": _symbol_near(lines, number),
                        "text": comment[:MAX_TEXT_CHARS],
                    }
                )
                break
    return found


def collect_claims(source_dir) -> list[dict]:
    """Read the tree at *source_dir* and return its trust claims, never following a symlink."""
    root = Path(source_dir)
    if not root.is_dir():
        return []
    found, files = [], 0
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.lower() not in SKIP_DIRS
            and not d.startswith(".")
            and not (Path(directory) / d).is_symlink()
        )
        for filename in sorted(filenames):
            path = Path(directory) / filename
            if path.suffix.lower() not in HASH_COMMENTS | SLASH_COMMENTS:
                continue
            if path.is_symlink() or not path.is_file():
                continue
            files += 1
            if files > MAX_FILES:
                return found[:MAX_CLAIMS]
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw:
                continue
            found.extend(claims_from_text(path.relative_to(root).as_posix(), raw.decode("utf-8", errors="replace")))
            if len(found) >= MAX_CLAIMS:
                return found[:MAX_CLAIMS]
    return found


def record(repo: str, source_dir, backend) -> dict:
    repo = normalize_repo(repo)
    stored = backend.record_trust_claims(repo, collect_claims(source_dir))
    by_kind: dict[str, int] = {}
    for claim in stored:
        by_kind[claim["kind"]] = by_kind.get(claim["kind"], 0) + 1
    return {"repo": repo, "trust_claims": len(stored), "by_kind": by_kind}


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0].count("/") != 1:
        print("usage: trust_claims <owner/repo>", file=sys.stderr)
        return 2
    explicit = os.environ.get("AUDIT_V2_SOURCE_DIR")
    source_dir = Path(explicit) if explicit else Path(os.environ.get("DATA_DIR", ".")) / "repo_under_test"
    print(json.dumps(record(args[0], source_dir, survey_backend)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
