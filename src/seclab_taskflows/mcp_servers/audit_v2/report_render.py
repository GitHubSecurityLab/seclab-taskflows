# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Render the audit v2 report from ledger references, and check it, in code.

The report model writes Markdown with placeholders instead of typing code
locations or output:

``[[cite:N]]``
    A link to code citation N: ``[path#Lx-Ly](permalink)``. The permalink is
    pinned to the audited commit, and the line range is the one the ledger
    recorded when it read the file.
``[[code:N]]`` on its own line
    Citation N's lines as a fenced block.
``[[capture:ID]]`` on its own line
    Capture ID as a fenced block: the command, its stdout and stderr, and its
    exit code, exactly as recorded.
``[[capture:ID:stdout]]`` / ``[[capture:ID:stderr]]`` on its own line
    One stream of capture ID as a fenced block.

`check` then fails the report if it contains anything these did not
produce: a link into the audited repository that is not a recorded,
commit-pinned citation; a fenced block that is not tagged with the capture
or citation it came from, or whose text is not in that source; a
``path:line`` code reference that is not a permalink; or an entry under
"Reported findings" for something that was not reproduced.
"""

import re

__all__ = ["REQUIRED_SECTIONS", "capture_text", "check", "permalink", "render"]

REQUIRED_SECTIONS = (
    "Summary",
    "Reported findings",
    "Not reproduced",
    "Already public",
    "Documented by design",
    "Unresolved candidates",
    "Rejected findings",
    "Method and limitations",
)
ENTRY_LEADS = ("**Consequence:**", "**Cause:**", "**Evidence:**")

_LANGUAGES = {
    ".py": "python", ".js": "javascript", ".ts": "typescript", ".go": "go", ".rb": "ruby",
    ".java": "java", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".rs": "rust",
    ".php": "php", ".cs": "csharp", ".sh": "bash", ".kt": "kotlin", ".swift": "swift",
}
_PLACEHOLDER = re.compile(r"\[\[(cite|code|capture):([^\]\s]+)\]\]")
_FENCE_OPEN = re.compile(r"^(`{3,}|~{3,})(.*)$")
_GITHUB_CODE_LINK = re.compile(
    r"https?://github\.com/([\w.-]+)/([\w.-]+)/(?:blob|tree|raw|blame)/([^/\s)#]+)/([^\s)#]*)(#L(\d+)(?:-L(\d+))?)?",
    re.IGNORECASE,
)
_BARE_CODE_REF = re.compile(r"(?<![\w/.:-])((?:[\w.-]+/)+[\w.-]+\.[A-Za-z]\w*):(\d+)")
_ENTRY_SUBJECT = re.compile(r"\b(finding|cluster)\s+#?(\d+)", re.IGNORECASE)


def permalink(repo: str, commit: str, path: str, start: int, end: int) -> str:
    lines = f"L{start}" if start == end else f"L{start}-L{end}"
    return f"https://github.com/{repo}/blob/{commit}/{path}#{lines}"


def capture_text(record: dict, stream: str = "") -> str:
    """A capture as the report shows it. Any part of this is a valid quote of it."""
    if stream:
        return record[stream]
    lines = [f"$ {record['command']}"]
    text = record["stdout"] + record["stderr"]
    if text:
        lines.append(text.rstrip("\n"))
    lines.append(
        "[exit code: timeout]" if record["timed_out"] else f"[exit code: {record['exit_code']}]"
    )
    return "\n".join(lines)


def _fence(content: str, info: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", content)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}{info}\n{content.rstrip(chr(10))}\n{ticks}"


def render(markdown: str, citations: dict, captures: dict) -> tuple[str, list[str]]:
    """Replace placeholders with what they reference. Returns ``(text, problems)``.

    *citations* maps citation id (int) to its record; *captures* maps capture
    id to its verified record. An unknown reference is left in place and
    reported, so it fails the check rather than disappearing.
    """
    problems = []

    def replace(match):
        kind, ref = match.group(1), match.group(2)
        if kind in ("cite", "code"):
            try:
                citation = citations[int(ref)]
            except (KeyError, ValueError):
                problems.append(f"[[{kind}:{ref}]] names no recorded code citation")
                return match.group(0)
            if kind == "cite":
                lines = f"L{citation['start_line']}-L{citation['end_line']}"
                return f"[{citation['path']}#{lines}]({citation['permalink']})"
            suffix = "." + citation["path"].rsplit(".", 1)[-1] if "." in citation["path"] else ""
            language = _LANGUAGES.get(suffix.lower(), "text")
            return "\n" + _fence(citation["text"], f"{language} cite={ref}") + "\n"
        capture_id, _, stream = ref.partition(":")
        record = captures.get(capture_id)
        if record is None or stream not in ("", "stdout", "stderr"):
            problems.append(f"[[capture:{ref}]] names no recorded capture")
            return match.group(0)
        info = f"console capture={capture_id}" + (f" stream={stream}" if stream else "")
        return "\n" + _fence(capture_text(record, stream), info) + "\n"

    return _PLACEHOLDER.sub(replace, markdown), problems


def _blocks(text: str):
    """Yield ``(info, content, start, end)`` for each fenced block, by character offset."""
    lines = text.splitlines(keepends=True)
    offset, index = 0, 0
    while index < len(lines):
        opening = _FENCE_OPEN.match(lines[index].rstrip("\n"))
        if not opening:
            offset += len(lines[index])
            index += 1
            continue
        fence, info = opening.group(1), opening.group(2).strip()
        start, body = offset, []
        offset += len(lines[index])
        index += 1
        while index < len(lines):
            line = lines[index].rstrip("\n")
            offset += len(lines[index])
            index += 1
            if line.startswith(fence[0] * len(fence)) and not line.strip(fence[0]):
                break
            body.append(line)
        yield info, "\n".join(body), start, offset


def _sections(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    current = None
    for line in text.splitlines():
        heading = re.match(r"^##\s+(.+?)\s*#*\s*$", line)
        if heading and not line.startswith("###"):
            current = heading.group(1).strip().lower()
            found[current] = ""
        elif current is not None:
            found[current] += line + "\n"
    return found


def check(text: str, context: dict) -> list[str]:
    """Every way *text* departs from what the ledger supports. Empty means it passes.

    *context* has ``repo``, ``commit`` (full SHA), ``citations`` (id to record),
    ``captures`` (id to verified record), ``findings`` (id to
    ``{"state", "already_public"}``) and ``clusters`` (id to
    ``{"active", "representative_id"}``).
    """
    problems = []
    repo, commit = context["repo"].lower(), context["commit"].lower()
    citations, captures = context["citations"], context["captures"]

    prose = text
    for info, content, start, end in _blocks(text):
        # Blank the block but keep its line breaks, so offsets and headings survive.
        prose = prose[:start] + re.sub(r"[^\n]", " ", prose[start:end]) + prose[end:]
        tags = dict(part.split("=", 1) for part in info.split() if "=" in part)
        if "capture" in tags:
            record = captures.get(tags["capture"])
            if record is None:
                problems.append(f"output block tagged with unknown capture {tags['capture']}")
            elif content not in capture_text(record, tags.get("stream", "")):
                problems.append(f"output block tagged {tags['capture']} does not match that capture")
        elif "cite" in tags:
            citation = citations.get(int(tags["cite"])) if tags["cite"].isdigit() else None
            if citation is None:
                problems.append(f"code block tagged with unknown citation {tags['cite']}")
            elif content not in citation["text"]:
                problems.append(f"code block tagged cite={tags['cite']} does not match that citation")
        else:
            problems.append(
                f"fenced block {info or '(untagged)'!r} was not produced from a capture or citation"
            )

    pinned = {(c["path"], c["start_line"], c["end_line"]) for c in citations.values()}
    for link in _GITHUB_CODE_LINK.finditer(prose):
        owner, name, ref, path, anchor, start, end = link.groups()
        url = link.group(0)
        if not re.fullmatch(r"[0-9a-f]{40}", ref.lower()):
            problems.append(f"code link is not pinned to a commit: {url}")
            continue
        if f"{owner}/{name}".lower() != repo:
            continue
        if ref.lower() != commit:
            problems.append(f"code link is pinned to {ref}, not the audited commit: {url}")
        elif not anchor or (path, int(start), int(end or start)) not in pinned:
            problems.append(f"code link does not match a recorded citation: {url}")
    for ref in _BARE_CODE_REF.finditer(prose):
        problems.append(f"code reference {ref.group(0)} is not a permalink; cite it with [[cite:N]]")
    for leftover in _PLACEHOLDER.finditer(prose):
        problems.append(f"unresolved placeholder {leftover.group(0)}")

    # Headings are read from the prose, so a "##" inside a quoted block is not one.
    sections = _sections(prose)
    for name in REQUIRED_SECTIONS:
        if name.lower() not in sections:
            problems.append(f"missing section '## {name}'")
    reported = sections.get("reported findings", "")
    entries = re.split(r"^###\s+", reported, flags=re.MULTILINE)[1:]
    for entry in entries:
        heading, _, body = entry.partition("\n")
        subject = _ENTRY_SUBJECT.search(heading)
        if subject is None:
            problems.append(f"reported entry '{heading.strip()}' names no finding or cluster")
            continue
        kind, number = subject.group(1).lower(), int(subject.group(2))
        if kind == "cluster":
            cluster = context["clusters"].get(number)
            if cluster is None or not cluster["active"]:
                problems.append(f"reported cluster {number} is not an active cluster")
                continue
            number = cluster["representative_id"]
        finding = context["findings"].get(number)
        if finding is None or finding["state"] != "reproduced":
            problems.append(f"reported {kind} {subject.group(2)} is not reproduced")
        elif finding["already_public"]:
            problems.append(f"reported {kind} {subject.group(2)} is already public")
        positions = [body.find(lead) for lead in ENTRY_LEADS]
        first_line = next((line for line in body.splitlines() if line.strip()), "")
        if -1 in positions or positions != sorted(positions) or not first_line.startswith(ENTRY_LEADS[0]):
            problems.append(
                f"reported entry '{heading.strip()}' must open with "
                f"{', then '.join(ENTRY_LEADS)}"
            )
    return problems
