# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Tests for rendering report placeholders and the deterministic report check."""

import pytest

from seclab_taskflows.mcp_servers.audit_v2.report_render import check, permalink, render

REPO = "acme/widget"
COMMIT = "a1b2c3d" + "4" * 33
CAPTURE = "cap-" + "a" * 32
CITATION = {
    "path": "src/api/files.py",
    "start_line": 40,
    "end_line": 42,
    "text": "def download(name):\n    path = ROOT + name\n    return open(path).read()",
    "permalink": permalink(REPO, COMMIT, "src/api/files.py", 40, 42),
}
RECORD = {
    "command": "curl -s 'http://127.0.0.1:8080/download?name=../POC_MARKER_7f3a.txt'",
    "stdout": "POC_MARKER_7f3a file contents\n",
    "stderr": "",
    "exit_code": 0,
    "timed_out": 0,
}


def _context(**overrides):
    context = {
        "repo": REPO,
        "commit": COMMIT,
        "citations": {1: CITATION},
        "captures": {CAPTURE: RECORD},
        "findings": {
            1: {"state": "reproduced", "already_public": []},
            2: {"state": "confirmed", "already_public": []},
            3: {"state": "reproduced", "already_public": [{"advisory_id": "GHSA-x"}]},
        },
        "clusters": {7: {"active": True, "representative_id": 1}, 8: {"active": False, "representative_id": 1}},
    }
    context.update(overrides)
    return context


def _report(entry_heading="Finding 1: Path traversal in download", entry=None, extra=""):
    entry = entry or (
        "**Consequence:** an unauthenticated attacker reads files outside the download root.\n"
        "**Cause:** the name is joined to the root unchecked in [[cite:1]].\n"
        "**Evidence:** the marker run below, at the audited commit.\n\n"
        "[[code:1]]\n\n"
        "[[capture:" + CAPTURE + "]]\n"
    )
    sections = {
        "Summary": "One finding reproduced.",
        "Reported findings": f"### {entry_heading}\n\n{entry}",
        "Not reproduced": "### Finding 2: Unchecked redirect\n\nThe marker did not reach the sink.",
        "Already public": "None.",
        "Documented by design": "None.",
        "Unresolved candidates": "None.",
        "Rejected findings": "None.",
        "Method and limitations": "Contested and reproduced in a container." + extra,
    }
    return "\n\n".join(f"## {name}\n\n{body}" for name, body in sections.items())


def _rendered(markdown, context=None):
    context = context or _context()
    text, problems = render(markdown, context["citations"], context["captures"])
    return text, problems + check(text, context)


def test_a_report_built_from_placeholders_passes():
    text, problems = _rendered(_report())
    assert problems == []
    assert f"](https://github.com/{REPO}/blob/{COMMIT}/src/api/files.py#L40-L42)" in text
    assert "```python cite=1" in text
    assert f"```console capture={CAPTURE}" in text
    assert "$ curl -s" in text
    assert "[exit code: 0]" in text


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        (f" See https://github.com/{REPO}/blob/main/src/api/files.py#L40.", "not pinned"),
        (f" See https://github.com/{REPO}/blob/{'f' * 40}/src/api/files.py#L40-L42.", "not the audited commit"),
        (f" See https://github.com/{REPO}/blob/{COMMIT}/src/api/files.py#L1-L9.", "recorded citation"),
        (" The join is at src/api/files.py:41.", "not a permalink"),
        ("\n\n```\nPOC_MARKER_7f3a file contents\n```\n", "not produced from a capture"),
        (f"\n\n```console capture={CAPTURE}\nuid=0(root)\n```\n", "does not match that capture"),
        ("\n\n```python cite=1\nos.system(name)\n```\n", "does not match that citation"),
        ("\n\n[[capture:cap-" + "b" * 32 + "]]\n", "names no recorded capture"),
        (" [[cite:99]]", "names no recorded code citation"),
    ],
)
def test_references_not_backed_by_the_ledger_fail(extra, expected):
    _, problems = _rendered(_report(extra=extra))
    assert any(expected in p for p in problems), problems


@pytest.mark.parametrize(
    ("heading", "expected"),
    [
        ("Finding 2: Unchecked redirect", "is not reproduced"),
        ("Finding 3: Known traversal", "already public"),
        ("Cluster 8: shared helper", "not an active cluster"),
        ("Path traversal", "names no finding or cluster"),
    ],
)
def test_only_reproduced_new_findings_can_be_reported(heading, expected):
    _, problems = _rendered(_report(entry_heading=heading))
    assert any(expected in p for p in problems), problems


def test_a_cluster_with_a_reproduced_representative_can_be_reported():
    _, problems = _rendered(_report(entry_heading="Cluster 7: unchecked join in the download helper"))
    assert problems == []


def test_an_entry_must_lead_with_consequence_then_cause_then_evidence():
    entry = (
        "**Cause:** the name is joined unchecked in [[cite:1]].\n"
        "**Consequence:** files outside the root are read.\n"
        "**Evidence:** below.\n"
    )
    _, problems = _rendered(_report(entry=entry))
    assert any("must open with" in p for p in problems), problems


def test_every_section_is_required():
    _, problems = _rendered(_report().replace("## Documented by design", "## Design notes"))
    assert "missing section '## Documented by design'" in problems


def test_output_containing_backticks_stays_one_block():
    record = {**RECORD, "stdout": "```\nPOC_MARKER_7f3a\n```\n"}
    text, problems = _rendered(_report(), _context(captures={CAPTURE: record}))
    assert problems == []
    assert "````console" in text
