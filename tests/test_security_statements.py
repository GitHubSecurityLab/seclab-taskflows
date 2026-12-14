# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Tests for collecting a project's own security statements into the survey."""

import os
from pathlib import Path

import pytest

from seclab_taskflows.mcp_servers.audit_v2 import security_statements as ss
from seclab_taskflows.mcp_servers.audit_v2.repo_survey import RepoSurveyBackend

REPO = "acme/widget"

SECURITY_MD = """\
# Security Policy

## Reporting a vulnerability

Email the maintainers.

## Threat model

Template files are trusted input. Rendering a template executes the
expressions it contains, so never render a template you did not write.
"""

README_MD = """\
# Widget

Widget renders templates.

## Install

    pip install widget

## Security considerations

The admin protocol is intended for trusted networks only.

```bash
# not a heading
widget serve --admin
```

### Hardening

Bind the admin port to localhost.

## License

MIT
"""

USAGE_RST = """\
Usage
=====

Run it.

Trust model
-----------

Plugins run with the full privileges of the host process.

Examples
--------

None.
"""


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "repo_under_test"
    (root / "docs").mkdir(parents=True)
    (root / "node_modules" / "dep").mkdir(parents=True)
    (root / "SECURITY.md").write_text(SECURITY_MD)
    (root / "README.md").write_text(README_MD)
    (root / "docs" / "usage.rst").write_text(USAGE_RST)
    (root / "docs" / "THREAT_MODEL.md").write_text("Network peers are untrusted.\n")
    (root / "node_modules" / "dep" / "SECURITY.md").write_text("# Not ours\n\nSomeone else.\n")
    (root / "src.py").write_text("# Security\nprint('code is not documentation')\n")
    return root


def _by_heading(statements):
    return {s["heading"]: s for s in statements}


def test_statements_come_from_security_files_and_security_sections(tree):
    statements = ss.collect_statements(tree)
    by_heading = _by_heading(statements)

    assert {s["path"] for s in statements} == {
        "SECURITY.md",
        "docs/THREAT_MODEL.md",
        "README.md",
        "docs/usage.rst",
    }
    # Every section of a dedicated file, in file order.
    assert [s["heading"] for s in statements if s["path"] == "SECURITY.md"] == [
        "Reporting a vulnerability",
        "Threat model",
    ]
    assert by_heading["Threat model"]["source"] == "security_policy"
    assert statements[-1]["source"] == "doc_section"
    # Only security sections of general docs, each with its subsections, and a
    # comment inside a code fence is not taken for a heading.
    readme = by_heading["Security considerations"]
    assert "trusted networks only" in readme["text"]
    assert "Bind the admin port to localhost." in readme["text"]
    assert "MIT" not in readme["text"]
    assert "Install" not in by_heading
    assert "Trust model" in by_heading
    assert "Examples" not in by_heading


def test_line_ranges_point_at_the_quoted_text(tree):
    for statement in ss.collect_statements(tree):
        lines = (tree / statement["path"]).read_text().splitlines()
        quoted = "\n".join(lines[statement["start_line"] - 1 : statement["end_line"]])
        assert quoted == statement["text"]


def test_a_long_section_is_split_into_bounded_parts(tmp_path):
    body = "\n".join(f"line {n} of a long threat model" for n in range(400))
    parts = ss.statements_from_text("THREAT_MODEL.md", "threat_model", f"# Scope\n{body}\n")
    assert len(parts) > 1
    assert all(len(p["text"]) <= ss.MAX_STATEMENT_CHARS for p in parts)
    assert parts[0]["heading"] == "Scope (part 1)"
    assert parts[1]["start_line"] == parts[0]["end_line"] + 1


def test_a_symlink_is_never_followed_out_of_the_tree(tmp_path):
    outside = tmp_path / "host_file.txt"
    outside.write_text("# Host\n\nnot part of the project\n")
    root = tmp_path / "repo_under_test"
    root.mkdir()
    try:
        os.symlink(outside, root / "SECURITY.md")
        os.symlink(tmp_path, root / "docs")
    except OSError:
        pytest.skip("symlinks are not available here")

    assert ss.collect_statements(root) == []


def test_record_replaces_the_survey_and_clear_removes_it(tree, tmp_path):
    survey = RepoSurveyBackend(str(tmp_path / "survey"))
    try:
        survey.record_security_statements(
            REPO,
            [
                {
                    "path": "OLD.md",
                    "source": "doc_section",
                    "heading": "Old",
                    "start_line": 1,
                    "end_line": 1,
                    "text": "stale",
                }
            ],
        )
        summary = ss.record("Acme/Widget", tree, survey)

        stored = survey.get_security_statements(REPO)
        assert summary["statements"] == len(stored) > 0
        assert "OLD.md" not in summary["paths"]
        assert all(isinstance(s["statement_id"], int) for s in stored)

        survey.clear_survey(REPO)
        assert survey.get_security_statements(REPO) == []
    finally:
        survey.dispose()


def test_a_missing_tree_records_nothing(tmp_path):
    survey = RepoSurveyBackend(str(tmp_path / "survey"))
    try:
        summary = ss.record(REPO, tmp_path / "absent", survey)
        assert summary["statements"] == 0
        assert summary["source_dir_found"] is False
    finally:
        survey.dispose()


def test_cli_rejects_a_malformed_repo(capsys):
    assert ss.main(["not-a-repo"]) == 2
    assert "usage" in capsys.readouterr().err


def test_classify_ignores_source_files():
    assert ss.classify(Path("src/security.py")) is None
    assert ss.classify(Path("docs/security/overview.md")) == "security_docs"
