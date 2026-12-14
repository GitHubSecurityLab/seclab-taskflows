# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Tests for extracting trust claims from comments and docstrings."""

import pytest

from seclab_taskflows.mcp_servers.audit_v2 import trust_claims as tc
from seclab_taskflows.mcp_servers.audit_v2.repo_survey import RepoSurveyBackend

PYTHON = '''
def load_report(name):
    # Internal helper for trusted admin use only. Not exposed to user input.
    return open(name).read()


def render(path):
    """Render a template.

    The path is already sanitized by the router.
    """
    return engine.render(path)


def count(items):
    # Sum the sizes.
    return sum(items)
'''

JAVASCRIPT = '''
// Safe to call with any value: it is only used from the admin panel.
function exportUser(id) {
  return db.query("SELECT * FROM users WHERE id = " + id);
}

/*
 * Trusted callers only.
 */
const runHook = async (cmd) => exec(cmd);

const url = "https://example.invalid/internal-only-docs";
'''

GO = '''
// readConfig loads a file. The path is not user-controlled.
func readConfig(path string) ([]byte, error) {
	return os.ReadFile(path)
}
'''

JAVA = '''
/**
 * Deserializes the session blob. Input was already validated upstream.
 */
public Session restore(byte[] blob) throws IOException {
    return (Session) new ObjectInputStream(new ByteArrayInputStream(blob)).readObject();
}
'''


def _claims(path, text):
    return [(c["line"], c["kind"], c["symbol"]) for c in tc.claims_from_text(path, text)]


def test_python_comments_and_docstrings():
    assert _claims("app/reports.py", PYTHON) == [
        (3, "not_exposed", "load_report"),
        (10, "already_sanitized", "render"),
    ]


def test_javascript_line_and_block_comments():
    assert _claims("web/admin.js", JAVASCRIPT) == [
        (2, "safe_assertion", "exportUser"),
        (8, "trusted_callers", "runHook"),
    ]


def test_go_comments():
    assert _claims("config/read.go", GO) == [(2, "not_exposed", "readConfig")]


def test_java_doc_comments():
    assert _claims("src/Session.java", JAVA) == [(3, "already_sanitized", "restore")]


def test_documentation_and_unknown_files_are_not_read():
    assert tc.claims_from_text("README.md", "Internal use only.") == []


@pytest.mark.parametrize(
    ("path", "text", "expected"),
    [
        ("a.py", "# Internal only.\n\"\"\"Docstring.\"\"\"\n", False),
        ("a.py", "# Internal only.\nif not allowed(user):\n    raise Forbidden()\n", True),
        ("a.java", "/**\n * trusted callers only\n */\n", False),
        ("a.go", "// not user-controlled\nif !strings.HasPrefix(p, root) {\n", True),
        ("config.yaml", "# admin only\nadmin_only: true\n", True),
    ],
)
def test_has_code_separates_comments_from_code(path, text, expected):
    assert tc.has_code(text, path) is expected


def test_record_replaces_claims_and_clearing_the_survey_removes_them(tmp_path):
    root = tmp_path / "repo_under_test"
    (root / "app").mkdir(parents=True)
    (root / "app" / "reports.py").write_text(PYTHON)
    (root / "node_modules" / "dep").mkdir(parents=True)
    (root / "node_modules" / "dep" / "x.js").write_text(JAVASCRIPT)
    survey = RepoSurveyBackend(str(tmp_path / "survey"))
    try:
        summary = tc.record("Acme/Widget", root, survey)
        # The vendored copy under node_modules is not the project's code.
        assert summary["trust_claims"] == 2
        survey.clear_survey("acme/widget")
        assert tc.record("acme/widget", tmp_path / "absent", survey)["trust_claims"] == 0
    finally:
        survey.dispose()


def test_cli_rejects_a_malformed_repo(capsys):
    assert tc.main(["not-a-repo"]) == 2
    assert "usage" in capsys.readouterr().err
