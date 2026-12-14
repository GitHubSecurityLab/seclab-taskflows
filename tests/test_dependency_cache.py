# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Tests for the offline dependency pre-fetch, with a fake fetcher and no network."""

import json
import os
from pathlib import Path

import pytest

from seclab_taskflows.mcp_servers.audit_v2 import dependency_cache as dc
from seclab_taskflows.mcp_servers.audit_v2.finding_ledger import (
    FindingLedgerBackend,
    InvalidLedgerValueError,
)

REPO = "acme/widget"
MIRROR_URL = "https://mirror.example.invalid/simple"

POETRY_LOCK = """
[[package]]
name = "requests"
version = "2.32.3"

[[package]]
name = "localdep"
version = "0.1.0"
[package.source]
type = "git"
url = "https://example.invalid/localdep.git"
"""

UV_LOCK = """
version = 1

[[package]]
name = "widget"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }
"""

GEMFILE_LOCK = """GIT
  remote: https://example.invalid/forked.git
  specs:
    forked (1.0.0)

GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.5-x86_64-linux)
      racc (~> 1.4)
    racc (1.8.0)

PLATFORMS
  x86_64-linux
"""


def _tree(root: Path, files: dict[str, str]) -> Path:
    for name, content in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(content)
    return root


class FakeFetcher:
    """Stands in for the fetch container; *outcomes* maps ecosystem to behaviour."""

    def __init__(self, outcomes=None):
        self.outcomes = outcomes or {}
        self.calls = []

    def run(self, tree, cache_dir, script, env_names):
        markers = {"go mod download": "go", "pip download": "pip", "npm ": "npm", "mvn ": "maven", "gem fetch": "ruby"}
        ecosystem = next(e for marker, e in markers.items() if marker in script)
        self.calls.append({"ecosystem": ecosystem, "tree": Path(tree), "script": script, "env": env_names})
        outcome = self.outcomes.get(ecosystem, {})
        missing = outcome.get("missing")
        if missing:
            (Path(cache_dir) / ecosystem / "missing.txt").write_text("\n".join(missing) + "\n")
        return dc.FetchRun(outcome.get("exit_code", 0), "", outcome.get("stderr", ""))


@pytest.fixture
def ledger(tmp_path):
    backend = FindingLedgerBackend(str(tmp_path / "ledger"))
    try:
        yield backend
    finally:
        backend.dispose()


def test_ecosystems_are_detected_from_root_manifests(tmp_path):
    tree = _tree(
        tmp_path,
        {
            "go.mod": "module example.invalid/widget\n",
            "go.sum": "",
            "requirements.txt": "flask==3.0.3\n",
            "package.json": "{}",
            "yarn.lock": "",
            "pom.xml": "<project/>",
            "build.gradle": "",
            "Cargo.toml": "",
            "Gemfile.lock": GEMFILE_LOCK,
            "examples/package.json": "{}",
        },
    )
    found = {e["ecosystem"]: e for e in dc.detect(tree)}
    assert set(found) == {"go", "pip", "npm", "maven", "gradle", "cargo", "ruby"}
    assert found["npm"]["lockfile"] == "yarn.lock"
    assert found["ruby"]["lockfile"] == "Gemfile.lock"


@pytest.mark.parametrize(
    ("files", "expected", "pinned"),
    [
        ({"uv.lock": UV_LOCK}, ["idna==3.7"], True),
        ({"poetry.lock": POETRY_LOCK}, ["requests==2.32.3"], True),
        ({"Pipfile.lock": json.dumps({"default": {"six": {"version": "==1.16.0"}}})}, ["six==1.16.0"], True),
        ({"requirements.txt": "flask>=3\n# comment\n-e .\nidna==3.7\n"}, ["flask>=3", "idna==3.7"], False),
        ({"pyproject.toml": '[project]\nname = "w"\ndependencies = ["click>=8"]\n'}, ["click>=8"], False),
    ],
)
def test_python_requirements_come_from_files_not_from_building_the_project(tmp_path, files, expected, pinned):
    requirements, is_pinned, _ = dc.pip_requirements(_tree(tmp_path, files))
    assert requirements == expected
    assert is_pinned is pinned


def test_gems_are_read_from_the_lockfile_and_git_gems_are_skipped(tmp_path):
    gems, note = dc.ruby_gems(_tree(tmp_path, {"Gemfile.lock": GEMFILE_LOCK}))
    assert gems == ["nokogiri 1.16.5", "racc 1.8.0"]
    assert "forked" in note


def test_fetch_scripts_never_run_the_targets_code():
    scripts = {e: dc.fetch_script(e, pinned=True, npm_ci=True) for e in ("go", "pip", "npm", "maven", "ruby")}
    assert "--ignore-scripts" in scripts["npm"]
    assert "--only-binary=:all:" in scripts["pip"]
    assert "--no-deps" in scripts["pip"]
    assert "dependency:go-offline" in scripts["maven"]
    for script in scripts.values():
        assert "pip install" not in script
        assert "setup.py" not in script
        assert "bundle install" not in script
    with pytest.raises(dc.FetchPlanError):
        dc.fetch_script("gradle")


def test_the_fetch_container_gets_the_tree_read_only_and_mirrors_by_name(monkeypatch):
    """A mirror URL may carry credentials, so its value never goes on the command line."""
    monkeypatch.setenv("SECLAB_DEPS_PIP_INDEX_URL", MIRROR_URL)
    cmd = dc.DockerFetcher(image="img").command("/data/repo_under_test", "/data/cache", "true", ["SECLAB_DEPS_PIP_INDEX_URL"])
    assert "/data/repo_under_test:/src:ro" in cmd
    assert cmd[cmd.index("-e") + 1] == "SECLAB_DEPS_PIP_INDEX_URL"
    assert not any(MIRROR_URL in arg for arg in cmd)


def test_results_are_recorded_per_ecosystem_and_only_usable_ones_go_offline(tmp_path, ledger):
    data = tmp_path / "data"
    tree = _tree(
        data / "repo_under_test",
        {
            "go.mod": "module example.invalid/widget\n",
            "go.sum": "",
            "requirements.txt": "flask==3.0.3\nnativeonly==1.0\n",
            "package.json": "{}",
            "package-lock.json": "{}",
            "build.gradle": "",
            "Cargo.toml": "",
        },
    )
    fetcher = FakeFetcher(
        {
            "pip": {"missing": ["nativeonly==1.0"]},
            "npm": {"exit_code": 1, "stderr": f"npm error 404 at {MIRROR_URL}/left-pad"},
        }
    )

    summary = dc.prepare(REPO, data, ledger, fetcher, environ={"SECLAB_DEPS_NPM_REGISTRY": MIRROR_URL})

    assert summary["targets"]["audited_commit"] == {
        "go": "fetched", "pip": "partial", "npm": "failed", "gradle": "unsupported", "cargo": "unsupported",
    }
    assert {c["ecosystem"] for c in fetcher.calls} == {"go", "pip", "npm"}
    assert all(c["tree"] == tree for c in fetcher.calls)
    status = {r["ecosystem"]: r for r in ledger.get_dependency_status(REPO)["audited_commit"]}
    assert "nativeonly==1.0" in status["pip"]["reason"]
    assert status["pip"]["pinned"] is True
    assert status["npm"]["registry"] == "configured"
    assert MIRROR_URL not in status["npm"]["reason"]
    assert "Rust toolchain" in status["cargo"]["reason"]
    env = (data / "dependency_cache" / "audited_commit" / "offline.env").read_text()
    assert "GOPROXY=off" in env
    assert "PIP_NO_INDEX=1" in env
    assert "npm_config_offline" not in env
    # The release tree was not prepared: nothing fetched, but the mount and env file exist.
    assert (data / "dependency_cache" / "latest_release" / "offline.env").read_text() == "SECLAB_DEPS_DIR=/deps\n"


def test_a_prepared_release_is_fetched_from_its_own_tree(tmp_path, ledger):
    data = tmp_path / "data"
    _tree(data / "repo_under_test", {"go.mod": "module a\n"})
    release = _tree(data / "repo_latest_release", {"go.mod": "module a\n"})
    ledger.record_target_versions(REPO, "a1b2c3d", "v2.4.0", "9f8e7d6c", "prepared", "")
    fetcher = FakeFetcher()

    dc.prepare(REPO, data, ledger, fetcher)

    assert [c["tree"] for c in fetcher.calls][-1] == release
    assert ledger.get_dependency_status(REPO)["latest_release"][0]["status"] == "fetched"


def test_a_rerun_starts_from_an_empty_cache(tmp_path, ledger):
    data = tmp_path / "data"
    _tree(data / "repo_under_test", {"go.mod": "module a\n"})
    stale = data / "dependency_cache" / "audited_commit" / "stale.txt"
    stale.parent.mkdir(parents=True)
    stale.write_text("old")

    dc.prepare(REPO, data, ledger, FakeFetcher())

    assert not stale.exists()


def test_a_gemfile_without_a_lockfile_is_never_evaluated(tmp_path, ledger):
    data = tmp_path / "data"
    _tree(data / "repo_under_test", {"Gemfile": "source 'https://rubygems.org'\n"})
    fetcher = FakeFetcher()

    dc.prepare(REPO, data, ledger, fetcher)

    assert fetcher.calls == []
    assert ledger.get_dependency_status(REPO)["audited_commit"][0]["status"] == "unsupported"


def test_the_ledger_refuses_an_unknown_status(ledger):
    with pytest.raises(InvalidLedgerValueError):
        ledger.record_dependency_fetches(REPO, "audited_commit", [{"ecosystem": "go", "status": "mostly"}])


def test_cli_rejects_a_malformed_repo(capsys):
    assert dc.main(["not-a-repo"]) == 2
    assert "usage" in capsys.readouterr().err
