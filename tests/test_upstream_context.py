# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Tests for recording what was already public upstream when a repo was audited."""

import json
import os

import httpx
import pytest

from seclab_taskflows.mcp_servers.audit_v2 import upstream_context as uc
from seclab_taskflows.mcp_servers.audit_v2.finding_ledger import FindingLedgerBackend

REPO = "acme/widget"

POM = """<project>
  <parent><groupId>org.acme</groupId><artifactId>acme-parent</artifactId></parent>
  <artifactId>widget-core</artifactId>
  <dependencies>
    <dependency><groupId>org.other</groupId><artifactId>lib</artifactId></dependency>
  </dependencies>
</project>
"""


def _advisory(ghsa, cwe="CWE-22", withdrawn=None, **extra):
    return {
        "ghsa_id": ghsa,
        "cve_id": f"CVE-2026-{ghsa[-4:]}",
        "html_url": f"https://github.com/advisories/{ghsa}",
        "summary": "Path traversal in file download",
        "description": "The handler in src/api/files.py joins the name unchecked.",
        "severity": "high",
        "cvss": {"score": 7.5},
        "cwes": [{"cwe_id": cwe, "name": "Path Traversal"}],
        "vulnerabilities": [
            {
                "package": {"ecosystem": "npm", "name": "acme-widget"},
                "vulnerable_version_range": "< 2.4.1",
                "first_patched_version": "2.4.1",
                "vulnerable_functions": ["downloadFile"],
            }
        ],
        "published_at": "2026-01-02T00:00:00Z",
        "withdrawn_at": withdrawn,
        **extra,
    }


def _github(fail=()):
    """A fake GitHub API. Paths in *fail* return 500."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in fail:
            return httpx.Response(500, json={"message": "boom"})
        if path == "/repos/acme/widget/security-advisories":
            assert request.url.params["state"] == "published"
            if request.url.params.get("page") == "2":
                return httpx.Response(200, json=[_advisory("GHSA-bbbb-bbbb-0002")])
            return httpx.Response(
                200,
                json=[_advisory("GHSA-aaaa-aaaa-0001"), _advisory("GHSA-dddd-dddd-0004", withdrawn="2026-02-01")],
                headers={
                    "Link": '<https://api.github.com/repos/acme/widget/security-advisories?state=published&page=2>; rel="next"'
                },
            )
        if path == "/advisories":
            assert request.url.params["ecosystem"] == "npm"
            assert request.url.params["affects"] == "acme-widget"
            return httpx.Response(
                200,
                json=[_advisory("GHSA-aaaa-aaaa-0001"), _advisory("GHSA-cccc-cccc-0003", cwe="CWE-79")],
            )
        if path == "/repos/acme/widget/releases/latest":
            return httpx.Response(
                200, json={"tag_name": "v2.4.0", "published_at": "2026-03-01T00:00:00Z"}
            )
        if path == "/repos/acme/widget/commits/v2.4.0":
            return httpx.Response(200, json={"sha": "9F8E7D6C"})
        if path == "/repos/acme/widget/commits/a1b2c3d":
            return httpx.Response(200, json={"sha": "A1B2C3D" + "4" * 33})
        return httpx.Response(404)

    def client():
        return httpx.AsyncClient(
            base_url="https://api.github.com", transport=httpx.MockTransport(handler)
        )

    return client


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "repo_under_test"
    root.mkdir()
    (root / "package.json").write_text(json.dumps({"name": "acme-widget", "version": "2.4.0"}))
    return root


@pytest.fixture
def ledger(tmp_path):
    backend = FindingLedgerBackend(str(tmp_path / "ledger"))
    try:
        yield backend
    finally:
        backend.dispose()


def test_packages_are_read_from_root_manifests(tmp_path):
    root = tmp_path / "repo_under_test"
    (root / "examples").mkdir(parents=True)
    (root / "package.json").write_text(json.dumps({"name": "acme-widget"}))
    (root / "pyproject.toml").write_text('[build-system]\nname = "no"\n[project]\nname = "acme-widget-py"\n')
    (root / "go.mod").write_text("module github.com/acme/widget/v2\n\ngo 1.22\n")
    (root / "Cargo.toml").write_text('[package]\nname = "acme_widget"\n[dependencies]\nname = "no"\n')
    (root / "pom.xml").write_text(POM)
    (root / "widget.gemspec").write_text('Gem::Specification.new do |spec|\n  spec.name = "acme-widget"\nend\n')
    (root / "examples" / "package.json").write_text(json.dumps({"name": "not-published"}))

    packages = {(p["ecosystem"], p["name"]) for p in uc.detect_packages(root)}

    assert packages == {
        ("npm", "acme-widget"),
        ("pip", "acme-widget-py"),
        ("go", "github.com/acme/widget/v2"),
        ("rust", "acme_widget"),
        ("maven", "org.acme:widget-core"),
        ("rubygems", "acme-widget"),
    }


def test_a_symlinked_manifest_is_not_read(tmp_path):
    outside = tmp_path / "elsewhere.json"
    outside.write_text(json.dumps({"name": "host-file"}))
    root = tmp_path / "repo_under_test"
    root.mkdir()
    try:
        os.symlink(outside, root / "package.json")
    except OSError:
        pytest.skip("symlinks are not available here")
    assert uc.detect_packages(root) == []


@pytest.mark.asyncio
async def test_advisories_from_both_sources_are_recorded_once(tree, ledger, monkeypatch):
    monkeypatch.setattr(uc, "_github_client", _github())

    summary = await uc.record("Acme/Widget", tree, ledger)

    assert summary["status"] == "complete"
    context = ledger.get_upstream_context(REPO)
    by_id = {a["advisory_id"]: a for a in context["advisories"]}
    # Withdrawn advisories are not recorded; one listed by both sources is kept once.
    assert set(by_id) == {"GHSA-aaaa-aaaa-0001", "GHSA-bbbb-bbbb-0002", "GHSA-cccc-cccc-0003"}
    assert by_id["GHSA-aaaa-aaaa-0001"]["sources"] == ["repository", "global"]
    assert by_id["GHSA-cccc-cccc-0003"]["sources"] == ["global"]
    assert by_id["GHSA-aaaa-aaaa-0001"]["packages"][0]["patched_versions"] == "2.4.1"
    assert by_id["GHSA-aaaa-aaaa-0001"]["cwes"] == ["CWE-22"]
    # An advisory's rating is not imported into a ledger that records none.
    assert not any("severity" in a or "cvss" in a for a in context["advisories"])
    assert context["latest_release"] == {
        "tag": "v2.4.0",
        "commit": "9f8e7d6c",
        "published_at": "2026-03-01T00:00:00Z",
    }
    assert context["packages"] == [
        {"ecosystem": "npm", "name": "acme-widget", "manifest": "package.json"}
    ]


@pytest.mark.parametrize(
    ("fail", "status"),
    [
        ({"/advisories"}, "partial"),
        (
            {
                "/repos/acme/widget/security-advisories",
                "/advisories",
                "/repos/acme/widget/releases/latest",
            },
            "unavailable",
        ),
    ],
)
@pytest.mark.asyncio
async def test_api_failures_are_recorded_with_the_reason(tree, ledger, monkeypatch, fail, status):
    monkeypatch.setattr(uc, "_github_client", _github(fail=fail))

    await uc.record(REPO, tree, ledger)

    context = ledger.get_upstream_context(REPO)
    assert context["status"] == status
    assert "HTTPStatusError" in context["reason"]


@pytest.mark.asyncio
async def test_a_tree_without_manifests_still_checks_repository_advisories(tmp_path, ledger, monkeypatch):
    monkeypatch.setattr(uc, "_github_client", _github())

    await uc.record(REPO, tmp_path / "empty", ledger)

    context = ledger.get_upstream_context(REPO)
    assert context["status"] == "complete"
    assert "no package manifest" in context["reason"]
    assert {a["advisory_id"] for a in context["advisories"]} == {
        "GHSA-aaaa-aaaa-0001",
        "GHSA-bbbb-bbbb-0002",
    }


def test_cli_rejects_a_malformed_repo(capsys):
    assert uc.main(["not-a-repo"]) == 2
    assert "usage" in capsys.readouterr().err


@pytest.mark.asyncio
async def test_the_audited_commit_is_resolved_to_a_full_sha(tree, ledger, monkeypatch):
    """Report permalinks are pinned to it, and the fetch only records an abbreviation."""
    data_dir = tree.parent
    (data_dir / "acme").mkdir()
    (data_dir / "acme" / "widget_source_metadata.json").write_text(
        json.dumps({"source_filename": "acme-widget-a1b2c3d.zip"})
    )
    monkeypatch.setattr(uc, "_github_client", _github())

    summary = await uc.record(REPO, tree, ledger, data_dir)

    assert summary["audited_commit"] == "a1b2c3d" + "4" * 33
    assert ledger.get_upstream_context(REPO)["audited_commit"] == "a1b2c3d" + "4" * 33
