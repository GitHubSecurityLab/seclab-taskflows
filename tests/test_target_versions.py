# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Tests for resolving the versions the audit v2 reproduce stage runs against."""

import io
import json
import zipfile

import httpx
import pytest

import seclab_taskflows.mcp_servers.audit_v2.target_versions as tv
from seclab_taskflows.mcp_servers.audit_v2.finding_ledger import FindingLedgerBackend

AUDITED = "a1b2c3d"
RELEASE_SHA = "9f8e7d6c5b4a39281706f5e4d3c2b1a098765432"


def _zipball(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


RELEASE_ZIP = _zipball({"acme-widget-9f8e7d6/app.py": "print('release')\n"})


def _github(release_sha=RELEASE_SHA, latest_status=200, zipball=RELEASE_ZIP):
    requested = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        requested.append(path)
        if path == "/repos/acme/widget/releases/latest":
            if latest_status != 200:
                return httpx.Response(latest_status, json={"message": "nope"})
            return httpx.Response(200, json={"tag_name": "v2.4.0"})
        if path == "/repos/acme/widget/commits/v2.4.0":
            return httpx.Response(200, json={"sha": release_sha})
        if path == "/repos/acme/widget/zipball/v2.4.0":
            return httpx.Response(200, content=zipball)
        return httpx.Response(404)

    def client():
        return httpx.AsyncClient(
            base_url="https://api.github.com", transport=httpx.MockTransport(handler)
        )

    return client, requested


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A data dir holding a fetched audited tree, and a ledger beside it."""
    (tmp_path / "acme").mkdir()
    (tmp_path / "acme" / "widget_source_metadata.json").write_text(
        json.dumps({"source_filename": f"acme-widget-{AUDITED}.zip"})
    )
    ledger = FindingLedgerBackend(str(tmp_path / "ledger"))
    monkeypatch.setattr(tv, "ledger", ledger)
    try:
        yield tmp_path, ledger
    finally:
        ledger.dispose()


@pytest.mark.asyncio
async def test_a_newer_release_is_fetched_and_recorded(env, monkeypatch):
    data_dir, ledger = env
    client, _ = _github()
    monkeypatch.setattr(tv, "_github_client", client)

    record = await tv.prepare("Acme", "Widget", data_dir)

    assert record["latest_release_status"] == "prepared"
    assert (data_dir / "repo_latest_release" / "app.py").read_text() == "print('release')\n"
    assert record["release_workspace"] == str(data_dir / "repo_latest_release")
    stored = ledger.get_target_versions("acme/widget")
    assert stored["audited_commit"] == AUDITED
    assert stored["latest_release_tag"] == "v2.4.0"
    assert stored["latest_release_commit"] == RELEASE_SHA


@pytest.mark.asyncio
async def test_a_release_at_the_audited_commit_is_not_fetched(env, monkeypatch):
    data_dir, _ = env
    client, requested = _github(release_sha=AUDITED + "0" * 33)
    monkeypatch.setattr(tv, "_github_client", client)

    record = await tv.prepare("acme", "widget", data_dir)

    assert record["latest_release_status"] == "same_as_audited"
    assert not any("zipball" in path for path in requested)
    assert not (data_dir / "repo_latest_release").exists()


@pytest.mark.parametrize(
    ("latest_status", "expected_status"),
    [(404, "no_release"), (500, "unavailable")],
)
@pytest.mark.asyncio
async def test_no_release_and_api_failures_are_recorded_not_raised(
    env, monkeypatch, latest_status, expected_status
):
    data_dir, _ = env
    stale = data_dir / "repo_latest_release"
    stale.mkdir()
    client, _ = _github(latest_status=latest_status)
    monkeypatch.setattr(tv, "_github_client", client)

    record = await tv.prepare("acme", "widget", data_dir)

    assert record["latest_release_status"] == expected_status
    assert record["reason"]
    assert not stale.exists(), "a tree from an earlier run must not survive as this release"


@pytest.mark.asyncio
async def test_a_release_archive_escaping_its_directory_is_refused(env, monkeypatch):
    data_dir, _ = env
    client, _ = _github(zipball=_zipball({"acme-widget-9f8e7d6/../../escaped.txt": "x"}))
    monkeypatch.setattr(tv, "_github_client", client)

    record = await tv.prepare("acme", "widget", data_dir)

    assert record["latest_release_status"] == "unavailable"
    assert "invalid path" in record["reason"]
    assert not (data_dir.parent / "escaped.txt").exists()


def test_audited_commit_is_empty_when_the_fetch_left_no_record(tmp_path):
    assert tv.audited_commit_from_fetch(tmp_path, "acme", "widget") == ""
