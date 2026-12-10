# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

import json
import os
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

import seclab_taskflows.mcp_servers.local_gh_resources as lgr_mod
from seclab_taskflows.mcp_servers.audit_v2.target_versions import audited_commit_from_fetch


ROOT = "owner-repo-abc1234"


def _make_zip(zip_path: Path, files: dict[str, str]) -> None:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w") as zf:
        for path, content in files.items():
            zf.writestr(f"{ROOT}/{path}", content)


class TestSourceExtraction:
    def test_safe_extract_strips_github_zipball_root(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            zip_path = Path(tmp_dir) / "owner" / "repo.zip"
            target_dir = lgr_mod._source_extract_path(tmp_dir)
            _make_zip(zip_path, {"src/main.py": "print('hello')\n", "README.md": "# Repo\n"})

            lgr_mod._safe_extract_source_zip(zip_path, target_dir)

            assert (target_dir / "src" / "main.py").read_text() == "print('hello')\n"
            assert (target_dir / "README.md").read_text() == "# Repo\n"
            assert not (target_dir / ROOT).exists()

    def test_safe_extract_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            zip_path = Path(tmp_dir) / "owner" / "repo.zip"
            zip_path.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr(f"{ROOT}/../evil.py", "bad\n")

            with pytest.raises(RuntimeError, match="Invalid path"):
                lgr_mod._safe_extract_source_zip(zip_path, Path(tmp_dir) / "owner" / "repo")

    def test_safe_extract_replaces_existing_target_symlink(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            zip_path = Path(tmp_dir) / "owner" / "repo.zip"
            target_dir = Path(tmp_dir) / "owner" / "repo"
            outside_dir = Path(tmp_dir) / "outside"
            outside_dir.mkdir()
            _make_zip(zip_path, {"main.py": "print('hello')\n"})
            target_dir.symlink_to(outside_dir, target_is_directory=True)

            lgr_mod._safe_extract_source_zip(zip_path, target_dir)

            assert not target_dir.is_symlink()
            assert (target_dir / "main.py").read_text() == "print('hello')\n"
            assert list(outside_dir.iterdir()) == []

    @pytest.mark.asyncio
    async def test_clear_local_repo_removes_archive_and_extracted_source(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            owner_dir = Path(tmp_dir) / "owner"
            source_zip = owner_dir / "repo.zip"
            extracted_dir = lgr_mod._source_extract_path(tmp_dir)
            _make_zip(source_zip, {"main.py": "print('hello')\n"})
            extracted_dir.mkdir(parents=True)
            (extracted_dir / "main.py").write_text("print('hello')\n")

            with patch.object(lgr_mod, "LOCAL_GH_DIR", os.path.realpath(tmp_dir)):
                result = await lgr_mod.clear_local_repo(owner="owner", repo="repo")

            assert result == "Cleared the locally stored owner/repo"
            assert not source_zip.exists()
            assert not extracted_dir.exists()

    def test_source_extract_path_is_fixed_for_repo_under_test(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            assert lgr_mod._source_extract_path(tmp_dir) == Path(tmp_dir) / "repo_under_test"


class TestPinnedSourceRef:
    """SECLAB_SOURCE_REF pins the fetch; unset keeps today's default-branch request."""

    @pytest.fixture
    def github(self, monkeypatch):
        requested = []
        archive = Path(tempfile.mkdtemp()) / "served.zip"
        _make_zip(archive, {"app.py": "print('pinned')\n"})

        def handler(request):
            requested.append(request.url.raw_path.decode())
            return httpx.Response(
                200,
                content=archive.read_bytes(),
                headers={"content-disposition": f"attachment; filename={ROOT}.zip"},
            )

        real = httpx.AsyncClient
        monkeypatch.setattr(
            lgr_mod.httpx, "AsyncClient", lambda *a, **kw: real(*a, transport=httpx.MockTransport(handler), **kw)
        )
        monkeypatch.delenv(lgr_mod.SOURCE_REF_ENV, raising=False)
        return requested

    async def _fetch(self, tmp_path):
        result = await lgr_mod._fetch_source_zip("owner", "repo", tmp_path)
        metadata_path = tmp_path / "owner" / "repo_source_metadata.json"
        metadata = json.loads(metadata_path.read_text()) if metadata_path.exists() else None
        return result, metadata

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("ref", "path"),
        [
            (None, "/repos/owner/repo/zipball"),
            ("", "/repos/owner/repo/zipball"),
            ("abc1234", "/repos/owner/repo/zipball/abc1234"),
            ("abc1234" + "0" * 33, "/repos/owner/repo/zipball/abc1234" + "0" * 33),
            ("v2.4.0", "/repos/owner/repo/zipball/v2.4.0"),
            ("release/2.x", "/repos/owner/repo/zipball/release%2F2.x"),
        ],
    )
    async def test_the_requested_ref_selects_the_zipball(self, github, tmp_path, monkeypatch, ref, path):
        if ref is not None:
            monkeypatch.setenv(lgr_mod.SOURCE_REF_ENV, ref)

        result, metadata = await self._fetch(tmp_path)

        assert "extracted successfully" in result
        assert github == [path]
        assert (tmp_path / lgr_mod.SOURCE_WORKSPACE_DIR / "app.py").exists()
        if ref:
            assert metadata == {"source_filename": f"{ROOT}.zip", "source_ref": ref}
        else:
            assert metadata == {"source_filename": f"{ROOT}.zip"}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "ref",
        ["-rf", "../main", "main..dev", "v1 .2", " v1.2", "v1.2\n", "feature/", "x.lock", "a//b", "$(id)", "v" * 300, "HEAD@{1}"],
    )
    async def test_an_invalid_ref_fails_instead_of_fetching_the_default_branch(
        self, github, tmp_path, monkeypatch, ref
    ):
        monkeypatch.setenv(lgr_mod.SOURCE_REF_ENV, ref)
        stale = lgr_mod._source_archive_path("owner", "repo", tmp_path)
        _make_zip(stale, {"app.py": "old"})
        monkeypatch.setattr(lgr_mod, "LOCAL_GH_DIR", tmp_path)

        result = await lgr_mod.fetch_repo_from_gh("owner", "repo")

        assert result.startswith(f"Error: invalid {lgr_mod.SOURCE_REF_ENV}")
        assert github == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("ref", "expected"),
        [
            ("abc1234" + "5" * 33, "abc1234" + "5" * 33),
            ("v2.4.0", "abc1234"),
            ("fff1234" + "5" * 33, "abc1234"),
        ],
    )
    @pytest.mark.usefixtures("github")
    async def test_audit_v2_takes_the_audited_commit_from_the_pinned_archive(
        self, tmp_path, monkeypatch, ref, expected
    ):
        monkeypatch.setenv(lgr_mod.SOURCE_REF_ENV, ref)
        await self._fetch(tmp_path)

        assert audited_commit_from_fetch(tmp_path, "owner", "repo") == expected
