# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""MCP server that resolves the versions reproduction runs against.

Reproduction runs first against the audited commit, the tree every earlier
stage read, and then against the target's latest release, so a reader can tell
whether shipped code is affected. The reproduction container has no network,
so the release tree has to be fetched here, on the host, before the stage
starts it.

What this server establishes is recorded straight into the finding ledger:
which commit was audited, which tag is the latest release, and whether that
release was made available. A reproduction attempt then takes its commit or
tag from that record, so the version a result is reported against is never a
value a model typed in.
"""

import json
import logging
import os
import re
import shutil
import zipfile
from pathlib import Path
from urllib.parse import quote

import httpx
from fastmcp import FastMCP
from pydantic import Field
from seclab_taskflow_agent.path_utils import log_file_name, mcp_data_dir

from ..utils import process_repo
from .finding_ledger import backend as ledger
from .finding_ledger_models import (
    RELEASE_NONE,
    RELEASE_PREPARED,
    RELEASE_SAME_AS_AUDITED,
    RELEASE_UNAVAILABLE,
)

# Importing the ledger configured logging for its own file; this server gets
# its own.
logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - %(levelname)s - %(message)s",
    filename=log_file_name("mcp_audit_v2_target_versions.log"),
    filemode="a",
    force=True,
)

GH_TOKEN = os.getenv("GH_TOKEN", "")
# Where the source fetch step writes its archive metadata, and where the
# release tree is extracted next to the audited one.
LOCAL_GH_DIR = mcp_data_dir("seclab-taskflows", "local_gh_resources", "LOCAL_GH_DIR")
RELEASE_WORKSPACE_DIR = "repo_latest_release"

_API = "https://api.github.com"
_TIMEOUT = 60
# GitHub names a zipball "<owner>-<repo>-<commit>.zip".
_ZIPBALL_COMMIT = re.compile(r"-([0-9a-f]{7,40})\.zip$", re.IGNORECASE)

mcp = FastMCP("AuditV2TargetVersions")


def github_client() -> httpx.AsyncClient:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if GH_TOKEN:
        headers["Authorization"] = f"Bearer {GH_TOKEN}"
    return httpx.AsyncClient(
        base_url=_API, headers=headers, follow_redirects=True, timeout=_TIMEOUT
    )


def audited_commit_from_fetch(data_dir, owner: str, repo: str) -> str:
    """The commit the source fetch step downloaded, or "" if it is not recorded.

    The fetch step stores the archive's filename, which GitHub derives from the
    commit it served, whether that was the default branch or a ref pinned
    with SECLAB_SOURCE_REF. That is the only record of what was actually
    audited: asking the API for the default branch now could name a later
    commit. When the fetch was pinned to a full commit SHA that the filename
    agrees with, the full SHA is returned.
    """
    path = Path(data_dir) / owner / f"{repo}_source_metadata.json"
    try:
        metadata = json.loads(path.read_text())
        filename = metadata.get("source_filename") or ""
        pinned = (metadata.get("source_ref") or "").lower()
    except (OSError, ValueError, AttributeError):
        return ""
    match = _ZIPBALL_COMMIT.search(filename)
    if not match:
        return ""
    served = match.group(1).lower()
    if re.fullmatch(r"[0-9a-f]{40}", pinned) and pinned.startswith(served):
        return pinned
    return served


def safe_extract_zipball(zip_path: Path, target_dir: Path) -> None:
    """Extract a GitHub zipball without its root directory, refusing any path that escapes."""
    if target_dir.is_symlink() or target_dir.is_file():
        target_dir.unlink()
    elif target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True)
    target_dir = target_dir.resolve()
    with zipfile.ZipFile(zip_path) as archive:
        for entry in archive.infolist():
            if entry.is_dir():
                continue
            parts = Path(entry.filename).parts[1:]
            if not parts or any(part in ("", ".", "..") for part in parts):
                msg = f"invalid path in release archive: {entry.filename}"
                raise RuntimeError(msg)
            destination = (target_dir / Path(*parts)).resolve()
            if os.path.commonpath([str(destination), str(target_dir)]) != str(target_dir):
                msg = f"invalid path in release archive: {entry.filename}"
                raise RuntimeError(msg)
            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(entry) as source, destination.open("wb") as dest:
                shutil.copyfileobj(source, dest)


async def latest_release(client, owner: str, repo: str) -> dict | None:
    """The latest published release as ``{tag, commit, published_at}``, or None if there is none."""
    response = await client.get(f"/repos/{owner}/{repo}/releases/latest")
    if response.status_code == 404:
        return None
    response.raise_for_status()
    release = response.json()
    tag = release["tag_name"]
    commit = await client.get(f"/repos/{owner}/{repo}/commits/{quote(tag, safe='')}")
    commit.raise_for_status()
    return {
        "tag": tag,
        "commit": commit.json()["sha"].lower(),
        "published_at": release.get("published_at") or "",
    }


async def resolve_commit(client, owner: str, repo: str, ref: str) -> str:
    """The full commit SHA *ref* names."""
    response = await client.get(f"/repos/{owner}/{repo}/commits/{quote(ref, safe='')}")
    response.raise_for_status()
    return response.json()["sha"].lower()


async def resolve_latest_release(client, owner: str, repo: str):
    """Return ``(tag, commit)`` for the latest published release, or None if there is none."""
    release = await latest_release(client, owner, repo)
    return None if release is None else (release["tag"], release["commit"])


async def download_release_tree(client, owner: str, repo: str, tag: str, data_dir) -> Path:
    archive = Path(data_dir) / owner / f"{repo}_latest_release.zip"
    archive.parent.mkdir(parents=True, exist_ok=True)
    async with client.stream("GET", f"/repos/{owner}/{repo}/zipball/{quote(tag, safe='')}") as r:
        r.raise_for_status()
        with archive.open("wb") as out:
            async for chunk in r.aiter_bytes():
                out.write(chunk)
    target = Path(data_dir) / RELEASE_WORKSPACE_DIR
    safe_extract_zipball(archive, target)
    return target


async def prepare(owner: str, repo: str, data_dir) -> dict:
    """Resolve both versions, fetch the release tree when it differs, and record the result."""
    repo_id = process_repo(owner, repo)
    owner, repo = repo_id.split("/", 1)
    audited = audited_commit_from_fetch(data_dir, owner, repo)
    # A tree left by an earlier run must not be mistaken for this target's release.
    release_dir = Path(data_dir) / RELEASE_WORKSPACE_DIR
    if release_dir.is_dir() and not release_dir.is_symlink():
        shutil.rmtree(release_dir)
    tag, commit, reason = "", "", ""
    try:
        async with github_client() as client:
            release = await resolve_latest_release(client, owner, repo)
            if release is None:
                status, reason = RELEASE_NONE, "the target has no published release"
            else:
                tag, commit = release
                if audited and commit.startswith(audited):
                    status = RELEASE_SAME_AS_AUDITED
                    reason = f"{tag} is the audited commit {audited}"
                else:
                    await download_release_tree(client, owner, repo, tag, data_dir)
                    status = RELEASE_PREPARED
                    if not audited:
                        reason = "the audited commit is not recorded, so it was not compared"
    except (httpx.HTTPError, KeyError, ValueError, RuntimeError, OSError, zipfile.BadZipFile) as exc:
        logging.exception("could not prepare the latest release of %s", repo_id)
        status, reason = RELEASE_UNAVAILABLE, f"{type(exc).__name__}: {exc}"
    record = ledger.record_target_versions(repo_id, audited, tag, commit, status, reason)
    record["release_workspace"] = str(release_dir) if status == RELEASE_PREPARED else ""
    return record


@mcp.tool()
async def prepare_latest_release(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
):
    """Resolve the audited commit and latest release, and fetch the release source if it differs.

    Records the result in the finding ledger, which then fills in the commit or
    tag on every reproduction attempt. Never fails: a release that cannot be
    resolved or fetched is recorded as `unavailable` with the reason.
    """
    return json.dumps(await prepare(owner, repo, LOCAL_GH_DIR))


if __name__ == "__main__":
    mcp.run(show_banner=False)
