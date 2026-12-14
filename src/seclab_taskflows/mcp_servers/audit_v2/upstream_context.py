# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Record what was already public about a repository when it was audited.

A finding is wasted if the bug has already been disclosed, or fixed and
released, by the time anyone acts on it. So the survey records, from code, the
published advisories that apply to the repository and its latest release, and
the ledger keeps them where the contest and report stages can read but not
change them.

Two advisory sources are queried with the run's GitHub token:

- the repository's own published security advisories, and
- the global advisory database, for each package the repository publishes.
  The packages are read from the manifests at the root of the source tree.

Withdrawn advisories are not recorded, and neither is any advisory's severity
or score: the ledger records no severity for its own findings and should not
import one.

Run it as a shell step:

    python -m seclab_taskflows.mcp_servers.audit_v2.upstream_context owner/repo

It reads the source tree from ``AUDIT_V2_SOURCE_DIR`` (default
``$DATA_DIR/repo_under_test``) and writes to the ledger in
``FINDING_LEDGER_DIR``. Once its arguments are valid it always exits 0: an API
failure is recorded as a ``partial`` or ``unavailable`` context with the
reason, so the survey never stops on it and a reader can tell "no advisories"
from "could not look".
"""

import asyncio
import json
import logging
import os
import re
import sys
from pathlib import Path

import httpx
from seclab_taskflow_agent.path_utils import log_file_name

from ..utils import normalize_repo
from . import target_versions
from .finding_ledger import backend as ledger_backend
from .finding_ledger_models import (
    ADVISORY_SOURCE_GLOBAL,
    ADVISORY_SOURCE_REPOSITORY,
    UPSTREAM_COMPLETE,
    UPSTREAM_PARTIAL,
    UPSTREAM_UNAVAILABLE,
)

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - %(levelname)s - %(message)s",
    filename=log_file_name("mcp_audit_v2_upstream_context.log"),
    filemode="a",
    force=True,
)

MAX_MANIFEST_BYTES = 1_000_000
MAX_PAGES = 5
MAX_DESCRIPTION_CHARS = 8000


def _github_client() -> httpx.AsyncClient:
    return target_versions.github_client()


def _read(root: Path, name: str) -> str:
    """A manifest at the root of the tree, or "" if it is absent, oversized or a symlink."""
    path = root / name
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_MANIFEST_BYTES:
            return ""
        return path.read_text(errors="replace")
    except OSError:
        return ""


def _section_value(text: str, section: str, key: str) -> str:
    """``key`` from ``[section]`` of a TOML or INI file, read without a parser.

    Only the simple ``key = "value"`` form is needed for a package name, and
    reading it this way behaves the same on every supported Python.
    """
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        header = re.match(r"^\[\s*([^\]]+?)\s*\]$", line)
        if header:
            current = header.group(1)
            continue
        if current == section:
            match = re.match(rf"^{re.escape(key)}\s*[=:]\s*[\"']?([^\"'#\s]+)", line)
            if match:
                return match.group(1)
    return ""


def _json_name(text: str) -> str:
    try:
        name = json.loads(text).get("name")
    except (ValueError, AttributeError):
        return ""
    return name if isinstance(name, str) else ""


def _maven_coordinates(text: str) -> str:
    """``groupId:artifactId`` of a POM, read with patterns rather than an XML parser.

    The POM comes from the audited tree and is parsed on the host, so it is
    not handed to an XML parser. The project's own coordinates are the first
    ones outside the parent, dependency, build and profile blocks.
    """
    parent = re.search(r"<parent>(.*?)</parent>", text, re.DOTALL)
    body = re.sub(
        r"<(parent|dependencies|dependencyManagement|build|profiles|plugins|modules)>.*?</\1>",
        "",
        text,
        flags=re.DOTALL,
    )
    artifact = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", body)
    group = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", body)
    if not group and parent:
        group = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", parent.group(1))
    if not (artifact and group) or "${" in group.group(1) + artifact.group(1):
        return ""
    return f"{group.group(1)}:{artifact.group(1)}"


def detect_packages(source_dir) -> list[dict]:
    """Packages published from the root of the tree, as ``{ecosystem, name, manifest}``.

    Ecosystem names are the ones the advisory database uses. Only the root is
    read: nested manifests in a monorepo usually belong to examples, tests or
    tooling, and guessing among them would query the wrong packages.
    """
    root = Path(source_dir)
    found = []

    def add(ecosystem, name, manifest):
        if name and {"ecosystem": ecosystem, "name": name} not in [
            {"ecosystem": p["ecosystem"], "name": p["name"]} for p in found
        ]:
            found.append({"ecosystem": ecosystem, "name": name, "manifest": manifest})

    add("npm", _json_name(_read(root, "package.json")), "package.json")
    add("composer", _json_name(_read(root, "composer.json")), "composer.json")
    pyproject = _read(root, "pyproject.toml")
    add(
        "pip",
        _section_value(pyproject, "project", "name")
        or _section_value(pyproject, "tool.poetry", "name"),
        "pyproject.toml",
    )
    add("pip", _section_value(_read(root, "setup.cfg"), "metadata", "name"), "setup.cfg")
    setup_py = re.search(r"\bname\s*=\s*[\"']([^\"']+)[\"']", _read(root, "setup.py"))
    add("pip", setup_py.group(1) if setup_py else "", "setup.py")
    add("rust", _section_value(_read(root, "Cargo.toml"), "package", "name"), "Cargo.toml")
    go_mod = re.search(r"^module\s+(\S+)", _read(root, "go.mod"), re.MULTILINE)
    add("go", go_mod.group(1) if go_mod else "", "go.mod")
    add("maven", _maven_coordinates(_read(root, "pom.xml")), "pom.xml")
    if root.is_dir():
        for gemspec in sorted(root.glob("*.gemspec")):
            spec = re.search(r"\.name\s*=\s*[\"']([^\"']+)[\"']", _read(root, gemspec.name))
            add("rubygems", spec.group(1) if spec else "", gemspec.name)
    return found


async def _paged(client, path: str, params: dict) -> list:
    items: list = []
    url, query = path, {**params, "per_page": 100}
    for _ in range(MAX_PAGES):
        response = await client.get(url, params=query)
        response.raise_for_status()
        items.extend(response.json())
        next_url = response.links.get("next", {}).get("url")
        if not next_url:
            break
        url, query = next_url, None
    return items


def _patched(vulnerability: dict) -> str:
    patched = vulnerability.get("patched_versions") or vulnerability.get("first_patched_version")
    if isinstance(patched, dict):
        patched = patched.get("identifier")
    return patched or ""


def normalize_advisory(raw: dict, source: str) -> dict | None:
    """The fields the ledger keeps from an advisory, or None for a withdrawn one."""
    if raw.get("withdrawn_at") or not raw.get("ghsa_id"):
        return None
    packages, functions = [], []
    for vulnerability in raw.get("vulnerabilities") or []:
        package = vulnerability.get("package") or {}
        packages.append(
            {
                "ecosystem": package.get("ecosystem") or "",
                "name": package.get("name") or "",
                "vulnerable_version_range": vulnerability.get("vulnerable_version_range") or "",
                "patched_versions": _patched(vulnerability),
            }
        )
        for function in vulnerability.get("vulnerable_functions") or []:
            if function not in functions:
                functions.append(function)
    return {
        "advisory_id": raw["ghsa_id"],
        "cve_id": raw.get("cve_id") or "",
        "sources": [source],
        "url": raw.get("html_url") or "",
        "summary": raw.get("summary") or "",
        "description": (raw.get("description") or "")[:MAX_DESCRIPTION_CHARS],
        "cwes": [c["cwe_id"] for c in raw.get("cwes") or [] if c.get("cwe_id")],
        "packages": packages,
        "vulnerable_functions": functions,
        "published_at": raw.get("published_at") or "",
    }


def _merge(advisories: dict, raw_items: list, source: str) -> None:
    for raw in raw_items:
        advisory = normalize_advisory(raw, source)
        if advisory is None:
            continue
        existing = advisories.get(advisory["advisory_id"])
        if existing is None:
            advisories[advisory["advisory_id"]] = advisory
        elif source not in existing["sources"]:
            existing["sources"].append(source)


async def gather(repo: str, source_dir, data_dir=None) -> dict:
    """Query everything for *repo* and return the record the ledger stores."""
    owner, name = normalize_repo(repo).split("/", 1)
    packages = detect_packages(source_dir)
    audited = target_versions.audited_commit_from_fetch(data_dir, owner, name) if data_dir else ""
    advisories: dict[str, dict] = {}
    release = None
    problems: list[str] = []
    calls = 0

    async with _github_client() as client:

        async def attempt(label, coroutine):
            nonlocal calls
            calls += 1
            try:
                return await coroutine
            except (httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
                logging.exception("upstream context: %s failed", label)
                problems.append(f"{label}: {type(exc).__name__}: {exc}")
                return None

        repository_items = await attempt(
            "repository advisories",
            _paged(client, f"/repos/{owner}/{name}/security-advisories", {"state": "published"}),
        )
        _merge(advisories, repository_items or [], ADVISORY_SOURCE_REPOSITORY)
        for package in packages:
            global_items = await attempt(
                f"global advisories for {package['ecosystem']}:{package['name']}",
                _paged(
                    client,
                    "/advisories",
                    {"ecosystem": package["ecosystem"], "affects": package["name"]},
                ),
            )
            _merge(advisories, global_items or [], ADVISORY_SOURCE_GLOBAL)
        release = await attempt(
            "latest release", target_versions.latest_release(client, owner, name)
        )
        # The fetch records an abbreviated commit; report permalinks need the
        # full one.
        if audited:
            audited = (
                await attempt(
                    "audited commit",
                    target_versions.resolve_commit(client, owner, name, audited),
                )
                or audited
            )

    if not problems:
        status = UPSTREAM_COMPLETE
    elif len(problems) < calls:
        status = UPSTREAM_PARTIAL
    else:
        status = UPSTREAM_UNAVAILABLE
    notes = list(problems)
    if not packages:
        notes.append(
            "no package manifest recognised at the root of the source tree, so "
            "only the repository's own advisories were checked"
        )
    return {
        "status": status,
        "reason": "; ".join(notes),
        "packages": packages,
        "latest_release": release,
        "advisories": list(advisories.values()),
        "audited_commit": audited,
    }


async def record(repo: str, source_dir, ledger, data_dir=None) -> dict:
    """Gather the upstream context for *repo* and store it in *ledger*.

    *data_dir* is where the source fetch step wrote its archive metadata,
    which names the audited commit.
    """
    repo = normalize_repo(repo)
    gathered = await gather(repo, source_dir, data_dir)
    stored = ledger.record_upstream_context(
        repo,
        gathered["status"],
        gathered["reason"],
        gathered["packages"],
        gathered["latest_release"],
        gathered["advisories"],
        gathered["audited_commit"],
    )
    return {
        "repo": repo,
        "audited_commit": stored["audited_commit"],
        "status": stored["status"],
        "reason": stored["reason"],
        "packages": [f"{p['ecosystem']}:{p['name']}" for p in stored["packages"]],
        "latest_release": stored["latest_release"]["tag"],
        "advisories": [a["advisory_id"] for a in stored["advisories"]],
    }


def _source_dir() -> Path:
    explicit = os.environ.get("AUDIT_V2_SOURCE_DIR")
    if explicit:
        return Path(explicit)
    return Path(os.environ.get("DATA_DIR", ".")) / "repo_under_test"


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0].count("/") != 1:
        print("usage: upstream_context <owner/repo>", file=sys.stderr)
        return 2
    data_dir = os.environ.get("LOCAL_GH_DIR") or os.environ.get("DATA_DIR") or "."
    print(json.dumps(asyncio.run(record(args[0], _source_dir(), ledger_backend, data_dir))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
