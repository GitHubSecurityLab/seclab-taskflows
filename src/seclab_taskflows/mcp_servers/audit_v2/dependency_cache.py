# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Pre-fetch a target's dependencies so reproduction can build it offline.

Reproduction runs with no network, and that is not negotiable. Most real
targets cannot be built without their dependencies, though, so this step runs
first, outside the reproduction container and with network. It detects each
ecosystem from the manifests and lockfiles at the root of a source tree,
fetches what they pin into a cache directory per target version, and records
per-ecosystem results in the ledger. The reproduction container then mounts
that cache read-only at ``/deps`` with offline settings in its environment.

Run it as a shell step, never by a model:

    python -m seclab_taskflows.mcp_servers.audit_v2.dependency_cache owner/repo

Each fetch runs in its own throwaway container with network. The source tree
is mounted read-only and copied inside the container where a tool needs to
write, so the reproduction workspace is never touched. The target's own code is
never run: npm runs with ``--ignore-scripts``, pip only takes wheels (building
an sdist would run its setup code, so a package with no wheel is recorded as
missing), Ruby gems are fetched by name from the parsed lockfile rather than
by evaluating the Gemfile, and Gradle is not supported because resolving it
runs the project's build scripts.

Configuration, all optional:

``SECLAB_DEPS_GOPROXY``, ``SECLAB_DEPS_PIP_INDEX_URL``,
``SECLAB_DEPS_NPM_REGISTRY``, ``SECLAB_DEPS_MAVEN_MIRROR``,
``SECLAB_DEPS_RUBYGEMS_SOURCE``
    Route fetches through a mirror instead of the public registries. Values
    are passed to the fetch container by name, so they never appear on a
    command line, and the ledger records only whether one was configured.
``SECLAB_DEPS_IMAGE``
    The fetch image; defaults to the reproduction image, so the fetched
    artifacts match the reproduction toolchain.
``SECLAB_DEPS_NETWORK``
    Docker network for fetches; defaults to ``bridge``.
``SECLAB_DEPS_TIMEOUT``
    Seconds per ecosystem; defaults to 1800.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

from ..utils import normalize_repo
from .finding_ledger_models import (
    DEPS_FAILED,
    DEPS_FETCHED,
    DEPS_PARTIAL,
    DEPS_UNSUPPORTED,
    RELEASE_PREPARED,
    TARGET_AUDITED_COMMIT,
    TARGET_LATEST_RELEASE,
)

CACHE_DIR = "dependency_cache"
OFFLINE_ENV_FILE = "offline.env"
CONTAINER_CACHE = "/deps"
DEFAULT_IMAGE = "ghcr.io/githubsecuritylab/seclab-shell-reproduction:latest"
MAX_MANIFEST_BYTES = 2_000_000
MAX_REASON_CHARS = 2000

# Which mirror setting applies to which ecosystem.
REGISTRY_ENV = {
    "go": "SECLAB_DEPS_GOPROXY",
    "pip": "SECLAB_DEPS_PIP_INDEX_URL",
    "npm": "SECLAB_DEPS_NPM_REGISTRY",
    "maven": "SECLAB_DEPS_MAVEN_MIRROR",
    "ruby": "SECLAB_DEPS_RUBYGEMS_SOURCE",
}

# Settings the reproduction container gets for each usable ecosystem.
OFFLINE_ENV = {
    "go": {
        "GOMODCACHE": f"{CONTAINER_CACHE}/go/mod",
        "GOPROXY": "off",
        "GOFLAGS": "-mod=mod",
        "GOSUMDB": "off",
    },
    "pip": {"PIP_NO_INDEX": "1", "PIP_FIND_LINKS": f"{CONTAINER_CACHE}/pip/wheels"},
    "npm": {"npm_config_offline": "true", "npm_config_cache": f"{CONTAINER_CACHE}/npm"},
    "maven": {"MAVEN_OPTS": f"-Dmaven.repo.local={CONTAINER_CACHE}/maven"},
    "ruby": {"SECLAB_DEPS_GEMS": f"{CONTAINER_CACHE}/ruby/gems"},
}

UNSUPPORTED = {
    "gradle": (
        "resolving Gradle dependencies runs the project's build scripts, which this "
        "step never does, and the reproduction image has no Gradle"
    ),
    "cargo": (
        "the reproduction image has no Rust toolchain; Debian's packaged rustc is too "
        "old for most current crates, so Rust targets cannot be built in reproduction"
    ),
}


def _read(tree: Path, name: str) -> str:
    """A file at the root of *tree*, or "" if it is absent, oversized or a symlink."""
    path = tree / name
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_MANIFEST_BYTES:
            return ""
        return path.read_text(errors="replace")
    except OSError:
        return ""


def _present(tree: Path, *names) -> list[str]:
    return [n for n in names if (tree / n).is_file() and not (tree / n).is_symlink()]


def detect(tree) -> list[dict]:
    """Ecosystems found at the root of *tree*, as ``{ecosystem, manifests, lockfile}``.

    Only the root is read, as for the upstream advisory lookup: nested
    manifests in a monorepo usually belong to examples or tooling.
    """
    tree = Path(tree)
    if not tree.is_dir():
        return []
    found = []

    def add(ecosystem, manifests, lockfile=""):
        if manifests:
            found.append({"ecosystem": ecosystem, "manifests": manifests, "lockfile": lockfile})

    add("go", _present(tree, "go.mod", "go.sum"))
    requirements = sorted(
        p.name for p in tree.glob("requirements*.txt") if p.is_file() and not p.is_symlink()
    )
    pip_locks = _present(tree, "uv.lock", "poetry.lock", "Pipfile.lock")
    add(
        "pip",
        pip_locks + requirements + _present(tree, "pyproject.toml"),
        pip_locks[0] if pip_locks else "",
    )
    npm_locks = _present(tree, "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
    if _present(tree, "package.json"):
        add("npm", ["package.json", *npm_locks], npm_locks[0] if npm_locks else "")
    add("maven", _present(tree, "pom.xml"))
    add("gradle", _present(tree, "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"))
    add("cargo", _present(tree, "Cargo.toml", "Cargo.lock"))
    ruby = _present(tree, "Gemfile.lock", "Gemfile")
    add("ruby", ruby, "Gemfile.lock" if "Gemfile.lock" in ruby else "")
    return found


class FetchPlanError(ValueError):
    """A manifest could not be turned into a fetch list."""


def _toml(text: str, name: str) -> dict:
    if tomllib is None:
        msg = f"reading {name} needs Python 3.11 or newer on the host"
        raise FetchPlanError(msg)
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        msg = f"{name} is not valid TOML: {exc}"
        raise FetchPlanError(msg) from exc


def pip_requirements(tree) -> tuple[list[str], bool, str]:
    """What to download for Python, as ``(requirements, pinned, note)``.

    A lockfile gives the full pinned closure, fetched without resolution.
    Otherwise requirements files or the ``pyproject.toml`` dependency list are
    resolved at fetch time. Nothing here builds or imports the project:
    ``pip download .`` would run its build backend, so the list is read
    from the files instead.
    """
    tree = Path(tree)
    notes = []
    if text := _read(tree, "uv.lock"):
        packages = _toml(text, "uv.lock").get("package", [])
        pins = []
        for package in packages:
            source = package.get("source") or {}
            if any(k in source for k in ("editable", "virtual", "directory", "path", "git")):
                continue
            if package.get("name") and package.get("version"):
                pins.append(f"{package['name']}=={package['version']}")
        return pins, True, ""
    if text := _read(tree, "poetry.lock"):
        packages = _toml(text, "poetry.lock").get("package", [])
        pins = []
        for package in packages:
            if (package.get("source") or {}).get("type") in ("git", "directory", "file", "url"):
                notes.append(f"{package.get('name')} is not from an index and was skipped")
                continue
            pins.append(f"{package['name']}=={package['version']}")
        return pins, True, "; ".join(notes)
    if text := _read(tree, "Pipfile.lock"):
        try:
            lock = json.loads(text)
        except ValueError as exc:
            msg = f"Pipfile.lock is not valid JSON: {exc}"
            raise FetchPlanError(msg) from exc
        pins = []
        for section in ("default", "develop"):
            for name, spec in (lock.get(section) or {}).items():
                version = (spec or {}).get("version", "")
                if version.startswith("=="):
                    pins.append(f"{name}{version}")
                else:
                    notes.append(f"{name} has no pinned version and was skipped")
        return _unique(pins), True, "; ".join(notes)
    requirements = []
    for path in sorted(tree.glob("requirements*.txt")):
        for raw in _read(tree, path.name).splitlines():
            line = raw.split(" #", 1)[0].strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("-"):
                notes.append(f"{path.name}: option line {line.split()[0]} was not followed")
                continue
            requirements.append(line)
    if requirements:
        pinned = all("==" in r for r in requirements)
        return _unique(requirements), pinned, "; ".join(notes)
    if text := _read(tree, "pyproject.toml"):
        project = _toml(text, "pyproject.toml")
        deps = list((project.get("project") or {}).get("dependencies") or [])
        poetry = ((project.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
        deps += [name for name in poetry if name.lower() != "python"]
        return _unique(deps), False, ""
    return [], False, ""


def ruby_gems(tree) -> tuple[list[str], str]:
    """``name version`` lines for the gems Gemfile.lock pins from a gem source.

    The lockfile is plain text and is parsed here; the Gemfile is Ruby code and
    is never evaluated. Gems from git or a local path are skipped and noted.
    """
    gems, notes = [], []
    section, in_specs = "", False
    for line in _read(Path(tree), "Gemfile.lock").splitlines():
        if line and not line.startswith(" "):
            section, in_specs = line.strip(), False
            continue
        if line.strip() == "specs:":
            in_specs = True
            continue
        spec = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$", line)
        if in_specs and spec:
            if section != "GEM":
                notes.append(f"{spec.group(1)} comes from {section.lower()} and was skipped")
                continue
            version = spec.group(2).split("-", 1)[0]
            gems.append(f"{spec.group(1)} {version}")
    return _unique(gems), "; ".join(notes)


def _unique(values) -> list:
    seen = []
    for value in values:
        if value not in seen:
            seen.append(value)
    return seen


# Every script runs in a throwaway container with the tree read-only at /src
# and this target's cache at /cache. Tools that need a writable project get a
# copy in /tmp/work, which disappears with the container.
_PREAMBLE = """set -u
export HOME=/tmp/home
mkdir -p "$HOME" /tmp/work
"""
_COPY_TREE = """cp -a /src/. /tmp/work/
cd /tmp/work
"""

_GO = """set -e
export GOMODCACHE=/cache/go/mod GOFLAGS=-mod=mod GOPATH=/tmp/gopath
export GOPROXY="${SECLAB_DEPS_GOPROXY:-https://proxy.golang.org,direct}"
go mod download
"""

# One requirement at a time, so a package without a wheel is recorded as
# missing instead of failing the rest. --only-binary keeps pip from building
# an sdist, which would run that package's setup code.
_PIP = """mkdir -p /cache/pip/wheels
: > /cache/pip/missing.txt
index=()
if [ -n "${SECLAB_DEPS_PIP_INDEX_URL:-}" ]; then index=(--index-url "$SECLAB_DEPS_PIP_INDEX_URL"); fi
while IFS= read -r req; do
  [ -n "$req" ] || continue
  python3 -m pip download --disable-pip-version-check --no-input --only-binary=:all: @DEPS@ \\
    -d /cache/pip/wheels "${index[@]}" "$req" >/dev/null 2>>/cache/pip/errors.txt \\
    || printf '%s\\n' "$req" >> /cache/pip/missing.txt
done < /cache/pip/requirements.fetch.txt
"""

_NPM = """set -e
rm -rf node_modules
registry=()
if [ -n "${SECLAB_DEPS_NPM_REGISTRY:-}" ]; then registry=(--registry "$SECLAB_DEPS_NPM_REGISTRY"); fi
npm @COMMAND@ --ignore-scripts --no-audit --no-fund --cache /cache/npm "${registry[@]}"
"""

_MAVEN = """set -e
settings=()
if [ -n "${SECLAB_DEPS_MAVEN_MIRROR:-}" ]; then
  printf '<settings><mirrors><mirror><id>seclab-deps</id><mirrorOf>*</mirrorOf><url>%s</url></mirror></mirrors></settings>\\n' \\
    "$SECLAB_DEPS_MAVEN_MIRROR" > /tmp/settings.xml
  settings=(-s /tmp/settings.xml)
fi
mvn -B -q -Dmaven.repo.local=/cache/maven "${settings[@]}" dependency:go-offline
"""

_RUBY = """mkdir -p /cache/ruby/gems
: > /cache/ruby/missing.txt
cd /cache/ruby/gems
sources=()
if [ -n "${SECLAB_DEPS_RUBYGEMS_SOURCE:-}" ]; then sources=(--clear-sources --source "$SECLAB_DEPS_RUBYGEMS_SOURCE"); fi
while read -r name version; do
  [ -n "$name" ] || continue
  gem fetch "$name" --version "$version" "${sources[@]}" >/dev/null 2>>/cache/ruby/errors.txt \\
    || printf '%s %s\\n' "$name" "$version" >> /cache/ruby/missing.txt
done < /cache/ruby/gems.fetch.txt
"""


def fetch_script(ecosystem: str, pinned: bool = False, npm_ci: bool = False) -> str:
    """The shell script that fetches *ecosystem* inside the fetch container."""
    if ecosystem == "go":
        return _PREAMBLE + _COPY_TREE + _GO
    if ecosystem == "pip":
        return _PREAMBLE + _PIP.replace("@DEPS@", "--no-deps" if pinned else "")
    if ecosystem == "npm":
        command = "ci" if npm_ci else "install --package-lock=false"
        return _PREAMBLE + _COPY_TREE + _NPM.replace("@COMMAND@", command)
    if ecosystem == "maven":
        return _PREAMBLE + _COPY_TREE + _MAVEN
    if ecosystem == "ruby":
        return _PREAMBLE + _RUBY
    msg = f"no fetch script for {ecosystem}"
    raise FetchPlanError(msg)


@dataclass
class FetchRun:
    exit_code: int | None
    stdout: str
    stderr: str


class DockerFetcher:
    """Runs one fetch script in a throwaway container with network.

    The source tree is mounted read-only and only the cache directory is
    writable. Mirror settings are passed with ``-e NAME`` so their values are
    taken from this process's environment and never appear on a command line.
    """

    def __init__(self, image=None, network=None, timeout=None):
        self.image = image or os.environ.get("SECLAB_DEPS_IMAGE") or DEFAULT_IMAGE
        self.network = network or os.environ.get("SECLAB_DEPS_NETWORK") or "bridge"
        self.timeout = int(timeout or os.environ.get("SECLAB_DEPS_TIMEOUT") or 1800)

    def command(self, tree, cache_dir, script, env_names) -> list[str]:
        cmd = [
            "docker", "run", "--rm",
            "--name", f"seclab-deps-{uuid.uuid4().hex[:8]}",
            "--network", self.network,
            "-v", f"{tree}:/src:ro",
            "-v", f"{cache_dir}:/cache",
        ]
        if hasattr(os, "getuid"):
            # Files in the cache belong to the user running the audit, not root.
            cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
        for name in env_names:
            cmd += ["-e", name]
        return [*cmd, self.image, "bash", "-c", script]

    def run(self, tree, cache_dir, script, env_names) -> FetchRun:
        try:
            result = subprocess.run(
                self.command(tree, cache_dir, script, env_names),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired:
            return FetchRun(None, "", f"timed out after {self.timeout}s")
        except FileNotFoundError:
            return FetchRun(None, "", "docker is not available")
        return FetchRun(result.returncode, result.stdout, result.stderr)


def _scrub(text: str, environ) -> str:
    """Remove configured mirror URLs, which may carry credentials, from recorded text."""
    for name in REGISTRY_ENV.values():
        value = environ.get(name)
        if value:
            text = text.replace(value, f"<{name}>")
    return text


def _tail(text: str) -> str:
    text = (text or "").strip()
    return text[-MAX_REASON_CHARS:] if text else "no output"


def _lines(path: Path) -> list[str]:
    try:
        return [line for line in path.read_text().splitlines() if line.strip()]
    except OSError:
        return []


def fetch_ecosystem(entry, tree, cache, fetcher, environ=os.environ) -> dict:
    """Fetch one ecosystem for one tree and return its result for the ledger."""
    ecosystem = entry["ecosystem"]
    registry_env = REGISTRY_ENV.get(ecosystem, "")
    result = {
        "ecosystem": ecosystem,
        "manifests": entry["manifests"],
        "pinned": False,
        "registry": "configured" if registry_env and environ.get(registry_env) else "default",
        "status": DEPS_FAILED,
        "reason": "",
    }
    if ecosystem in UNSUPPORTED:
        return {**result, "status": DEPS_UNSUPPORTED, "reason": UNSUPPORTED[ecosystem]}
    if ecosystem == "ruby" and not entry["lockfile"]:
        return {
            **result,
            "status": DEPS_UNSUPPORTED,
            "reason": "no Gemfile.lock; resolving a Gemfile evaluates it, which this step never does",
        }
    workdir = Path(cache) / ecosystem
    workdir.mkdir(parents=True, exist_ok=True)
    notes, wanted, npm_ci = [], [], False
    try:
        if ecosystem == "pip":
            wanted, result["pinned"], note = pip_requirements(tree)
            notes.append(note)
            (workdir / "requirements.fetch.txt").write_text("\n".join(wanted) + "\n")
        elif ecosystem == "ruby":
            wanted, note = ruby_gems(tree)
            result["pinned"] = True
            notes.append(note)
            (workdir / "gems.fetch.txt").write_text("\n".join(wanted) + "\n")
        elif ecosystem == "go":
            result["pinned"] = "go.sum" in entry["manifests"]
        elif ecosystem == "npm":
            npm_ci = entry["lockfile"] in ("package-lock.json", "npm-shrinkwrap.json")
            result["pinned"] = npm_ci
            if entry["lockfile"] and not npm_ci:
                notes.append(f"resolved by npm, not by the project's {entry['lockfile']}")
            elif not entry["lockfile"]:
                notes.append("no lockfile; versions were resolved at fetch time")
        elif ecosystem == "maven":
            result["pinned"] = True
        script = fetch_script(ecosystem, result["pinned"], npm_ci)
    except FetchPlanError as exc:
        return {**result, "reason": str(exc)}
    if ecosystem in ("pip", "ruby") and not wanted:
        return {**result, "status": DEPS_FETCHED, "reason": "; ".join(filter(None, [*notes, "no dependencies declared"]))}
    run = fetcher.run(tree, cache, script, [registry_env] if registry_env else [])
    if run.exit_code != 0:
        notes.append(f"fetch failed: {_tail(run.stderr)}")
        status = DEPS_FAILED
    else:
        missing = _lines(workdir / "missing.txt") if ecosystem in ("pip", "ruby") else []
        if not missing:
            status = DEPS_FETCHED
        else:
            why = (
                "no wheel, and building from source would run its setup code"
                if ecosystem == "pip"
                else "could not be fetched"
            )
            status = DEPS_FAILED if len(missing) >= len(wanted) else DEPS_PARTIAL
            notes.append(f"{why}: {', '.join(missing)}")
            errors = _lines(workdir / "errors.txt")
            if status == DEPS_FAILED and errors:
                notes.append(_tail("\n".join(errors[-10:])))
    return {**result, "status": status, "reason": _scrub("; ".join(filter(None, notes)), environ)}


def offline_env(results) -> str:
    """The env file for the reproduction container: settings for usable ecosystems only."""
    lines = [f"SECLAB_DEPS_DIR={CONTAINER_CACHE}"]
    for result in results:
        if result["status"] in (DEPS_FETCHED, DEPS_PARTIAL):
            lines += [f"{k}={v}" for k, v in OFFLINE_ENV.get(result["ecosystem"], {}).items()]
    return "\n".join(_unique(lines)) + "\n"


def prepare(repo, data_dir, ledger, fetcher, source_dir=None, environ=os.environ) -> dict:
    """Fetch dependencies for the audited tree, and the release tree if one was prepared.

    Always leaves a cache directory and an env file per version, so the
    reproduction container can mount them even when nothing was fetched, and
    records each version's per-ecosystem results in the ledger.
    """
    repo = normalize_repo(repo)
    data_dir = Path(data_dir)
    versions = ledger.get_target_versions(repo) or {}
    release_ready = versions.get("latest_release_status") == RELEASE_PREPARED
    trees = {
        TARGET_AUDITED_COMMIT: Path(source_dir) if source_dir else data_dir / "repo_under_test",
        TARGET_LATEST_RELEASE: data_dir / "repo_latest_release" if release_ready else None,
    }
    summary = {}
    for target, tree in trees.items():
        cache = data_dir / CACHE_DIR / target
        if cache.is_dir() and not cache.is_symlink():
            shutil.rmtree(cache)
        cache.mkdir(parents=True, exist_ok=True)
        results = []
        if tree is not None:
            if ":" in str(tree) or ":" in str(cache):
                results = [
                    {**e, "status": DEPS_FAILED, "pinned": False, "registry": "default",
                     "reason": "a path contains a colon and cannot be mounted"}
                    for e in detect(tree)
                ]
            else:
                results = [fetch_ecosystem(e, tree, cache, fetcher, environ) for e in detect(tree)]
        (cache / OFFLINE_ENV_FILE).write_text(offline_env(results))
        ledger.record_dependency_fetches(repo, target, results)
        summary[target] = {r["ecosystem"]: r["status"] for r in results}
    return {"repo": repo, "targets": summary}


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0].count("/") != 1:
        print("usage: dependency_cache <owner/repo>", file=sys.stderr)
        return 2
    from .finding_ledger import backend as ledger_backend  # noqa: PLC0415 - not needed by importers

    data_dir = os.environ.get("LOCAL_GH_DIR") or os.environ.get("DATA_DIR") or "."
    source_dir = os.environ.get("AUDIT_V2_SOURCE_DIR") or None
    print(json.dumps(prepare(args[0], data_dir, ledger_backend, DockerFetcher(), source_dir)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
