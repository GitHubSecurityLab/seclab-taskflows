# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""MCP server exposing the audit v2 finding ledger.

The ledger is the source of truth for the v2 audit pipeline. Each stage reads
the findings it is responsible for and writes its evidence back, rather than
threading large payloads between tasks. That keeps stages independently
resumable and makes the promotion rules auditable.

Promotion is enforced here, not in prompts: a finding only becomes
``confirmed`` through adjudication, and only becomes ``reproduced`` when a
reproduction attempt at the audited commit observed its flow reaching the sink
from a ``confirmed`` state. That attempt cites its evidence by capture id,
output the reproduction shell recorded in code, and says what it demonstrated
with each effect pointing into one of those captures.
"""

import json
import logging
import os
import re
import sqlite3
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from fastmcp import FastMCP
from pydantic import Field
from seclab_taskflow_agent.path_utils import log_file_name, mcp_data_dir
from sqlalchemy.orm import Session

from .finding_ledger_models import (
    CONTEST_POSITIONS,
    CONTEST_ROLES,
    ACCESS_AUTHENTICATED,
    ACCESS_LOCAL,
    ACCESS_PRIVILEGED,
    DEFAULT_REACHABILITY,
    DEMONSTRATED_EFFECTS,
    DEPENDENCY_STATUSES,
    EFFECT_REACHABILITY_ONLY,
    FINDING_STATES,
    INTERACTION_REQUIRED,
    LATEST_RELEASE_STATUSES,
    MIN_EFFECT_EXCERPT_CHARS,
    OUTCOME_NOT_ATTEMPTED,
    OUTCOME_NOT_REPRODUCED,
    OUTCOME_REPRODUCED,
    POSITION_EXPLOITABLE,
    POSITION_NOT_EXPLOITABLE,
    REACHABLE_NO,
    RELEASE_NONE,
    RELEASE_PREPARED,
    RELEASE_SAME_AS_AUDITED,
    RELEASE_UNAVAILABLE,
    REPRODUCTION_OUTCOMES,
    REPRODUCTION_TARGETS,
    REQUIRED_ACCESS,
    ROLE_ADJUDICATION,
    ROLE_DEFENSE,
    ROLE_PROSECUTION,
    STATE_CANDIDATE,
    STATE_CONFIRMED,
    STATE_DUPLICATE,
    STATE_REJECTED,
    STATE_REPRODUCED,
    TARGET_AUDITED_COMMIT,
    USER_INTERACTION,
    TARGET_LATEST_RELEASE,
    PUBLIC_BASIS_ADJUDICATOR,
    PUBLIC_BASIS_CWE_AND_LOCATION,
    UPSTREAM_STATUSES,
    CLAIM_STATUSES,
    AuditReport,
    Base,
    ClusterMember,
    CodeCitation,
    ContestVerdict,
    DependencyFetch,
    Finding,
    FindingCluster,
    ReproductionAttempt,
    ReproductionEffect,
    TargetVersion,
    TrustClaimAnnotation,
    UpstreamAdvisory,
    UpstreamContext,
)
from ..utils import normalizes_repo, process_repo
from .audited_source import AuditedSourceError, archive_path, normalise_path, read_lines
from .capture_store import CaptureIntegrityError, CaptureStore
from .report_render import check as check_report
from .report_render import permalink
from .report_render import render as render_report
from .repo_survey_models import (
    DOCUMENTATION_SUFFIXES,
    STATEMENT_SOURCES,
    SURVEY_DB_FILENAME,
    TRUST_CLAIM_PREFIX,
    SecurityStatement,
    TrustClaim,
    security_statement_to_dict,
    trust_claim_to_dict,
)
from .repo_survey_models import Base as SurveyBase
from .schema_init import open_state_engine
from .trust_claims import has_code

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - %(levelname)s - %(message)s",
    filename=log_file_name("mcp_finding_ledger.log"),
    filemode="a",
)

MEMORY = mcp_data_dir("seclab-taskflows", "finding_ledger", "FINDING_LEDGER_DIR")
# The survey store, read to check references to the project's security statements.
SURVEY = mcp_data_dir("seclab-taskflows", "repo_survey", "REPO_SURVEY_DIR")
# The reproduction capture store, read to check cited evidence. It defaults to
# the ledger's own directory, which is where the reproduction shell writes it.
CAPTURES = os.environ.get("AUDIT_V2_CAPTURE_DIR") or str(MEMORY)
# Where the source fetch step left the archive of the audited commit.
ARCHIVES = os.environ.get("LOCAL_GH_DIR") or str(MEMORY)

# The longest range one citation may cover; a permalink to a whole file
# points at nothing in particular.
MAX_CITED_LINES = 120
_CAPTURE_ID = re.compile(r"cap-[0-9a-f]{32}")


def _merge_labels(*label_groups) -> str:
    """Union comma-separated model labels, preserving first-seen order."""
    seen = []
    for group in label_groups:
        for raw in (group or "").split(","):
            label = raw.strip()
            if label and label not in seen:
                seen.append(label)
    return ", ".join(seen)


def _normalize_cwe(values, limit: int | None = 3) -> list[str]:
    """Normalize CWE identifiers to canonical ``CWE-nnn`` form, most specific first.

    Models write CWE references every way you can imagine: ``79``, ``cwe 79``,
    ``CWE-79: Cross-site Scripting``. The downstream report schema wants a
    numeric id, so anything that carries one is accepted and anything that
    does not is dropped rather than stored as noise.

    A finding's list is capped at three, because that is what the report
    schema this feeds accepts. Callers are asked for the most specific id
    first, so the ones dropped here are the vaguest ones. Advisory CWEs are
    recorded as listed, with ``limit=None``.
    """
    if isinstance(values, str):
        values = re.split(r"[,;]", values)
    normalized = []
    for raw in values or []:
        match = re.search(r"(\d{1,5})", str(raw))
        if not match:
            continue
        label = f"CWE-{int(match.group(1))}"
        if label not in normalized:
            normalized.append(label)
    return normalized[:limit]


def finding_to_dict(f):
    try:
        locations = json.loads(f.locations or "[]")
    except (json.JSONDecodeError, ValueError):
        locations = []
    try:
        cwe = json.loads(f.cwe or "[]")
    except (json.JSONDecodeError, ValueError):
        cwe = []
    return {
        "finding_id": f.id,
        "repo": f.repo.lower(),
        "component": f.component,
        "title": f.title,
        "vuln_class": f.vuln_class,
        "language": f.language,
        "source": f.source,
        "sink": f.sink,
        "flow": f.flow,
        "locations": locations,
        "hypothesis": f.hypothesis,
        "proposed_by": f.proposed_by,
        "state": f.state,
        "required_access": f.required_access,
        "required_config": f.required_config,
        "default_reachable": f.default_reachable,
        "user_interaction": f.user_interaction,
        "cwe": cwe,
        "disposition_reason": f.disposition_reason,
        "adjudication_citations": _json_list(f.adjudication_citations),
        "already_public": _json_list(f.already_public),
        "documented_by_design": _json_list(f.documented_by_design),
        "duplicate_of": f.duplicate_of,
    }


def verdict_to_dict(v):
    return {
        "verdict_id": v.id,
        "finding_id": v.finding_id,
        "role": v.role,
        "model": v.model,
        "position": v.position,
        "rationale": v.rationale,
    }


CAPTURE_ROLES = ("control", "marker", "setup")


def _capture_ids(a) -> dict:
    try:
        loaded = json.loads(a.captures or "{}")
    except (json.JSONDecodeError, ValueError):
        loaded = {}
    return {role: list(loaded.get(role) or []) for role in CAPTURE_ROLES}


def effect_to_dict(e, observed, captures):
    """An effect with its evidence read back out of the capture (or legacy text) it spans."""
    if e.capture_id:
        record = captures.get(e.capture_id)
        text = (record or {}).get(e.stream) or ""
    else:
        text = observed or ""
    return {
        "effect": e.effect,
        "capture_id": e.capture_id,
        "stream": e.stream,
        "excerpt": text[e.excerpt_start : e.excerpt_end],
        "excerpt_start": e.excerpt_start,
        "excerpt_end": e.excerpt_end,
    }


def capture_summary(record) -> dict:
    """What a capture was, without its output; `get_capture` returns the output."""
    return {
        "capture_id": record["capture_id"],
        "command": record["command"],
        "exit_code": record["exit_code"],
        "timed_out": bool(record["timed_out"]),
        "stdout_omitted": record["stdout_omitted"],
        "stderr_omitted": record["stderr_omitted"],
        "started_at": record["started_at"],
    }


def attempt_to_dict(a, effects=(), captures=None):
    """One attempt. ``captures`` maps capture id to its verified record."""
    captures = captures or {}
    by_role = _capture_ids(a)
    return {
        "attempt_id": a.id,
        "finding_id": a.finding_id,
        "model": a.model,
        "target": a.target,
        "version_ref": a.version_ref,
        "harness": a.harness,
        "outcome": a.outcome,
        "code_captured": bool(a.code_captured),
        "captures": {
            role: [capture_summary(captures[i]) if i in captures else {"capture_id": i} for i in ids]
            for role, ids in by_role.items()
        },
        # Only attempts from before code capture have typed-in output. It is
        # returned so older ledgers stay readable, and never counts as evidence.
        "observed": a.observed,
        "notes": a.notes,
        "demonstrated_effects": [effect_to_dict(e, a.observed, captures) for e in effects],
    }


def citation_to_dict(c):
    return {
        "citation_id": c.id,
        "repo": c.repo,
        "path": c.path,
        "start_line": c.start_line,
        "end_line": c.end_line,
        "commit": c.commit,
        "permalink": permalink(c.repo, c.commit, c.path, c.start_line, c.end_line),
        "text": c.text,
    }


def target_version_to_dict(v):
    return {
        "repo": v.repo,
        "audited_commit": v.audited_commit,
        "latest_release_tag": v.latest_release_tag,
        "latest_release_commit": v.latest_release_commit,
        "latest_release_status": v.latest_release_status,
        "reason": v.reason,
    }


def _json_list(value) -> list:
    try:
        loaded = json.loads(value or "[]")
    except (json.JSONDecodeError, ValueError):
        return []
    return loaded if isinstance(loaded, list) else []


def advisory_to_dict(a):
    return {
        "advisory_id": a.advisory_id,
        "cve_id": a.cve_id,
        "sources": _json_list(a.sources),
        "url": a.url,
        "summary": a.summary,
        "description": a.description,
        "cwes": _json_list(a.cwes),
        "packages": _json_list(a.packages),
        "vulnerable_functions": _json_list(a.vulnerable_functions),
        "published_at": a.published_at,
    }


def upstream_context_to_dict(c, advisories):
    return {
        "repo": c.repo,
        "audited_commit": c.audited_commit,
        "status": c.status,
        "reason": c.reason,
        "packages": _json_list(c.packages),
        "latest_release": {
            "tag": c.latest_release_tag,
            "commit": c.latest_release_commit,
            "published_at": c.latest_release_published_at,
        },
        "fetched_at": c.fetched_at.isoformat() if c.fetched_at else "",
        "advisories": [advisory_to_dict(a) for a in advisories],
    }


def _unique(values) -> list[str]:
    seen = []
    for value in values:
        if value not in seen:
            seen.append(value)
    return seen


_LINE_SUFFIX = re.compile(r"(:\d+)+(-\d+)?$")


def _finding_paths(finding) -> list[str]:
    """Paths specific enough to identify this finding's code in an advisory's text.

    Each location contributes its full path and every suffix of at least two
    components, so an advisory that writes ``api/files.py`` matches a finding
    at ``src/api/files.py``. A bare file name is never used on its own: names
    like ``index.js`` or ``utils.py`` say nothing about which code is meant.
    """
    paths = []
    for location in _json_list(finding.locations):
        parts = [p for p in _LINE_SUFFIX.sub("", str(location)).strip().split("/") if p and p != "."]
        paths.extend("/".join(parts[i:]) for i in range(len(parts) - 1))
    component = (finding.component or "").strip().strip("/")
    if "/" in component:
        paths.append(component)
    return _unique(paths)


def _mentions(text: str, needle: str) -> bool:
    return re.search(rf"(?<![\w./-]){re.escape(needle)}(?![\w-])", text) is not None


def match_advisory(finding, advisory) -> str:
    """What ties *finding* to *advisory*, or "" if nothing does.

    Deliberately conservative: the two must share a CWE, and the advisory has
    to name one of the finding's paths or the finding has to name one of the
    advisory's vulnerable functions. A shared CWE alone says only that the
    bugs are of the same kind. Anything this misses is left to the
    adjudicator, who can link a listed advisory explicitly.
    """
    shared = sorted(set(_json_list(finding.cwe)) & set(_json_list(advisory.cwes)))
    if not shared:
        return ""
    cwes = ", ".join(shared)
    advisory_text = f"{advisory.summary}\n{advisory.description}"
    for path in _finding_paths(finding):
        if _mentions(advisory_text, path):
            return f"{cwes} and path {path}"
    finding_text = "\n".join(
        [finding.source, finding.sink, finding.flow, finding.hypothesis]
        + [str(location) for location in _json_list(finding.locations)]
    )
    for function in _json_list(advisory.vulnerable_functions):
        names = [function]
        last = str(function).rsplit(".", 1)[-1]
        if last != function and len(last) >= 6:
            names.append(last)
        for name in names:
            if re.search(rf"(?<![\w.]){re.escape(name)}(?!\w)", finding_text):
                return f"{cwes} and function {function}"
    return ""


def _public_entry(advisory, basis, matched_on) -> dict:
    return {
        "advisory_id": advisory.advisory_id,
        "cve_id": advisory.cve_id,
        "url": advisory.url,
        "basis": basis,
        "matched_on": matched_on,
    }


def _rematch(finding, advisories) -> None:
    """Recompute the ledger's own matches, keeping links the adjudicator made."""
    entries = [
        e for e in _json_list(finding.already_public) if e.get("basis") == PUBLIC_BASIS_ADJUDICATOR
    ]
    linked = {e.get("advisory_id") for e in entries}
    for advisory in advisories:
        if advisory.advisory_id in linked:
            continue
        matched = match_advisory(finding, advisory)
        if matched:
            entries.append(_public_entry(advisory, PUBLIC_BASIS_CWE_AND_LOCATION, matched))
    finding.already_public = json.dumps(entries)


def _references(values, name: str) -> list[str]:
    """Normalise a model-supplied list of ids, accepting a bare string for one."""
    if values is None:
        return []
    if isinstance(values, (str, int)):
        values = [values]
    if not isinstance(values, list):
        msg = f"{name} must be a list of ids"
        raise InvalidLedgerValueError(msg)
    return _unique(str(v).strip() for v in values if str(v).strip())


def _statement_ids(values) -> list[int]:
    ids = []
    for value in _references(values, "documented_by_design"):
        try:
            ids.append(int(value.lstrip("#")))
        except ValueError:
            msg = f"documented_by_design takes statement_id integers, got {value!r}"
            raise InvalidLedgerValueError(msg) from None
    return _unique(ids)


def _unattempted_reason(target, versions) -> str:
    """Why nothing was recorded at *target*, from what the ledger knows about the versions."""
    if target == TARGET_AUDITED_COMMIT:
        return "no reproduction attempt recorded"
    if versions is None:
        return "the latest release was not resolved for this run"
    status = versions.latest_release_status
    if status == RELEASE_NONE:
        return "the target has no published release"
    if status == RELEASE_UNAVAILABLE:
        return f"the latest release could not be prepared: {versions.reason}"
    return f"no reproduction attempt recorded against {versions.latest_release_tag}"


def _summarise_target(target, attempts, effects_by_attempt, versions) -> dict:
    """Derive one version's result from the attempts recorded against it.

    A reproduction at a version is not undone by a later failed attempt there,
    for the same reason a reproduced finding is immune to adjudication. Absent a
    reproduction, the most recent attempt stands. Absent any attempt, the
    result is `not_attempted` and the reason is derived from the recorded
    target versions rather than left blank.
    """
    if target == TARGET_AUDITED_COMMIT:
        default_ref = versions.audited_commit if versions else ""
    else:
        default_ref = versions.latest_release_tag if versions else ""
    at_target = [a for a in attempts if a.target == target]
    reproduced = [a for a in at_target if a.outcome == OUTCOME_REPRODUCED]
    if reproduced:
        return {
            "result": OUTCOME_REPRODUCED,
            "version_ref": reproduced[-1].version_ref,
            "demonstrated_effects": _unique(
                e.effect for a in reproduced for e in effects_by_attempt.get(a.id, ())
            ),
            "attempt_ids": [a.id for a in at_target],
            "notes": reproduced[-1].notes,
            # Whether the reproduction this result stands on cites captures
            # recorded by code, or is an older attempt with typed-in output.
            "code_captured": any(a.code_captured for a in reproduced),
        }
    if at_target:
        last = at_target[-1]
        return {
            "result": last.outcome,
            "version_ref": last.version_ref,
            "demonstrated_effects": [],
            "attempt_ids": [a.id for a in at_target],
            "notes": last.notes,
            "code_captured": bool(last.code_captured),
        }
    return {
        "result": OUTCOME_NOT_ATTEMPTED,
        "version_ref": default_ref,
        "demonstrated_effects": [],
        "attempt_ids": [],
        "notes": _unattempted_reason(target, versions),
        "code_captured": False,
    }


def summarise_reproduction(attempts, effects_by_attempt, versions) -> dict:
    """Per-version reproduction results for one finding.

    When the latest release is the audited commit, the code is identical, so
    the audited result is carried over rather than reported as not attempted.
    """
    audited = _summarise_target(TARGET_AUDITED_COMMIT, attempts, effects_by_attempt, versions)
    release = _summarise_target(TARGET_LATEST_RELEASE, attempts, effects_by_attempt, versions)
    if (
        not release["attempt_ids"]
        and versions is not None
        and versions.latest_release_status == RELEASE_SAME_AS_AUDITED
    ):
        release = {
            **audited,
            "version_ref": versions.latest_release_tag,
            "notes": (
                f"the latest release {versions.latest_release_tag} is the audited "
                f"commit; result carried over from the audited commit"
            ),
        }
    return {TARGET_AUDITED_COMMIT: audited, TARGET_LATEST_RELEASE: release}


# A cluster member must be a finding the contest upheld.
CLUSTERABLE_STATES = (STATE_CONFIRMED, STATE_REPRODUCED)
# The preconditions that decide whether one reproduction can stand for another.
REACHABILITY_FIELDS = ("required_access", "default_reachable", "required_config", "user_interaction")


def _reachability_differences(member, representative) -> list[str]:
    """Which preconditions differ between a variant and its representative."""
    return [
        name
        for name in REACHABILITY_FIELDS
        if (getattr(member, name) or "").strip().lower()
        != (getattr(representative, name) or "").strip().lower()
    ]


def _cluster_views(session, repo) -> tuple[dict, list]:
    """Per-finding cluster roles and the repo's clusters, derived from current state.

    A cluster whose upheld members drop below two (because one was later
    rejected) is reported as inactive, and its members are treated as
    unclustered: nothing they share is left to stand for anything.
    """
    clusters = session.query(FindingCluster).filter_by(repo=repo).order_by(FindingCluster.id).all()
    members = session.query(ClusterMember).filter_by(repo=repo).all()
    findings = {f.id: f for f in session.query(Finding).filter_by(repo=repo)}
    by_finding: dict[int, dict] = {}
    out = []
    for cluster in clusters:
        ids = sorted(m.finding_id for m in members if m.cluster_id == cluster.id)
        upheld = [i for i in ids if i in findings and findings[i].state in CLUSTERABLE_STATES]
        representative = findings.get(cluster.representative_id)
        active = len(upheld) >= 2 and cluster.representative_id in upheld
        entries = []
        for finding_id in ids:
            finding = findings.get(finding_id)
            if finding is None:
                continue
            is_representative = finding_id == cluster.representative_id
            differs = [] if is_representative or representative is None else _reachability_differences(finding, representative)
            role = "representative" if is_representative else "variant"
            entry = {
                "finding_id": finding_id,
                "title": finding.title,
                "component": finding.component,
                "state": finding.state,
                "role": role,
                "differs_from_representative": differs,
                # A variant is reproduced on its own only when its
                # preconditions differ; otherwise the representative's
                # reproduction stands for it.
                "reproduce_separately": (not active) or is_representative or bool(differs),
            }
            entries.append(entry)
            if active:
                by_finding[finding_id] = {
                    "cluster_id": cluster.id,
                    "cluster_role": role,
                    "reproduce_separately": entry["reproduce_separately"],
                }
        out.append(
            {
                "cluster_id": cluster.id,
                "root_cause": cluster.root_cause,
                "fix": cluster.fix,
                "representative_id": cluster.representative_id,
                "model": cluster.model,
                "active": active,
                "members": entries,
            }
        )
    return by_finding, out


def _with_cluster(data, cluster_view) -> dict:
    view = cluster_view or {"cluster_id": None, "cluster_role": "", "reproduce_separately": True}
    return {**data, **view}


class InvalidLedgerValueError(ValueError):
    """Raised when a caller supplies a value outside an allowed set."""


def _require(value: str, allowed, name: str) -> str:
    """Validate an enum-like argument, raising a message the model can act on."""
    normalized = (value or "").strip().lower()
    if normalized not in allowed:
        msg = f"invalid {name} {value!r}; expected one of: {', '.join(allowed)}"
        raise InvalidLedgerValueError(msg)
    return normalized


def _capture_refs(values, name):
    refs = _references(values, name)
    bad = [r for r in refs if not r.startswith("cap-")]
    if bad:
        msg = f"{name} takes capture ids as returned by container_shell_exec, got {', '.join(bad)}"
        raise InvalidLedgerValueError(msg)
    return refs


def _load_captures(store_dir, repo, finding_id, target, by_role) -> dict:
    """Read and check every referenced capture, or raise with what is wrong.

    A capture must exist in the store with a valid chain, which is what makes
    an id the model invented, or one it copied from somewhere else, useless:
    only the reproduction shell writes rows there. It must also be for this
    repo, this finding and this version, so evidence from one attempt cannot
    be cited by another.
    """
    wanted = [i for ids in by_role.values() for i in ids]
    if not wanted:
        return {}
    try:
        found = CaptureStore(store_dir, read_only=True).get(wanted)
    except CaptureIntegrityError as exc:
        msg = f"the capture store failed its integrity check, so no capture can be cited: {exc}"
        raise InvalidLedgerValueError(msg) from exc
    except sqlite3.Error as exc:
        msg = f"the capture store could not be read: {exc}"
        raise InvalidLedgerValueError(msg) from exc
    unknown = [i for i in wanted if i not in found]
    if unknown:
        msg = (
            f"unknown capture ids: {', '.join(unknown)}. Cite only ids returned by "
            f"container_shell_exec in the reproduction container."
        )
        raise InvalidLedgerValueError(msg)
    for capture_id, record in found.items():
        expected = (repo, finding_id, target)
        actual = (record["repo"], record["finding_id"], record["target"])
        if actual != expected:
            msg = (
                f"capture {capture_id} was recorded for repo {actual[0]!r}, finding "
                f"{actual[1]}, {actual[2]}; this attempt is repo {repo!r}, finding "
                f"{finding_id}, {target}. Run the command again with finding_id={finding_id}."
            )
            raise InvalidLedgerValueError(msg)
    return found


def _locate_effects(outcome, effects, marker_ids, captures) -> list[tuple[str, str, str, int, int]]:
    """Validate demonstrated effects and find each excerpt in a marker capture.

    Returns ``(effect, capture_id, stream, start, end)`` per effect. An excerpt
    must occur verbatim in the stdout or stderr of one of the attempt's marker
    captures (the one named by ``capture_id`` if given), and may not span a
    truncation gap. The excerpt text itself is never stored, only where it is.
    """
    if effects is None:
        effects = []
    if not isinstance(effects, list):
        msg = "demonstrated_effects must be a list of {effect, excerpt} entries"
        raise InvalidLedgerValueError(msg)
    if outcome != OUTCOME_REPRODUCED:
        if effects:
            msg = (
                f"demonstrated_effects can only be recorded with outcome "
                f"{OUTCOME_REPRODUCED!r}; nothing was demonstrated by a {outcome!r} attempt"
            )
            raise InvalidLedgerValueError(msg)
        return []
    if not effects:
        msg = (
            f"outcome {OUTCOME_REPRODUCED!r} needs at least one demonstrated effect, each "
            f"with an excerpt copied verbatim from a marker capture's output. Use "
            f"{EFFECT_REACHABILITY_ONLY!r} if the marker reaching the sink is all that "
            f"was shown. Effects: {', '.join(DEMONSTRATED_EFFECTS)}"
        )
        raise InvalidLedgerValueError(msg)
    located = []
    for entry in effects:
        if not isinstance(entry, dict):
            msg = f"each demonstrated effect must be an {{effect, excerpt}} object, got {entry!r}"
            raise InvalidLedgerValueError(msg)
        effect = _require(entry.get("effect"), DEMONSTRATED_EFFECTS, "effect")
        excerpt = entry.get("excerpt")
        if not isinstance(excerpt, str) or len(excerpt.strip()) < MIN_EFFECT_EXCERPT_CHARS:
            msg = (
                f"effect {effect!r} needs an excerpt of at least "
                f"{MIN_EFFECT_EXCERPT_CHARS} characters copied verbatim from a marker capture"
            )
            raise InvalidLedgerValueError(msg)
        named = (entry.get("capture_id") or "").strip()
        if named and named not in marker_ids:
            msg = f"effect {effect!r} names capture {named}, which is not one of this attempt's marker captures"
            raise InvalidLedgerValueError(msg)
        span = None
        for capture_id in [named] if named else marker_ids:
            record = captures[capture_id]
            for stream in ("stdout", "stderr"):
                start = record[stream].find(excerpt)
                gap = (record[f"{stream}_gap_start"], record[f"{stream}_gap_end"])
                if start >= 0 and not (gap[0] is not None and start < gap[1] and start + len(excerpt) > gap[0]):
                    span = (capture_id, stream, start, start + len(excerpt))
                    break
            if span:
                break
        if span is None:
            msg = (
                f"the excerpt for effect {effect!r} does not appear in the stdout or stderr "
                f"of any marker capture of this attempt (truncated output cannot be quoted "
                f"across its gap). Quote the captured output exactly."
            )
            raise InvalidLedgerValueError(msg)
        located.append((effect, *span))
    names = {effect for effect, *_ in located}
    if EFFECT_REACHABILITY_ONLY in names and len(names) > 1:
        msg = (
            f"{EFFECT_REACHABILITY_ONLY!r} means nothing beyond reaching the sink was shown, "
            f"so it cannot be combined with {', '.join(sorted(names - {EFFECT_REACHABILITY_ONLY}))}"
        )
        raise InvalidLedgerValueError(msg)
    return located


def _repo_mismatch(finding, repo, action: str):
    """Message refusing a cross-repo write, or None when the finding matches.

    Finding ids are global within the SQLite file, so every write that names a
    repo has to check the finding it targets actually belongs to that repo;
    otherwise one repo's stage could attach evidence to another's finding.
    """
    if finding.repo != repo:
        return (
            f"Finding {finding.id} belongs to {finding.repo!r}, not {repo!r}; "
            f"refusing to {action} across repositories"
        )
    return None


class FindingLedgerBackend:
    """Durable store for the audit v2 finding lifecycle.

    The ledger is the only channel between pipeline stages, so it always
    materialises a real database file. Other MCP servers in this package fall
    back to an in-memory database when their state directory is missing, but
    that would be silent data loss here: an audit would appear to run, promote
    findings, and then have nothing to show at the end.
    """

    def __init__(
        self,
        state_dir: str,
        survey_dir: str | None = None,
        capture_dir: str | None = None,
        archive_dir: str | None = None,
    ):
        self.state_dir = state_dir
        self.capture_dir = capture_dir or state_dir
        self.archive_dir = archive_dir or state_dir
        # Opened on first use: only a documented-by-design reference needs it.
        self.survey_dir = survey_dir or state_dir
        self._survey_engine = None
        self.engine = open_state_engine(
            state_dir,
            "finding_ledger.db",
            Base,
            [
                Finding.__table__,
                ContestVerdict.__table__,
                ReproductionAttempt.__table__,
                ReproductionEffect.__table__,
                TargetVersion.__table__,
                UpstreamContext.__table__,
                UpstreamAdvisory.__table__,
                FindingCluster.__table__,
                ClusterMember.__table__,
                CodeCitation.__table__,
                AuditReport.__table__,
                DependencyFetch.__table__,
                TrustClaimAnnotation.__table__,
            ],
            # Columns added after the first release of the ledger. Attempts
            # recorded before per-version reproduction all ran against the
            # audited tree, so that is what their target defaults to.
            columns=[
                ("finding", "already_public", "TEXT NOT NULL DEFAULT '[]'"),
                ("finding", "adjudication_citations", "TEXT NOT NULL DEFAULT '[]'"),
                # Findings adjudicated before the condition existed never
                # recorded it, which is what "unknown" means.
                ("finding", "user_interaction", "VARCHAR NOT NULL DEFAULT 'unknown'"),
                ("upstream_context", "audited_commit", "VARCHAR NOT NULL DEFAULT ''"),
                ("finding", "documented_by_design", "TEXT NOT NULL DEFAULT '[]'"),
                ("reproduction_attempt", "notes", "TEXT NOT NULL DEFAULT ''"),
                # Attempts from before code capture read as not code-captured.
                ("reproduction_attempt", "captures", "TEXT NOT NULL DEFAULT '{}'"),
                ("reproduction_attempt", "code_captured", "BOOLEAN NOT NULL DEFAULT 0"),
                ("reproduction_effect", "capture_id", "VARCHAR NOT NULL DEFAULT ''"),
                ("reproduction_effect", "stream", "VARCHAR NOT NULL DEFAULT ''"),
                (
                    "reproduction_attempt",
                    "target",
                    f"VARCHAR NOT NULL DEFAULT '{TARGET_AUDITED_COMMIT}'",
                ),
                ("reproduction_attempt", "version_ref", "VARCHAR NOT NULL DEFAULT ''"),
            ],
        )

    def dispose(self):
        """Release the SQLite file handle held by the engine.

        A long-lived server never needs this, but a test that opens a ledger in
        a temporary directory has to let go of the file before the directory can
        be removed, which on Windows fails while any handle is still open.
        """
        self.engine.dispose()
        if self._survey_engine is not None:
            self._survey_engine.dispose()

    def _survey(self):
        """The survey store's engine, opened on first use. Only read here."""
        if self._survey_engine is None:
            self._survey_engine = open_state_engine(
                self.survey_dir,
                SURVEY_DB_FILENAME,
                SurveyBase,
                [SecurityStatement.__table__, TrustClaim.__table__],
            )
        return self._survey_engine

    def _survey_statements(self, repo, ids=None) -> dict:
        """The repo's survey security statements, keyed by id. Read-only."""
        with Session(self._survey()) as session:
            query = session.query(SecurityStatement).filter(SecurityStatement.repo == repo)
            if ids is not None:
                query = query.filter(SecurityStatement.id.in_(list(ids)))
            return {
                s.id: security_statement_to_dict(s)
                for s in query.order_by(SecurityStatement.id).all()
            }

    @normalizes_repo
    def get_security_statements(self, repo):
        return list(self._survey_statements(repo).values())

    def _survey_trust_claims(self, repo) -> dict:
        """The repo's trust claims from the survey store, keyed by numeric id. Read-only."""
        with Session(self._survey()) as session:
            rows = session.query(TrustClaim).filter(TrustClaim.repo == repo).order_by(TrustClaim.id)
            return {c.id: trust_claim_to_dict(c) for c in rows}

    def _code_citations(self, session, repo, ids) -> list[dict]:
        """Check citation ids are code evidence for this repo at the audited commit.

        Each must be a citation the ledger recorded with ``cite_code`` for this
        repo, pinned to the current audited commit, and must contain at least
        one line that is not a comment or docstring: a reassuring comment is a
        claim, not a guard.
        """
        try:
            wanted = _unique(int(str(i).strip().lstrip("#")) for i in ids or [])
        except ValueError:
            msg = "code_citations takes citation_id integers from cite_code"
            raise InvalidLedgerValueError(msg) from None
        commit = self._audited_commit(session, repo)
        found = []
        for citation_id in wanted:
            citation = session.get(CodeCitation, citation_id)
            if citation is None or citation.repo != repo:
                msg = f"citation {citation_id} is not a code citation recorded for {repo}; record one with cite_code"
                raise InvalidLedgerValueError(msg)
            if not commit or citation.commit != commit:
                msg = f"citation {citation_id} is not pinned to the audited commit of {repo}"
                raise InvalidLedgerValueError(msg)
            if not has_code(citation.text, citation.path):
                msg = (
                    f"citation {citation_id} ({citation.path}:{citation.start_line}-"
                    f"{citation.end_line}) is only comments or docstrings. A comment is a "
                    f"claim, not evidence: cite the code that enforces the guard"
                )
                raise InvalidLedgerValueError(msg)
            found.append(citation_to_dict(citation))
        return found

    @normalizes_repo
    def get_trust_claims(self, repo, path_prefix=""):
        """Trust claims, with the latest code-cited annotation of each, if any."""
        claims = self._survey_trust_claims(repo)
        prefix = (path_prefix or "").strip().strip("/")
        with Session(self.engine) as session:
            latest = {}
            for note in (
                session.query(TrustClaimAnnotation).filter_by(repo=repo).order_by(TrustClaimAnnotation.id)
            ):
                latest[note.claim_id] = note
            citations = {c.id: citation_to_dict(c) for c in session.query(CodeCitation).filter_by(repo=repo)}
        out = []
        for claim_id, claim in claims.items():
            if prefix and not (claim["path"] == prefix or claim["path"].startswith(prefix + "/")):
                continue
            note = latest.get(claim_id)
            out.append(
                {
                    **claim,
                    "status": note.status if note else "unverified",
                    "citations": [
                        {k: citations[i][k] for k in ("citation_id", "path", "start_line", "end_line", "permalink")}
                        for i in (_json_list(note.citation_ids) if note else [])
                        if i in citations
                    ],
                    "note": note.note if note else "",
                }
            )
        return out

    @normalizes_repo
    def annotate_trust_claim(self, repo, trust_claim_id, status, citation_ids, note=""):
        """Mark a trust claim verified or contradicted, only on the strength of cited code."""
        status = _require(status, CLAIM_STATUSES, "status")
        raw = str(trust_claim_id or "").strip()
        if not raw.startswith(TRUST_CLAIM_PREFIX) or not raw[len(TRUST_CLAIM_PREFIX) :].isdigit():
            msg = f"trust_claim_id must look like {TRUST_CLAIM_PREFIX}N, got {trust_claim_id!r}"
            raise InvalidLedgerValueError(msg)
        claim_id = int(raw[len(TRUST_CLAIM_PREFIX) :])
        if claim_id not in self._survey_trust_claims(repo):
            return f"No trust claim {raw} is recorded for {repo}"
        with Session(self.engine) as session:
            cited = self._code_citations(session, repo, citation_ids)
            if not cited:
                msg = "a trust claim can only be verified or contradicted by citing code (cite_code ids)"
                raise InvalidLedgerValueError(msg)
            session.add(
                TrustClaimAnnotation(
                    repo=repo,
                    claim_id=claim_id,
                    status=status,
                    citation_ids=json.dumps([c["citation_id"] for c in cited]),
                    note=note or "",
                )
            )
            session.commit()
        return f"Trust claim {raw} recorded as {status}, citing {', '.join(str(c['citation_id']) for c in cited)}"

    # -- writes ------------------------------------------------------------

    @normalizes_repo
    def store_finding(
        self,
        repo,
        component,
        title,
        vuln_class,
        language,
        source,
        sink,
        flow,
        locations,
        hypothesis,
        proposed_by,
    ):
        with Session(self.engine) as session:
            finding = Finding(
                repo=repo,
                component=component,
                title=title,
                vuln_class=vuln_class,
                language=language or "",
                source=source or "",
                sink=sink or "",
                flow=flow or "",
                locations=json.dumps(list(locations or [])),
                hypothesis=hypothesis or "",
                proposed_by=proposed_by or "",
                state=STATE_CANDIDATE,
            )
            session.add(finding)
            session.commit()
            return finding.id

    @normalizes_repo
    def attribute_finding(self, repo, finding_id, proposed_by):
        """Union a model label onto a finding's ``proposed_by``.

        Hunters cannot name the model they are running as, so the labels they
        self-report are unreliable and, worse, they collide: two hunters that
        both guess "unknown" union down to a single label, and a path that two
        families found independently then reads as one. The runner does know
        which model produced each branch, so attribution is applied afterwards
        from the branch records rather than trusted from inside the branch.
        """
        with Session(self.engine) as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                return f"No finding with id {finding_id}"
            mismatch = _repo_mismatch(finding, repo, "attribute")
            if mismatch:
                return mismatch
            label = (proposed_by or "").strip()
            if not label:
                return "proposed_by must be a non-empty model label"
            finding.proposed_by = _merge_labels(finding.proposed_by, label)
            labels = finding.proposed_by
            session.commit()
        return f"Finding {finding_id} was proposed by: {labels}"

    @normalizes_repo
    def attribute_findings(self, repo, attributions):
        """Apply a whole run's worth of attribution in one call.

        ``attributions`` is one entry per hunt branch, as
        ``{"proposed_by": <label>, "finding_ids": [<id>, ...]}``. Entries are
        applied independently: a branch naming a finding that no longer exists,
        or that belongs to another repo, is reported without stopping the rest,
        because losing the whole run's credit to one bad id is worse than
        recording the pairs that were good.
        """
        if not isinstance(attributions, list):
            return "attributions must be a list of {proposed_by, finding_ids} entries"
        applied, problems = 0, []
        for entry in attributions:
            if not isinstance(entry, dict):
                problems.append(f"not an object: {entry!r}")
                continue
            label = str(entry.get("proposed_by") or "").strip()
            ids = entry.get("finding_ids") or []
            if not label:
                problems.append(f"missing proposed_by in {entry!r}")
                continue
            if not isinstance(ids, list):
                problems.append(f"finding_ids must be a list in {entry!r}")
                continue
            for finding_id in ids:
                outcome = self.attribute_finding(repo, finding_id, label)
                if outcome.startswith("Finding") and "was proposed by" in outcome:
                    applied += 1
                else:
                    problems.append(outcome)
        summary = f"Recorded {applied} attribution pair(s)"
        if problems:
            summary += ". Problems: " + "; ".join(problems)
        return summary

    @normalizes_repo
    def store_contest_verdict(self, repo, finding_id, role, model, position, rationale):
        role = _require(role, CONTEST_ROLES, "role")
        position = _require(position, CONTEST_POSITIONS, "position")
        with Session(self.engine) as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                return f"No finding with id {finding_id}"
            mismatch = _repo_mismatch(finding, repo, "record a verdict")
            if mismatch:
                return mismatch
            session.add(
                ContestVerdict(
                    finding_id=finding_id,
                    repo=repo,
                    role=role,
                    model=model or "",
                    position=position,
                    rationale=rationale or "",
                )
            )
            session.commit()
        return f"Recorded {role} verdict ({position}) for finding {finding_id}"

    @normalizes_repo
    def adjudicate_finding(
        self,
        repo,
        finding_id,
        position,
        rationale,
        required_access="",
        required_config="",
        default_reachable="",
        cwe=None,
        matches_advisory=None,
        documented_by_design=None,
        user_interaction="",
        code_citations=None,
    ):
        """Resolve a contested finding. This is the only path to ``confirmed``.

        Adjudication requires that both advocates have actually filed. A
        contest with only one side is not a contest, and letting a finding
        reach ``confirmed`` on an unopposed argument would quietly undo the
        thing this stage exists to do.

        Preconditions are recorded here rather than rated, and confirming a
        finding requires them: an adjudicator that skips the question would
        leave the ledger full of findings nobody can scope, which is the
        failure a severity rating already produced. ``unknown`` is always an
        available answer, so the requirement is satisfiable whenever the code
        genuinely does not settle it. They are only meaningful for a finding
        that survived, so they are stored when the position is ``exploitable``
        and left alone otherwise.

        Two kinds of reference are accepted, and only to records that code
        wrote: ``matches_advisory`` names advisories from the recorded upstream
        context that describe the same bug, and ``documented_by_design`` names
        survey security statements the decision rests on. An id that is not
        recorded for this repo refuses the whole adjudication, so a model
        cannot cite a source that does not exist. A reference to documentation
        backs a rejection or a narrowed confirmation; ``uncertain`` cannot rest
        on one. Each adjudication replaces the references the previous one made.

        A rejection, or a confirmation narrowed to a stricter access level, a
        required configuration, a path that is not reachable by default, or a
        victim's action, must cite the code it relies on: ``code_citations``
        names ``cite_code`` citations of this repo at the audited commit, and
        a citation that is only comments or docstrings does not count. A
        comment saying a value is trusted is a claim, not a guard. The one
        alternative is ``documented_by_design``, which rests on the project's
        own security documentation instead.
        """
        position = _require(position, CONTEST_POSITIONS, "position")
        advisory_refs = _references(matches_advisory, "matches_advisory")
        statement_refs = _statement_ids(documented_by_design)
        if statement_refs and position not in (POSITION_EXPLOITABLE, POSITION_NOT_EXPLOITABLE):
            return (
                f"Finding {finding_id} was not adjudicated: documented_by_design backs a "
                f"rejection or a narrowed confirmation, so it needs position "
                f"{POSITION_NOT_EXPLOITABLE!r} or {POSITION_EXPLOITABLE!r}, not {position!r}."
            )
        if required_access:
            required_access = _require(required_access, REQUIRED_ACCESS, "required_access")
        if default_reachable:
            default_reachable = _require(
                default_reachable, DEFAULT_REACHABILITY, "default_reachable"
            )
        if user_interaction:
            user_interaction = _require(user_interaction, USER_INTERACTION, "user_interaction")
        with Session(self.engine) as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                return f"No finding with id {finding_id}"
            mismatch = _repo_mismatch(finding, repo, "adjudicate")
            if mismatch:
                return mismatch
            if finding.state == STATE_REPRODUCED:
                return f"Finding {finding_id} is already reproduced; adjudication ignored"
            filed = {
                role
                for (role,) in session.query(ContestVerdict.role).filter(
                    ContestVerdict.finding_id == finding_id
                )
            }
            missing = [r for r in (ROLE_PROSECUTION, ROLE_DEFENSE) if r not in filed]
            if missing:
                return (
                    f"Finding {finding_id} cannot be adjudicated yet; no "
                    f"{' or '.join(missing)} verdict has been filed. Call "
                    f"`store_contest_verdict` for each side first."
                )
            missing_preconditions = [
                name
                for name, value in (
                    ("required_access", required_access),
                    ("default_reachable", default_reachable),
                    ("user_interaction", user_interaction),
                )
                if not value
            ]
            if position == POSITION_EXPLOITABLE and missing_preconditions:
                return (
                    f"Finding {finding_id} cannot be confirmed without its "
                    f"preconditions; {' and '.join(missing_preconditions)} "
                    f"{'is' if len(missing_preconditions) == 1 else 'are'} missing. "
                    f"Call `adjudicate_finding` again with required_access (one of: "
                    f"{', '.join(REQUIRED_ACCESS)}), default_reachable (one of: "
                    f"{', '.join(DEFAULT_REACHABILITY)}) and user_interaction (one of: "
                    f"{', '.join(USER_INTERACTION)}). Use `unknown` for any of them "
                    f"if the code genuinely does not settle it."
                )
            narrows = position == POSITION_EXPLOITABLE and (
                required_access in (ACCESS_AUTHENTICATED, ACCESS_PRIVILEGED, ACCESS_LOCAL)
                or bool((required_config or "").strip())
                or default_reachable == REACHABLE_NO
                or user_interaction == INTERACTION_REQUIRED
            )
            cited = self._code_citations(session, repo, code_citations) if code_citations else []
            if (position == POSITION_NOT_EXPLOITABLE or narrows) and not cited and not statement_refs:
                what = "rejected" if position == POSITION_NOT_EXPLOITABLE else "confirmed in a narrowed form"
                return (
                    f"Finding {finding_id} cannot be {what} without code evidence. Record the "
                    f"guard or trust boundary the decision relies on with `cite_code` and pass "
                    f"the citation ids in code_citations. A comment, docstring or trust claim "
                    f"saying the input is trusted or checked is not evidence. If the project's "
                    f"own security documentation is what settles it, use documented_by_design."
                )
            advisories = (
                session.query(UpstreamAdvisory)
                .filter_by(repo=repo)
                .order_by(UpstreamAdvisory.id)
                .all()
            )
            listed = {}
            for advisory in advisories:
                listed[advisory.advisory_id.upper()] = advisory
                if advisory.cve_id:
                    listed[advisory.cve_id.upper()] = advisory
            unknown = [ref for ref in advisory_refs if ref.upper() not in listed]
            if unknown:
                return (
                    f"Finding {finding_id} was not adjudicated: {', '.join(unknown)} "
                    f"{'is' if len(unknown) == 1 else 'are'} not among the upstream "
                    f"advisories recorded for {repo}. Call `get_upstream_context` and use "
                    f"an advisory_id or cve_id from its list, or leave matches_advisory empty."
                )
            statements = self._survey_statements(repo, statement_refs) if statement_refs else {}
            not_docs = [
                str(i)
                for i, st in statements.items()
                if st["source"] not in STATEMENT_SOURCES
                or Path(st["path"]).suffix.lower() not in DOCUMENTATION_SUFFIXES
            ]
            if not_docs:
                return (
                    f"Finding {finding_id} was not adjudicated: statement "
                    f"{', '.join(not_docs)} is not from the project's security documentation. "
                    f"documented_by_design takes only statements from security policy, threat "
                    f"model or security documentation files, never code comments."
                )
            missing = [str(i) for i in statement_refs if i not in statements]
            if missing:
                return (
                    f"Finding {finding_id} was not adjudicated: security statement "
                    f"{', '.join(missing)} is not recorded for {repo}. Call "
                    f"`get_security_statements` and use a statement_id from its list, or "
                    f"leave documented_by_design empty."
                )
            if position == POSITION_EXPLOITABLE:
                finding.state = STATE_CONFIRMED
                finding.required_access = required_access
                finding.required_config = required_config or ""
                finding.default_reachable = default_reachable
                finding.user_interaction = user_interaction
                finding.cwe = json.dumps(_normalize_cwe(cwe))
            elif position == POSITION_NOT_EXPLOITABLE:
                finding.state = STATE_REJECTED
            else:
                finding.state = STATE_CANDIDATE
            finding.disposition_reason = rationale or ""
            finding.adjudication_citations = json.dumps([c["citation_id"] for c in cited])
            finding.documented_by_design = json.dumps(
                [
                    {
                        "statement_id": statements[i]["statement_id"],
                        "path": statements[i]["path"],
                        "heading": statements[i]["heading"],
                        "start_line": statements[i]["start_line"],
                        "end_line": statements[i]["end_line"],
                        "excerpt": statements[i]["text"],
                    }
                    for i in statement_refs
                ]
            )
            linked = _unique(listed[ref.upper()] for ref in advisory_refs)
            finding.already_public = json.dumps(
                [
                    _public_entry(a, PUBLIC_BASIS_ADJUDICATOR, "linked by the adjudicator")
                    for a in linked
                ]
            )
            _rematch(finding, advisories)
            session.add(
                ContestVerdict(
                    finding_id=finding_id,
                    repo=repo,
                    role=ROLE_ADJUDICATION,
                    model="",
                    position=position,
                    rationale=rationale or "",
                )
            )
            session.commit()
            message = f"Finding {finding_id} adjudicated {position}; state is now {finding.state}"
            public = _json_list(finding.already_public)
            if public:
                message += "; already public: " + ", ".join(e["advisory_id"] for e in public)
            if statement_refs:
                message += "; documented by design: statement " + ", ".join(
                    str(i) for i in statement_refs
                )
            if cited:
                message += "; rests on code: citation " + ", ".join(str(c["citation_id"]) for c in cited)
            return message

    @normalizes_repo
    def merge_duplicate_finding(self, repo, duplicate_id, canonical_id):
        """Fold one candidate into another, carrying its provenance across.

        Independent hunters converging on the same path is the useful signal
        here, so the canonical finding accumulates every model label that
        proposed it rather than discarding the duplicates' provenance.
        """
        if duplicate_id == canonical_id:
            return f"Finding {duplicate_id} cannot be a duplicate of itself"
        with Session(self.engine) as session:
            duplicate = session.get(Finding, duplicate_id)
            if duplicate is None:
                return f"No finding with id {duplicate_id}"
            canonical = session.get(Finding, canonical_id)
            if canonical is None:
                return f"No finding with id {canonical_id}"
            for label, finding in (("duplicate", duplicate), ("canonical", canonical)):
                if finding.repo != repo:
                    return (
                        f"Finding {finding.id} belongs to {finding.repo!r}, not {repo!r}; "
                        f"refusing to merge across repositories ({label})"
                    )
            if canonical.state == STATE_DUPLICATE:
                return (
                    f"Finding {canonical_id} is itself a duplicate of "
                    f"{canonical.duplicate_of}; merge into that one instead"
                )
            if duplicate.state != STATE_CANDIDATE:
                return (
                    f"Finding {duplicate_id} is {duplicate.state!r}; only candidates "
                    f"can be merged as duplicates"
                )
            labels = _merge_labels(canonical.proposed_by, duplicate.proposed_by)
            canonical.proposed_by = labels
            duplicate.state = STATE_DUPLICATE
            duplicate.duplicate_of = canonical_id
            session.commit()
        return (
            f"Finding {duplicate_id} merged into {canonical_id}; "
            f"{canonical_id} was proposed by: {labels}"
        )

    @normalizes_repo
    def store_reproduction_attempt(
        self,
        repo,
        finding_id,
        model,
        harness,
        outcome,
        demonstrated_effects=None,
        target=TARGET_AUDITED_COMMIT,
        notes="",
        control_captures=None,
        marker_captures=None,
        setup_captures=None,
    ):
        """Record a dynamic reachability attempt against one version of the target.

        Only a ``reproduced`` outcome at the audited commit promotes, and only
        from ``confirmed``: that is the code every earlier stage read. A result
        at the latest release is recorded information about shipped code and
        never changes state.

        Evidence is cited, never supplied: the attempt names capture ids that
        the reproduction shell wrote when the commands ran. A ``reproduced`` or
        ``not_reproduced`` outcome needs both a control capture (ordinary
        input) and a marker capture. A ``reproduced`` outcome must say what it
        demonstrated, as effects whose excerpts occur in a marker capture's
        output. The commit or tag is taken from the recorded target versions.
        """
        outcome = _require(outcome, REPRODUCTION_OUTCOMES, "outcome")
        target = _require(target or TARGET_AUDITED_COMMIT, REPRODUCTION_TARGETS, "target")
        if outcome == OUTCOME_NOT_ATTEMPTED and not (notes or "").strip():
            msg = f"outcome {OUTCOME_NOT_ATTEMPTED!r} needs the reason in notes"
            raise InvalidLedgerValueError(msg)
        by_role = {
            "control": _capture_refs(control_captures, "control_captures"),
            "marker": _capture_refs(marker_captures, "marker_captures"),
            "setup": _capture_refs(setup_captures, "setup_captures"),
        }
        if set(by_role["control"]) & set(by_role["marker"]):
            msg = "a capture cannot be both the control and the marker run"
            raise InvalidLedgerValueError(msg)
        if outcome in (OUTCOME_REPRODUCED, OUTCOME_NOT_REPRODUCED) and not (
            by_role["control"] and by_role["marker"]
        ):
            msg = (
                f"outcome {outcome!r} needs at least one control capture (the ordinary "
                f"input) and one marker capture, both as capture ids from container_shell_exec"
            )
            raise InvalidLedgerValueError(msg)
        if outcome == OUTCOME_NOT_ATTEMPTED and any(by_role.values()):
            msg = f"outcome {OUTCOME_NOT_ATTEMPTED!r} ran nothing, so it cites no captures"
            raise InvalidLedgerValueError(msg)
        captures = _load_captures(self.capture_dir, repo, finding_id, target, by_role)
        located = _locate_effects(outcome, demonstrated_effects, by_role["marker"], captures)
        with Session(self.engine) as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                return f"No finding with id {finding_id}"
            mismatch = _repo_mismatch(finding, repo, "record a reproduction attempt")
            if mismatch:
                return mismatch
            versions = session.get(TargetVersion, repo)
            if target == TARGET_AUDITED_COMMIT:
                version_ref = versions.audited_commit if versions else ""
            else:
                status = versions.latest_release_status if versions else ""
                if outcome != OUTCOME_NOT_ATTEMPTED and status != RELEASE_PREPARED:
                    return (
                        f"No latest release tree was prepared for {repo} (status: "
                        f"{status or 'not resolved'}), so nothing can have run against it. "
                        f"Record outcome {OUTCOME_NOT_ATTEMPTED!r} with the reason in notes."
                    )
                version_ref = versions.latest_release_tag if versions else ""
            attempt = ReproductionAttempt(
                finding_id=finding_id,
                repo=repo,
                model=model or "",
                harness=harness or "",
                outcome=outcome,
                observed="",
                captures=json.dumps(by_role),
                code_captured=True,
                notes=notes or "",
                target=target,
                version_ref=version_ref,
            )
            session.add(attempt)
            session.flush()
            for effect, capture_id, stream, start, end in located:
                session.add(
                    ReproductionEffect(
                        attempt_id=attempt.id,
                        finding_id=finding_id,
                        effect=effect,
                        capture_id=capture_id,
                        stream=stream,
                        excerpt_start=start,
                        excerpt_end=end,
                    )
                )
            promoted = False
            if (
                outcome == OUTCOME_REPRODUCED
                and target == TARGET_AUDITED_COMMIT
                and finding.state == STATE_CONFIRMED
            ):
                finding.state = STATE_REPRODUCED
                promoted = True
            state = finding.state
            session.commit()
        effects = ", ".join(_unique(effect for effect, *_ in located))
        at = f"{target} {version_ref}".rstrip()
        if promoted:
            return (
                f"Finding {finding_id} reproduced at {at} (demonstrated: {effects}); "
                f"state is now {STATE_REPRODUCED}"
            )
        if target == TARGET_LATEST_RELEASE:
            return (
                f"Recorded {outcome} at {at} for finding {finding_id}. The latest "
                f"release result is recorded information and does not change state "
                f"({state!r})"
            )
        if outcome == OUTCOME_REPRODUCED:
            return (
                f"Recorded reproduction for finding {finding_id}, but its state is "
                f"{state!r} (must be {STATE_CONFIRMED!r} to be promoted)"
            )
        return f"Recorded {outcome} reproduction attempt at {at} for finding {finding_id}"

    @normalizes_repo
    def record_cluster(self, repo, finding_ids, representative_id, root_cause, fix, model=""):
        """Record that distinct findings share one defect one fix would close.

        The ledger checks what it can: at least two distinct findings, all in
        this repo, all upheld by the contest (confirmed or reproduced), none
        already in a cluster, and a representative among them. Whether they
        really share a defect is the proposer's claim, stated in
        ``root_cause`` and ``fix`` for a reviewer to check. Members' states
        are never changed.
        """
        try:
            ids = _unique(int(i) for i in (finding_ids or []))
            representative_id = int(representative_id or 0)
        except (TypeError, ValueError):
            return "finding_ids and representative_id must be finding id integers"
        if len(ids) < 2:
            return "A cluster needs at least two distinct findings"
        representative_id = representative_id or ids[0]
        if representative_id not in ids:
            return f"The representative {representative_id} must be one of the members {ids}"
        if not (root_cause or "").strip() or not (fix or "").strip():
            return "A cluster needs the shared root_cause and the one fix that would close every member"
        with Session(self.engine) as session:
            problems = []
            for finding_id in ids:
                finding = session.get(Finding, finding_id)
                if finding is None:
                    problems.append(f"no finding {finding_id}")
                elif finding.repo != repo:
                    problems.append(f"finding {finding_id} belongs to {finding.repo!r}")
                elif finding.state not in CLUSTERABLE_STATES:
                    problems.append(
                        f"finding {finding_id} is {finding.state!r}; only "
                        f"{' or '.join(CLUSTERABLE_STATES)} findings can be clustered"
                    )
            taken = {
                m.finding_id: m.cluster_id
                for m in session.query(ClusterMember).filter(ClusterMember.finding_id.in_(ids))
            }
            problems.extend(f"finding {f} is already in cluster {c}" for f, c in sorted(taken.items()))
            if problems:
                return "Cluster not recorded: " + "; ".join(problems)
            cluster = FindingCluster(
                repo=repo,
                root_cause=root_cause.strip(),
                fix=fix.strip(),
                representative_id=representative_id,
                model=model or "",
            )
            session.add(cluster)
            session.flush()
            for finding_id in ids:
                session.add(ClusterMember(cluster_id=cluster.id, finding_id=finding_id, repo=repo))
            session.commit()
            cluster_id = cluster.id
        return (
            f"Recorded cluster {cluster_id} of findings {', '.join(map(str, ids))} with "
            f"representative {representative_id}; member states are unchanged"
        )

    @normalizes_repo
    def get_clusters(self, repo):
        with Session(self.engine) as session:
            return _cluster_views(session, repo)[1]

    def _audited_commit(self, session, repo) -> str:
        """The audited commit as a full SHA, or "" if the pipeline never resolved one."""
        upstream = session.get(UpstreamContext, repo)
        versions = session.get(TargetVersion, repo)
        for candidate in (
            upstream.audited_commit if upstream else "",
            versions.audited_commit if versions else "",
        ):
            if re.fullmatch(r"[0-9a-f]{40}", candidate or ""):
                return candidate
        return ""

    @normalizes_repo
    def cite_code(self, repo, path, start_line, end_line):
        """Read a line range of the audited source and record it as a citation.

        Returns the citation, with its permalink pinned to the audited commit,
        or a message saying why nothing was recorded. The text is read from the
        fetched archive, never supplied by the caller.
        """
        try:
            start, end = int(start_line), int(end_line)
        except (TypeError, ValueError):
            return "start_line and end_line must be integers"
        if start < 1 or end < start:
            return f"invalid line range {start_line}-{end_line}"
        if end - start + 1 > MAX_CITED_LINES:
            return f"cite at most {MAX_CITED_LINES} lines at a time"
        try:
            path = normalise_path(path)
        except AuditedSourceError as exc:
            return str(exc)
        with Session(self.engine) as session:
            commit = self._audited_commit(session, repo)
            if not commit:
                return (
                    f"The audited commit of {repo} is not resolved to a full SHA, so no "
                    f"permalink can be pinned. The survey's upstream step records it."
                )
            try:
                lines = read_lines(archive_path(self.archive_dir, repo), path)
            except (AuditedSourceError, OSError, zipfile.BadZipFile) as exc:
                return f"Cannot cite {path}: {exc}"
            if end > len(lines):
                return f"{path} has {len(lines)} lines; {start}-{end} is out of range"
            citation = CodeCitation(
                repo=repo,
                path=path,
                start_line=start,
                end_line=end,
                commit=commit,
                text="\n".join(lines[start - 1 : end]),
            )
            session.add(citation)
            session.commit()
            return citation_to_dict(citation)

    @normalizes_repo
    def get_citations(self, repo):
        with Session(self.engine) as session:
            return [
                citation_to_dict(c)
                for c in session.query(CodeCitation).filter_by(repo=repo).order_by(CodeCitation.id)
            ]

    def _report_context(self, repo, markdown) -> dict:
        """Everything the deterministic check compares a report against."""
        with Session(self.engine) as session:
            commit = self._audited_commit(session, repo)
            citations = {
                c.id: citation_to_dict(c)
                for c in session.query(CodeCitation).filter_by(repo=repo, commit=commit)
            }
            findings = {
                f.id: {"state": f.state, "already_public": _json_list(f.already_public)}
                for f in session.query(Finding).filter_by(repo=repo)
            }
            clusters = {
                c["cluster_id"]: {"active": c["active"], "representative_id": c["representative_id"]}
                for c in _cluster_views(session, repo)[1]
            }
        ids = sorted(set(_CAPTURE_ID.findall(markdown)))
        try:
            found = CaptureStore(self.capture_dir, read_only=True).get(ids)
        except (CaptureIntegrityError, sqlite3.Error) as exc:
            msg = f"the capture store did not verify, so no output can be quoted: {exc}"
            raise InvalidLedgerValueError(msg) from exc
        return {
            "repo": repo,
            "commit": commit,
            "citations": citations,
            "captures": {i: r for i, r in found.items() if r["repo"] == repo},
            "findings": findings,
            "clusters": clusters,
        }

    @normalizes_repo
    def submit_report(self, repo, markdown):
        """Render a report's references and check it in code; store it only if it passes.

        Returns ``{"accepted": True, "report_id", "rendered"}`` or
        ``{"accepted": False, "problems": [...]}``. Nothing about a rejected
        report is stored.
        """
        markdown = markdown or ""
        context = self._report_context(repo, markdown)
        rendered, problems = render_report(markdown, context["citations"], context["captures"])
        if not context["commit"]:
            problems.append("the audited commit is not resolved to a full SHA")
        problems += check_report(rendered, context)
        if problems:
            return {"accepted": False, "problems": problems}
        with Session(self.engine) as session:
            report = AuditReport(repo=repo, source=markdown, rendered=rendered)
            session.add(report)
            session.commit()
            return {"accepted": True, "report_id": report.id, "rendered": rendered}

    @normalizes_repo
    def get_report(self, repo):
        with Session(self.engine) as session:
            report = (
                session.query(AuditReport).filter_by(repo=repo).order_by(AuditReport.id.desc()).first()
            )
            if report is None:
                return None
            return {
                "report_id": report.id,
                "source": report.source,
                "rendered": report.rendered,
                "created_at": report.created_at.isoformat(),
            }

    @normalizes_repo
    def recheck_report(self, repo) -> list[str]:
        """Check the latest accepted report again, against the ledger as it is now."""
        report = self.get_report(repo)
        if report is None:
            return [f"no report has been accepted for {repo}"]
        try:
            context = self._report_context(repo, report["rendered"])
        except InvalidLedgerValueError as exc:
            return [str(exc)]
        return check_report(report["rendered"], context)

    @normalizes_repo
    def record_dependency_fetches(self, repo, target, results):
        """Replace one version's dependency fetch results. Not exposed as a tool.

        Each result is ``{ecosystem, status, pinned, manifests, reason,
        registry}``, as recorded by the code that ran the fetch.
        """
        target = _require(target, REPRODUCTION_TARGETS, "target")
        with Session(self.engine) as session:
            session.query(DependencyFetch).filter_by(repo=repo, target=target).delete()
            for result in results:
                session.add(
                    DependencyFetch(
                        repo=repo,
                        target=target,
                        ecosystem=result["ecosystem"],
                        status=_require(result["status"], DEPENDENCY_STATUSES, "status"),
                        pinned=bool(result.get("pinned")),
                        manifests=json.dumps(list(result.get("manifests") or [])),
                        reason=result.get("reason") or "",
                        registry=result.get("registry") or "default",
                    )
                )
            session.commit()
        return self.get_dependency_status(repo)

    @normalizes_repo
    def get_dependency_status(self, repo):
        """Dependency fetch results by version, for reproduction and the report."""
        with Session(self.engine) as session:
            rows = (
                session.query(DependencyFetch)
                .filter_by(repo=repo)
                .order_by(DependencyFetch.target, DependencyFetch.ecosystem)
                .all()
            )
            status: dict[str, list] = {}
            for row in rows:
                status.setdefault(row.target, []).append(
                    {
                        "ecosystem": row.ecosystem,
                        "status": row.status,
                        "pinned": bool(row.pinned),
                        "manifests": _json_list(row.manifests),
                        "reason": row.reason,
                        "registry": row.registry,
                    }
                )
            return status

    @normalizes_repo
    def record_target_versions(
        self,
        repo,
        audited_commit,
        latest_release_tag,
        latest_release_commit,
        latest_release_status,
        reason="",
    ):
        """Record which versions reproduction runs against. Not exposed as a ledger tool.

        Written by the code that fetched the source and resolved the latest
        release, so the versions a result is reported against are facts the
        pipeline established rather than values a model typed in.
        """
        latest_release_status = _require(
            latest_release_status, LATEST_RELEASE_STATUSES, "latest_release_status"
        )
        with Session(self.engine) as session:
            versions = session.get(TargetVersion, repo) or TargetVersion(repo=repo)
            versions.audited_commit = audited_commit or ""
            versions.latest_release_tag = latest_release_tag or ""
            versions.latest_release_commit = latest_release_commit or ""
            versions.latest_release_status = latest_release_status
            versions.reason = reason or ""
            versions.updated_at = datetime.now(timezone.utc)
            session.add(versions)
            session.commit()
            return target_version_to_dict(versions)

    @normalizes_repo
    def record_upstream_context(
        self, repo, status, reason, packages, latest_release, advisories, audited_commit=""
    ):
        """Replace what is known to be public upstream. Not exposed as a ledger tool.

        Written by the code that queried the advisory APIs, so a finding can
        only be linked to an advisory that the pipeline actually found listed.
        ``latest_release`` is ``{"tag", "commit", "published_at"}`` or None.
        Each advisory is a dict shaped like ``advisory_to_dict``.
        """
        status = _require(status, UPSTREAM_STATUSES, "status")
        latest_release = latest_release or {}
        with Session(self.engine) as session:
            session.query(UpstreamAdvisory).filter_by(repo=repo).delete()
            context = session.get(UpstreamContext, repo) or UpstreamContext(repo=repo)
            context.status = status
            context.reason = reason or ""
            context.audited_commit = (audited_commit or "").lower()
            context.packages = json.dumps(list(packages or []))
            context.latest_release_tag = latest_release.get("tag") or ""
            context.latest_release_commit = latest_release.get("commit") or ""
            context.latest_release_published_at = latest_release.get("published_at") or ""
            context.fetched_at = datetime.now(timezone.utc)
            session.add(context)
            for advisory in advisories or []:
                session.add(
                    UpstreamAdvisory(
                        repo=repo,
                        advisory_id=advisory["advisory_id"],
                        cve_id=advisory.get("cve_id") or "",
                        sources=json.dumps(list(advisory.get("sources") or [])),
                        url=advisory.get("url") or "",
                        summary=advisory.get("summary") or "",
                        description=advisory.get("description") or "",
                        cwes=json.dumps(_normalize_cwe(advisory.get("cwes") or [], limit=None)),
                        packages=json.dumps(list(advisory.get("packages") or [])),
                        vulnerable_functions=json.dumps(
                            list(advisory.get("vulnerable_functions") or [])
                        ),
                        published_at=advisory.get("published_at") or "",
                    )
                )
            session.flush()
            stored = session.query(UpstreamAdvisory).filter_by(repo=repo).all()
            for finding in session.query(Finding).filter_by(repo=repo):
                _rematch(finding, stored)
            session.commit()
        return self.get_upstream_context(repo)

    @normalizes_repo
    def get_upstream_context(self, repo):
        with Session(self.engine) as session:
            context = session.get(UpstreamContext, repo)
            if context is None:
                return None
            advisories = (
                session.query(UpstreamAdvisory)
                .filter_by(repo=repo)
                .order_by(UpstreamAdvisory.id)
                .all()
            )
            return upstream_context_to_dict(context, advisories)

    @normalizes_repo
    def get_target_versions(self, repo):
        with Session(self.engine) as session:
            versions = session.get(TargetVersion, repo)
            return target_version_to_dict(versions) if versions else None

    def _reproduction_views(self, session, repo, finding_ids) -> dict:
        """Per-finding effects and per-version results, loaded in bulk."""
        if not finding_ids:
            return {}
        attempts = (
            session.query(ReproductionAttempt)
            .filter(ReproductionAttempt.finding_id.in_(finding_ids))
            .order_by(ReproductionAttempt.id)
            .all()
        )
        effects_by_attempt: dict[int, list] = {}
        for effect in (
            session.query(ReproductionEffect)
            .filter(ReproductionEffect.finding_id.in_(finding_ids))
            .order_by(ReproductionEffect.id)
        ):
            effects_by_attempt.setdefault(effect.attempt_id, []).append(effect)
        versions = session.get(TargetVersion, repo)
        views = {}
        for finding_id in finding_ids:
            own = [a for a in attempts if a.finding_id == finding_id]
            results = summarise_reproduction(own, effects_by_attempt, versions)
            views[finding_id] = {
                "demonstrated_effects": results[TARGET_AUDITED_COMMIT]["demonstrated_effects"],
                "reproduction_results": results,
                "attempts": own,
                "effects_by_attempt": effects_by_attempt,
            }
        return views

    @normalizes_repo
    def clear_findings_for_repo(self, repo):
        with Session(self.engine) as session:
            ids = [f.id for f in session.query(Finding).filter_by(repo=repo).all()]
            if ids:
                session.query(ContestVerdict).filter(ContestVerdict.finding_id.in_(ids)).delete(
                    synchronize_session=False
                )
                session.query(ReproductionEffect).filter(
                    ReproductionEffect.finding_id.in_(ids)
                ).delete(synchronize_session=False)
                session.query(ReproductionAttempt).filter(
                    ReproductionAttempt.finding_id.in_(ids)
                ).delete(synchronize_session=False)
            session.query(Finding).filter_by(repo=repo).delete()
            session.query(ClusterMember).filter_by(repo=repo).delete()
            session.query(FindingCluster).filter_by(repo=repo).delete()
            session.query(CodeCitation).filter_by(repo=repo).delete()
            session.query(AuditReport).filter_by(repo=repo).delete()
            session.query(DependencyFetch).filter_by(repo=repo).delete()
            session.query(TrustClaimAnnotation).filter_by(repo=repo).delete()
            # The versions and upstream context belong to the run being
            # cleared: the next run fetches the source again and resolves its
            # own.
            session.query(TargetVersion).filter_by(repo=repo).delete()
            session.query(UpstreamAdvisory).filter_by(repo=repo).delete()
            session.query(UpstreamContext).filter_by(repo=repo).delete()
            session.commit()
        return f"Cleared {len(ids)} findings for {repo}"

    # -- reads -------------------------------------------------------------

    @normalizes_repo
    def get_findings(self, repo, state=None):
        with Session(self.engine) as session:
            query = session.query(Finding).filter_by(repo=repo)
            if state:
                query = query.filter_by(state=state)
            findings = query.all()
            views = self._reproduction_views(session, repo, [f.id for f in findings])
            clusters = _cluster_views(session, repo)[0]
            return [
                _with_cluster(
                    {
                        **finding_to_dict(f),
                        "demonstrated_effects": views[f.id]["demonstrated_effects"],
                        "reproduction_results": views[f.id]["reproduction_results"],
                    },
                    clusters.get(f.id),
                )
                for f in findings
            ]

    def get_finding(self, finding_id):
        with Session(self.engine) as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                return None
            data = _with_cluster(
                finding_to_dict(finding), _cluster_views(session, finding.repo)[0].get(finding_id)
            )
            data["verdicts"] = [
                verdict_to_dict(v)
                for v in session.query(ContestVerdict).filter_by(finding_id=finding_id).all()
            ]
            view = self._reproduction_views(session, finding.repo, [finding_id])[finding_id]
            data["demonstrated_effects"] = view["demonstrated_effects"]
            data["reproduction_results"] = view["reproduction_results"]
            captures, verified = self._read_captures(view["attempts"])
            data["reproduction_attempts"] = [
                attempt_to_dict(a, view["effects_by_attempt"].get(a.id, ()), captures)
                for a in view["attempts"]
            ]
            data["captures_verified"] = verified
            data["adjudication_evidence"] = [
                {k: c[k] for k in ("citation_id", "path", "start_line", "end_line", "permalink")}
                for c in (
                    citation_to_dict(session.get(CodeCitation, i))
                    for i in _json_list(finding.adjudication_citations)
                    if session.get(CodeCitation, i) is not None
                )
            ]
            repo = finding.repo
            paths = {
                _LINE_SUFFIX.sub("", str(location)).strip().removeprefix("./")
                for location in _json_list(finding.locations)
            }
        data["contradicted_trust_claims"] = [
            claim
            for claim in self.get_trust_claims(repo)
            if claim["status"] == "contradicted" and claim["path"] in paths
        ]
        return data

    def _read_captures(self, attempts):
        """The captures *attempts* cite, and whether the store verified.

        A read never fails on a damaged store; it returns no captures and says
        so, and the report states it rather than quoting unverified output.
        """
        ids = [i for a in attempts for role in _capture_ids(a).values() for i in role]
        if not ids:
            return {}, True
        try:
            return CaptureStore(self.capture_dir, read_only=True).get(ids), True
        except (CaptureIntegrityError, sqlite3.Error):
            logging.exception("capture store did not verify")
            return {}, False

    def get_capture(self, capture_id):
        """One verified capture with its output, or None if it is not in the store."""
        try:
            return CaptureStore(self.capture_dir, read_only=True).get([capture_id]).get(capture_id)
        except (CaptureIntegrityError, sqlite3.Error) as exc:
            msg = f"the capture store did not verify: {exc}"
            raise InvalidLedgerValueError(msg) from exc

    @normalizes_repo
    def find_similar_findings(self, repo, component, vuln_class):
        with Session(self.engine) as session:
            query = session.query(Finding).filter_by(repo=repo)
            if component:
                query = query.filter_by(component=component)
            if vuln_class:
                query = query.filter_by(vuln_class=vuln_class)
            return [finding_to_dict(f) for f in query.all()]

    @normalizes_repo
    def get_ledger_summary(self, repo):
        with Session(self.engine) as session:
            findings = session.query(Finding).filter_by(repo=repo).all()
        counts = dict.fromkeys(FINDING_STATES, 0)
        for f in findings:
            counts[f.state] = counts.get(f.state, 0) + 1
        return {"repo": repo.lower(), "total": len(findings), "by_state": counts}


backend = FindingLedgerBackend(MEMORY, SURVEY, CAPTURES, ARCHIVES)

mcp = FastMCP("FindingLedger")


@mcp.tool()
def store_finding(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    component: str = Field(description="Directory or module the finding belongs to"),
    title: str = Field(description="Short one-line description of the finding"),
    vuln_class: str = Field(
        description=(
            "Vulnerability class in plain words, e.g. 'path traversal'. This is a "
            "grouping label for deduplication; the authoritative CWE ids are recorded "
            "later, at adjudication."
        )
    ),
    language: str = Field(description="Primary language of the affected code", default=""),
    source: str = Field(description="Where the untrusted input originates", default=""),
    sink: str = Field(description="The dangerous operation reached by the input", default=""),
    flow: str = Field(description="How the source reaches the sink", default=""),
    locations: list[str] = Field(
        description="Evidence locations as 'path:line' strings", default_factory=list
    ),
    hypothesis: str = Field(description="Why this may be exploitable", default=""),
):
    """Store a new candidate finding and return its id.

    The proposing model is not recorded here. A branch cannot reliably name the
    model it is running as, so attribution is applied afterwards with
    `attribute_findings`, from the branch records the runner keeps.
    """
    repo = process_repo(owner, repo)
    finding_id = backend.store_finding(
        repo,
        component,
        title,
        vuln_class,
        language,
        source,
        sink,
        flow,
        locations,
        hypothesis,
        "",
    )
    return json.dumps({"finding_id": finding_id, "state": STATE_CANDIDATE})


@mcp.tool()
def attribute_findings(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    attributions: list[dict] = Field(
        description=(
            "One entry per hunt branch, as "
            "{'proposed_by': <model label>, 'finding_ids': [<id>, ...]}"
        )
    ),
):
    """Record which model proposed which findings, for every branch at once.

    Takes the whole attribution set in a single call so that crediting a run
    cannot be left half done: a caller asked to make one call per pair tends to
    make the first and stop, which silently drops the corroboration signal that
    the contest stage reads.
    """
    return backend.attribute_findings(process_repo(owner, repo), attributions)


@mcp.tool()
def get_findings(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    state: str = Field(
        description=f"Optional state filter, one of: {', '.join(FINDING_STATES)}", default=""
    ),
):
    """Get all findings for a repository, optionally filtered by lifecycle state."""
    repo = process_repo(owner, repo)
    return json.dumps(backend.get_findings(repo, state or None))


@mcp.tool()
def get_finding(
    finding_id: int = Field(description="The ID of the finding"),
):
    """Get one finding with all its contest verdicts and reproduction attempts."""
    result = backend.get_finding(finding_id)
    if result is None:
        return f"No finding with id {finding_id}"
    return json.dumps(result)


@mcp.tool()
def find_similar_findings(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    component: str = Field(description="Component to match", default=""),
    vuln_class: str = Field(description="Vulnerability class to match", default=""),
):
    """Find existing findings in the same component and class, to avoid duplicates."""
    repo = process_repo(owner, repo)
    return json.dumps(backend.find_similar_findings(repo, component, vuln_class))


@mcp.tool()
def store_contest_verdict(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    finding_id: int = Field(description="The ID of the finding being contested"),
    role: str = Field(description=f"One of: {', '.join(CONTEST_ROLES)}"),
    position: str = Field(description=f"One of: {', '.join(CONTEST_POSITIONS)}"),
    rationale: str = Field(description="Evidence-backed argument for this position", default=""),
    model: str = Field(description="Label of the model taking this position", default=""),
):
    """Record a prosecution or defense position on a finding. Does not change state."""
    repo = process_repo(owner, repo)
    try:
        return backend.store_contest_verdict(repo, finding_id, role, model, position, rationale)
    except InvalidLedgerValueError as exc:
        return f"Error: {exc}"


@mcp.tool()
def adjudicate_finding(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    finding_id: int = Field(description="The ID of the finding to adjudicate"),
    position: str = Field(description=f"One of: {', '.join(CONTEST_POSITIONS)}"),
    rationale: str = Field(description="Why the prosecution or defense prevailed", default=""),
    required_access: str = Field(
        description=(
            "What the attacker must already have to reach the source. "
            f"One of: {', '.join(REQUIRED_ACCESS)}. Required when position is exploitable."
        ),
        default="",
    ),
    required_config: str = Field(
        description=(
            "Non-default configuration, build flags or API usage the path depends on. "
            "Empty means the path needs no special configuration."
        ),
        default="",
    ),
    default_reachable: str = Field(
        description=(
            "Whether the path is reachable in the target's default, documented "
            f"configuration. One of: {', '.join(DEFAULT_REACHABILITY)}. "
            "Required when position is exploitable."
        ),
        default="",
    ),
    cwe: list[str] = Field(
        description="One to three CWE ids, most specific first, e.g. ['CWE-78']",
        default_factory=list,
    ),
    user_interaction: str = Field(
        description=(
            "Whether exploitation needs a victim to do something, such as open a file, "
            "follow a link, visit a page or run a command. "
            f"One of: {', '.join(USER_INTERACTION)}. Required when position is exploitable. "
            "A recorded condition, not a rating."
        ),
        default="",
    ),
    code_citations: list[int] = Field(
        description=(
            "citation_id values from `cite_code` for the code this decision relies on: the "
            "guard, check or trust boundary. Required to reject a finding, or to confirm it "
            "narrowed (stricter required_access, a required_config, default_reachable no, or "
            "user_interaction required), unless documented_by_design is what settles it. A "
            "citation that is only comments or docstrings is refused: a comment is a claim."
        ),
        default_factory=list,
    ),
    matches_advisory: list[str] = Field(
        description=(
            "Advisories from `get_upstream_context` that describe this same bug, by "
            "advisory_id or cve_id. Records the finding as already public; it does not "
            "change the position, which you decide on the merits. An id that is not in "
            "the recorded list is refused."
        ),
        default_factory=list,
    ),
    documented_by_design: list[int] = Field(
        description=(
            "statement_id values from `get_security_statements` that this decision "
            "rests on, when the project documents the behaviour as intended or outside "
            "its threat model. Allowed when position is not_exploitable (rejected on "
            "that basis) or exploitable (narrowed by it). An id that is not recorded "
            "is refused."
        ),
        default_factory=list,
    ),
):
    """Resolve a contested finding. This is the only way a finding becomes confirmed.

    Preconditions describe when the path is reachable. They are recorded
    instead of a severity rating: a rating compresses these facts into a label
    that the reader has to unpack again, and the unpacking is what actually
    decides whether a finding is worth reporting.
    """
    repo = process_repo(owner, repo)
    try:
        return backend.adjudicate_finding(
            repo,
            finding_id,
            position,
            rationale,
            required_access,
            required_config,
            default_reachable,
            cwe,
            matches_advisory,
            documented_by_design,
            user_interaction,
            code_citations,
        )
    except InvalidLedgerValueError as exc:
        return f"Error: {exc}"


@mcp.tool()
def merge_duplicate_finding(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    duplicate_id: int = Field(description="The ID of the finding to fold away"),
    canonical_id: int = Field(description="The ID of the finding to keep"),
):
    """Mark one candidate as a duplicate of another, merging its model provenance.

    Only candidates can be merged. The canonical finding keeps a combined
    `proposed_by` list, so convergence between independent hunters is preserved.
    """
    repo = process_repo(owner, repo)
    return backend.merge_duplicate_finding(repo, duplicate_id, canonical_id)


@mcp.tool()
def store_reproduction_attempt(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    finding_id: int = Field(description="The ID of the finding being validated"),
    outcome: str = Field(description=f"One of: {', '.join(REPRODUCTION_OUTCOMES)}"),
    control_captures: list[str] = Field(
        description=(
            "Capture ids (from container_shell_exec) of the control run: the entry point "
            "driven with ordinary input. Required for reproduced and not_reproduced."
        ),
        default_factory=list,
    ),
    marker_captures: list[str] = Field(
        description=(
            "Capture ids of the run(s) with the marker value. Required for reproduced "
            "and not_reproduced; demonstrated effects must quote these."
        ),
        default_factory=list,
    ),
    setup_captures: list[str] = Field(
        description="Optional capture ids of build and start-up commands, e.g. where an inconclusive attempt stopped.",
        default_factory=list,
    ),
    harness: str = Field(description="The exact commands you ran to build, start and probe the target", default=""),
    model: str = Field(description="Label of the model that ran the attempt", default=""),
    target: str = Field(
        description=(
            f"Which version the attempt ran against, one of: {', '.join(REPRODUCTION_TARGETS)}. "
            "The ledger fills in the commit or tag itself."
        ),
        default=TARGET_AUDITED_COMMIT,
    ),
    demonstrated_effects: list[dict] = Field(
        description=(
            "Required when outcome is reproduced, and only allowed then. One entry per "
            "effect the attempt actually demonstrated, as {'effect': <one of: "
            f"{', '.join(DEMONSTRATED_EFFECTS)}>, 'excerpt': <at least "
            f"{MIN_EFFECT_EXCERPT_CHARS} characters copied verbatim from a marker capture's "
            "stdout or stderr>, 'capture_id': <optional, which marker capture>}. Use "
            f"{EFFECT_REACHABILITY_ONLY} alone when reaching the sink is all that was shown."
        ),
        default_factory=list,
    ),
    notes: str = Field(
        description=(
            "Your explanation: what happened, where you stopped, which preconditions "
            "turned out to differ. Required when outcome is not_attempted, as the reason."
        ),
        default="",
    ),
):
    """Record a dynamic reachability-validation attempt run inside the sandboxed container.

    Evidence is cited by capture id, never typed in: the ledger reads the
    output from the captures the reproduction shell recorded. Only a
    reproduced outcome at the audited commit promotes a confirmed finding.
    """
    repo = process_repo(owner, repo)
    try:
        return backend.store_reproduction_attempt(
            repo,
            finding_id,
            model,
            harness,
            outcome,
            demonstrated_effects,
            target,
            notes,
            control_captures,
            marker_captures,
            setup_captures,
        )
    except InvalidLedgerValueError as exc:
        return f"Error: {exc}"


@mcp.tool()
def get_capture(
    capture_id: str = Field(description="A capture id cited by a reproduction attempt"),
):
    """Get one recorded capture: the command, exit code, and its stdout and stderr as captured."""
    try:
        record = backend.get_capture(capture_id)
    except InvalidLedgerValueError as exc:
        return f"Error: {exc}"
    if record is None:
        return f"No capture with id {capture_id}"
    return json.dumps(record)


@mcp.tool()
def cite_code(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    path: str = Field(description="File path relative to the repository root"),
    start_line: int = Field(description="First line of the range, 1-based"),
    end_line: int = Field(description="Last line of the range, inclusive"),
):
    """Read lines of the audited source and record them as a citation for the report.

    The ledger reads the file from the archive of the audited commit and
    returns the citation id, the text, and a permalink pinned to that commit.
    Use `[[cite:N]]` or `[[code:N]]` in the report; never type a code link.
    """
    result = backend.cite_code(process_repo(owner, repo), path, start_line, end_line)
    return json.dumps(result) if isinstance(result, dict) else result


@mcp.tool()
def get_citations(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
):
    """Get every code citation recorded for the repo, with its permalink and text."""
    return json.dumps(backend.get_citations(process_repo(owner, repo)))


@mcp.tool()
def submit_report(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    markdown: str = Field(description="The full report, with [[cite:N]], [[code:N]] and [[capture:ID]] placeholders"),
):
    """Submit the final report. The ledger renders its references and checks it in code.

    Returns the rendered report if it passes, or every problem found if it
    does not; fix them and submit again. Only an accepted report is kept.
    """
    try:
        return json.dumps(backend.submit_report(process_repo(owner, repo), markdown))
    except InvalidLedgerValueError as exc:
        return f"Error: {exc}"


@mcp.tool()
def record_cluster(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    finding_ids: list[int] = Field(description="Two or more confirmed or reproduced findings that share one defect"),
    representative_id: int = Field(
        description="The member to reproduce for the cluster: the most direct path to the shared defect"
    ),
    root_cause: str = Field(description="The one defect every member reaches, with its location"),
    fix: str = Field(description="The single change that would close every member"),
    model: str = Field(description="Label of the model proposing the cluster", default=""),
):
    """Record that distinct findings share one defect, so one fix would close them all.

    The ledger checks the members exist, belong to this repo, are confirmed or
    reproduced and are in no other cluster. It never changes their states. A
    variant whose preconditions match the representative's is not reproduced
    on its own; one whose preconditions differ still is.
    """
    return backend.record_cluster(
        process_repo(owner, repo), finding_ids, representative_id, root_cause, fix, model
    )


@mcp.tool()
def get_clusters(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
):
    """Get the repo's root-cause clusters, with each member's role, state and whether it is reproduced on its own."""
    return json.dumps(backend.get_clusters(process_repo(owner, repo)))


@mcp.tool()
def get_dependency_status(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
):
    """Get which dependencies were pre-fetched for offline reproduction, per version and ecosystem.

    Each entry says fetched, partial, failed or unsupported, with the reason.
    Recorded by code before reproduction; read-only here.
    """
    return json.dumps(backend.get_dependency_status(process_repo(owner, repo)))


@mcp.tool()
def get_upstream_context(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
):
    """Get what was already public upstream when the repo was surveyed.

    Lists the published advisories for the repository and its packages, and
    its latest release. Recorded by code during the survey; read-only here.
    An advisory id from this list is what `adjudicate_finding` accepts in
    `matches_advisory`.
    """
    result = backend.get_upstream_context(process_repo(owner, repo))
    if result is None:
        return "No upstream context is recorded for this repo; the survey records it."
    return json.dumps(result)


@mcp.tool()
def get_security_statements(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
):
    """Get the project's own statements about its security, read from its files by code.

    Each has a statement_id, the file path, heading and line range, and the
    exact text. Cite one by its statement_id; `adjudicate_finding` accepts
    those ids in `documented_by_design`. Read-only.
    """
    return json.dumps(backend.get_security_statements(process_repo(owner, repo)))


@mcp.tool()
def get_trust_claims(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    path_prefix: str = Field(description="Optional directory or file to restrict to", default=""),
):
    """Get comments and docstrings that assert code is trusted, internal or safe.

    These are claims extracted from the source by code, each with its path,
    line and the function it sits next to. They are not evidence: a claim near
    a sink is a reason to check the code harder. `status` says whether cited
    code has verified or contradicted it.
    """
    return json.dumps(backend.get_trust_claims(process_repo(owner, repo), path_prefix))


@mcp.tool()
def annotate_trust_claim(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
    trust_claim_id: str = Field(description="The claim's id, like tc-12"),
    status: str = Field(description="verified or contradicted"),
    citation_ids: list[int] = Field(description="cite_code citation ids of the code that settles it"),
    note: str = Field(description="One or two sentences on what the code shows", default=""),
):
    """Record whether the code bears out a trust claim. Requires citing code, never a comment."""
    try:
        return backend.annotate_trust_claim(
            process_repo(owner, repo), trust_claim_id, status, citation_ids, note
        )
    except InvalidLedgerValueError as exc:
        return f"Error: {exc}"


@mcp.tool()
def get_ledger_summary(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
):
    """Get counts of findings by lifecycle state for a repository."""
    repo = process_repo(owner, repo)
    return json.dumps(backend.get_ledger_summary(repo))


@mcp.tool()
def clear_findings_for_repo(
    owner: str = Field(description="The owner of the GitHub repository"),
    repo: str = Field(description="The name of the GitHub repository"),
):
    """Delete all findings and their evidence for a repository."""
    repo = process_repo(owner, repo)
    return backend.clear_findings_for_repo(repo)


if __name__ == "__main__":
    mcp.run(show_banner=False)
