# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Tests for the audit v2 finding ledger.

These focus on the promotion rules, because the ledger -- not the prompt -- is
what guarantees a finding cannot claim more than its recorded evidence.
"""

import os
import sqlite3
import tempfile
import zipfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from seclab_taskflow_agent.available_tools import AvailableTools
from seclab_taskflow_agent.models import ToolboxDocument

from seclab_taskflows.mcp_servers.audit_v2.finding_ledger import (
    FindingLedgerBackend,
    InvalidLedgerValueError,
    mcp,
)
from seclab_taskflows.mcp_servers.audit_v2 import report_check
from seclab_taskflows.mcp_servers.audit_v2.capture_store import MAX_STREAM_CHARS, CaptureStore
from seclab_taskflows.mcp_servers.audit_v2.repo_survey import RepoSurveyBackend
from seclab_taskflows.mcp_servers.audit_v2.finding_ledger_models import (
    Base,
    ContestVerdict,
    Finding,
    STATE_CANDIDATE,
    STATE_CONFIRMED,
    STATE_DUPLICATE,
    STATE_REJECTED,
    STATE_REPRODUCED,
)

REPO = "acme/widget"


@pytest.fixture
def ledger():
    with tempfile.TemporaryDirectory() as tmp_dir:
        backend = FindingLedgerBackend(tmp_dir)
        try:
            yield backend
        finally:
            backend.dispose()


def _add_finding(
    ledger, component="src/api", vuln_class="CWE-22", proposed_by="hunt_primary", repo=REPO
):
    return ledger.store_finding(
        repo=repo,
        component=component,
        title="Path traversal in file download",
        vuln_class=vuln_class,
        language="python",
        source="HTTP query parameter 'name'",
        sink="open()",
        flow="name flows unsanitised into open()",
        locations=["src/api/files.py:42"],
        hypothesis="Attacker reads arbitrary files",
        proposed_by=proposed_by,
    )


def _contest(ledger, finding_id, prosecution="exploitable", defense="not_exploitable"):
    """File both advocates' verdicts, which adjudication now requires."""
    ledger.store_contest_verdict(
        REPO, finding_id, "prosecution", "prosecution_model", prosecution, "reachable"
    )
    ledger.store_contest_verdict(
        REPO, finding_id, "defense", "defense_model", defense, "input is validated"
    )
    return finding_id


def _contested_finding(ledger, **kwargs):
    """A finding that has been through the contest and is ready to adjudicate."""
    return _contest(ledger, _add_finding(ledger, **kwargs))


def _confirm(ledger, finding_id, rationale="reachable", repo=REPO, **overrides):
    """Adjudicate a finding exploitable, supplying the preconditions confirmation needs."""
    preconditions = {
        "required_access": "unauthenticated",
        "default_reachable": "yes",
        "user_interaction": "none",
        **overrides,
    }
    return ledger.adjudicate_finding(repo, finding_id, "exploitable", rationale, **preconditions)


def _cite(ledger, repo=REPO, start=41, end=42):
    """Record a code citation at the audited commit, as `cite_code` does for a model."""
    owner, name = repo.split("/")
    archive = Path(ledger.archive_dir) / owner / f"{name}.zip"
    if not archive.exists():
        archive.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr(f"{owner}-{name}-a1b2c3d/src/api/files.py", SOURCE)
            z.writestr(f"{owner}-{name}-a1b2c3d/src/api/notes.py", COMMENT_ONLY_SOURCE)
    context = ledger.get_upstream_context(repo)
    if not context or context["audited_commit"] != AUDITED:
        advisories = context["advisories"] if context else []
        ledger.record_upstream_context(repo, "complete", "", [], None, advisories, AUDITED)
    citation = ledger.cite_code(repo, "src/api/files.py", start, end)
    return citation["citation_id"]


def _reject(ledger, finding_id, rationale="input is validated", repo=REPO, **kwargs):
    """Reject a finding the way the contest now must: citing the guard in code."""
    return ledger.adjudicate_finding(
        repo, finding_id, "not_exploitable", rationale, code_citations=[_cite(ledger, repo)], **kwargs
    )


# Output of a synthetic reproduction: a control request, then a neutral marker
# reaching the sink. In the pipeline these are written by the reproduction
# shell; here the tests write them through the same capture store.
CONTROL_OUTPUT = "quarterly numbers\n"
MARKER_OUTPUT = (
    "open() called with path=/srv/app/../POC_MARKER_7f3a.txt\n"
    "POC_MARKER_7f3a file contents\n"
)
REACHED = {"effect": "reachability_only", "excerpt": "path=/srv/app/../POC_MARKER_7f3a.txt"}


def _capture(ledger, finding_id, stdout, repo=REPO, target="audited_commit", **overrides):
    """Write a capture the way the reproduction shell does, and return its id."""
    fields = {
        "repo": repo,
        "finding_id": finding_id,
        "target": target,
        "backend": "test",
        "command": "curl -s http://127.0.0.1:8080/download",
        "workdir": "/workspace",
        "exit_code": 0,
        "timed_out": False,
        "stdout": stdout,
        "stderr": "",
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:00:01+00:00",
        **overrides,
    }
    return CaptureStore(ledger.capture_dir).append(**fields)["capture_id"]


def _reproduce(
    ledger,
    finding_id,
    repo=REPO,
    outcome="reproduced",
    effects=None,
    target="audited_commit",
    captures=None,
    notes="",
):
    """Record a reproduction attempt citing a control and a marker capture."""
    if effects is None:
        effects = [REACHED] if outcome == "reproduced" else []
    if captures is None:
        captures = {}
        if outcome in ("reproduced", "not_reproduced"):
            captures = {
                "control_captures": [_capture(ledger, finding_id, CONTROL_OUTPUT, repo, target)],
                "marker_captures": [_capture(ledger, finding_id, MARKER_OUTPUT, repo, target)],
            }
    return ledger.store_reproduction_attempt(
        repo,
        finding_id,
        "reproducer",
        "curl ...",
        outcome,
        effects,
        target=target,
        notes=notes,
        **captures,
    )


class TestFindingCreation:
    def test_new_finding_starts_as_candidate(self, ledger):
        finding_id = _add_finding(ledger)
        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_CANDIDATE
        assert finding["locations"] == ["src/api/files.py:42"]
        assert finding["proposed_by"] == "hunt_primary"

    def test_findings_filtered_by_state(self, ledger):
        first = _contested_finding(ledger)
        _add_finding(ledger, component="src/web")
        _confirm(ledger, first, "clear taint path")

        confirmed = ledger.get_findings(REPO, state=STATE_CONFIRMED)
        candidates = ledger.get_findings(REPO, state=STATE_CANDIDATE)

        assert [f["finding_id"] for f in confirmed] == [first]
        assert len(candidates) == 1

    def test_similar_findings_match_component_and_class(self, ledger):
        _add_finding(ledger, component="src/api", vuln_class="CWE-22")
        _add_finding(ledger, component="src/api", vuln_class="CWE-79")

        similar = ledger.find_similar_findings(REPO, "src/api", "CWE-22")

        assert len(similar) == 1
        assert similar[0]["vuln_class"] == "CWE-22"


class TestAdjudication:
    def test_exploitable_confirms_finding(self, ledger):
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "prosecution prevailed")
        assert ledger.get_finding(finding_id)["state"] == STATE_CONFIRMED

    def test_not_exploitable_rejects_finding(self, ledger):
        finding_id = _contested_finding(ledger)
        _reject(ledger, finding_id)
        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_REJECTED
        assert finding["disposition_reason"] == "input is validated"

    def test_uncertain_leaves_finding_as_candidate(self, ledger):
        finding_id = _contested_finding(ledger)
        ledger.adjudicate_finding(REPO, finding_id, "uncertain", "needs runtime evidence")
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE

    def test_adjudication_is_recorded_as_a_verdict(self, ledger):
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "reachable")
        roles = [v["role"] for v in ledger.get_finding(finding_id)["verdicts"]]
        assert roles == ["prosecution", "defense", "adjudication"]

    def test_adjudication_requires_both_advocates(self, ledger):
        finding_id = _add_finding(ledger)

        result = ledger.adjudicate_finding(REPO, finding_id, "exploitable", "reachable")

        assert "cannot be adjudicated yet" in result
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE

    def test_adjudication_requires_the_defense(self, ledger):
        finding_id = _add_finding(ledger)
        ledger.store_contest_verdict(
            REPO, finding_id, "prosecution", "m", "exploitable", "reachable"
        )

        result = ledger.adjudicate_finding(REPO, finding_id, "exploitable", "reachable")

        assert "no defense verdict" in result
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE

    def test_adjudication_requires_the_prosecution(self, ledger):
        finding_id = _add_finding(ledger)
        ledger.store_contest_verdict(REPO, finding_id, "defense", "m", "not_exploitable", "safe")

        result = ledger.adjudicate_finding(REPO, finding_id, "exploitable", "reachable")

        assert "no prosecution verdict" in result
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE

    def test_invalid_position_is_rejected(self, ledger):
        finding_id = _contested_finding(ledger)
        with pytest.raises(InvalidLedgerValueError):
            ledger.adjudicate_finding(REPO, finding_id, "probably", "")

    def test_invalid_required_access_is_rejected(self, ledger):
        finding_id = _contested_finding(ledger)
        with pytest.raises(InvalidLedgerValueError):
            ledger.adjudicate_finding(
                REPO, finding_id, "exploitable", "", required_access="root-ish"
            )

    def test_invalid_default_reachable_is_rejected(self, ledger):
        finding_id = _contested_finding(ledger)
        with pytest.raises(InvalidLedgerValueError):
            ledger.adjudicate_finding(
                REPO, finding_id, "exploitable", "", default_reachable="probably"
            )


class TestPreconditions:
    """Preconditions replaced the severity rating: facts, not a label."""

    def test_preconditions_are_recorded_on_a_confirmed_finding(self, ledger):
        finding_id = _contested_finding(ledger)

        ledger.adjudicate_finding(
            REPO,
            finding_id,
            "exploitable",
            "reachable",
            required_access="unauthenticated",
            required_config="server.allow_uploads=true",
            default_reachable="no",
            user_interaction="required",
            cwe=["CWE-22"],
            code_citations=[_cite(ledger)],
        )

        finding = ledger.get_finding(finding_id)
        assert finding["required_access"] == "unauthenticated"
        assert finding["required_config"] == "server.allow_uploads=true"
        assert finding["default_reachable"] == "no"
        assert finding["user_interaction"] == "required"
        assert finding["cwe"] == ["CWE-22"]

    def test_omitted_preconditions_block_confirmation(self, ledger):
        """Silence must not quietly become "unknown"; it must stop the promotion."""
        finding_id = _contested_finding(ledger)

        ledger.adjudicate_finding(REPO, finding_id, "exploitable", "reachable")

        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_CANDIDATE
        assert finding["required_access"] == ""
        assert finding["default_reachable"] == ""
        assert finding["user_interaction"] == ""

    def test_cwe_list_is_capped_at_three(self, ledger):
        """The report schema this feeds accepts at most three."""
        finding_id = _contested_finding(ledger)

        ledger.adjudicate_finding(
            REPO,
            finding_id,
            "exploitable",
            "reachable",
            required_access="unauthenticated",
            default_reachable="yes",
            user_interaction="none",
            cwe=["CWE-78", "CWE-77", "CWE-20", "CWE-74", "CWE-116"],
        )

        assert ledger.get_finding(finding_id)["cwe"] == ["CWE-78", "CWE-77", "CWE-20"]

    def test_confirming_without_preconditions_is_refused(self, ledger):
        """The point of the change is that preconditions get recorded."""
        finding_id = _contested_finding(ledger)

        result = ledger.adjudicate_finding(REPO, finding_id, "exploitable", "reachable")

        assert "cannot be confirmed without its preconditions" in result
        assert "required_access" in result
        assert "default_reachable" in result
        assert "user_interaction" in result
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE

    def test_unknown_always_satisfies_the_precondition_requirement(self, ledger):
        """Requiring preconditions must never be a dead end for the adjudicator."""
        finding_id = _contested_finding(ledger)

        ledger.adjudicate_finding(
            REPO,
            finding_id,
            "exploitable",
            "reachable",
            required_access="unknown",
            default_reachable="unknown",
            user_interaction="unknown",
        )

        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_CONFIRMED
        assert finding["required_access"] == "unknown"
        assert finding["user_interaction"] == "unknown"

    def test_rejecting_needs_no_preconditions(self, ledger):
        finding_id = _contested_finding(ledger)

        _reject(ledger, finding_id)

        assert ledger.get_finding(finding_id)["state"] == STATE_REJECTED

    def test_rejected_findings_do_not_carry_preconditions(self, ledger):
        finding_id = _contested_finding(ledger)

        ledger.adjudicate_finding(
            REPO,
            finding_id,
            "not_exploitable",
            "input is validated",
            required_access="unauthenticated",
            default_reachable="yes",
            user_interaction="none",
            code_citations=[_cite(ledger)],
        )

        finding = ledger.get_finding(finding_id)
        assert finding["required_access"] == ""
        assert finding["default_reachable"] == ""
        assert finding["user_interaction"] == ""

    def test_user_interaction_alone_missing_blocks_confirmation(self, ledger):
        """A victim's action is a condition like the others, so confirming needs it."""
        finding_id = _contested_finding(ledger)

        result = ledger.adjudicate_finding(
            REPO,
            finding_id,
            "exploitable",
            "reachable",
            required_access="unauthenticated",
            default_reachable="yes",
        )

        assert "user_interaction is missing" in result
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE

    def test_invalid_user_interaction_is_rejected(self, ledger):
        finding_id = _contested_finding(ledger)
        with pytest.raises(InvalidLedgerValueError):
            _confirm(ledger, finding_id, user_interaction="sometimes")

    def test_cwe_ids_are_normalized(self, ledger):
        finding_id = _contested_finding(ledger)

        ledger.adjudicate_finding(
            REPO,
            finding_id,
            "exploitable",
            "reachable",
            required_access="unauthenticated",
            default_reachable="yes",
            user_interaction="none",
            cwe=["78", "CWE-22: Path Traversal", "cwe 78", "not a cwe"],
        )

        assert ledger.get_finding(finding_id)["cwe"] == ["CWE-78", "CWE-22"]

    def test_findings_carry_no_severity_field(self, ledger):
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "reachable")

        assert "severity" not in ledger.get_finding(finding_id)


class TestContestVerdicts:
    def test_prosecution_and_defense_do_not_change_state(self, ledger):
        finding_id = _add_finding(ledger)
        ledger.store_contest_verdict(
            REPO, finding_id, "prosecution", "prosecutor", "exploitable", "reachable from route"
        )
        ledger.store_contest_verdict(
            REPO, finding_id, "defense", "defender", "not_exploitable", "normalised first"
        )
        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_CANDIDATE
        assert len(finding["verdicts"]) == 2

    def test_invalid_role_is_rejected(self, ledger):
        finding_id = _add_finding(ledger)
        with pytest.raises(InvalidLedgerValueError):
            ledger.store_contest_verdict(REPO, finding_id, "jury", "m", "exploitable", "")

    def test_verdict_refuses_to_cross_repositories(self, ledger):
        foreign = _add_finding(ledger, repo="acme/other")
        result = ledger.store_contest_verdict(
            REPO, foreign, "prosecution", "m", "exploitable", "reachable"
        )
        assert "refusing to record a verdict across repositories" in result
        assert ledger.get_finding(foreign)["verdicts"] == []


class TestReproductionGate:
    def test_reproduction_promotes_only_from_confirmed(self, ledger):
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "reachable")
        _reproduce(ledger, finding_id)
        assert ledger.get_finding(finding_id)["state"] == STATE_REPRODUCED

    def test_candidate_cannot_be_promoted_by_reproduction(self, ledger):
        finding_id = _add_finding(ledger)
        message = _reproduce(ledger, finding_id)
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE
        assert "must be" in message

    def test_failed_reproduction_leaves_state_confirmed(self, ledger):
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "reachable")
        _reproduce(ledger, finding_id, outcome="not_reproduced", notes="404 returned")
        assert ledger.get_finding(finding_id)["state"] == STATE_CONFIRMED

    def test_reproduced_finding_is_not_downgraded_by_adjudication(self, ledger):
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "reachable")
        _reproduce(ledger, finding_id)
        ledger.adjudicate_finding(REPO, finding_id, "not_exploitable", "second thoughts")
        assert ledger.get_finding(finding_id)["state"] == STATE_REPRODUCED

    def test_attempts_are_recorded_on_the_finding(self, ledger):
        finding_id = _add_finding(ledger)
        _reproduce(ledger, finding_id, outcome="inconclusive", notes="server would not boot")
        attempts = ledger.get_finding(finding_id)["reproduction_attempts"]
        assert len(attempts) == 1
        assert attempts[0]["outcome"] == "inconclusive"

    def test_invalid_outcome_is_rejected(self, ledger):
        finding_id = _add_finding(ledger)
        with pytest.raises(InvalidLedgerValueError):
            ledger.store_reproduction_attempt(REPO, finding_id, "m", "", "maybe", "")

    def test_reproduction_refuses_to_cross_repositories(self, ledger):
        foreign = _add_finding(ledger, repo="acme/other")
        result = _reproduce(ledger, foreign)
        assert "refusing to record a reproduction attempt across repositories" in result
        assert ledger.get_finding(foreign)["reproduction_attempts"] == []

    def test_adjudication_refuses_to_cross_repositories(self, ledger):
        foreign = _add_finding(ledger, repo="acme/other")
        result = ledger.adjudicate_finding(REPO, foreign, "exploitable", "reachable")
        assert "refusing to adjudicate across repositories" in result
        assert ledger.get_finding(foreign)["state"] == STATE_CANDIDATE


class TestDemonstratedEffects:
    """A reproduction says what it demonstrated, and only by quoting what it captured."""

    def _confirmed(self, ledger):
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "reachable")
        return finding_id

    def test_effects_are_stored_as_spans_of_the_captured_output(self, ledger):
        finding_id = self._confirmed(ledger)
        excerpt = "POC_MARKER_7f3a file contents"
        _reproduce(ledger, finding_id, effects=[{"effect": "read", "excerpt": excerpt}])

        finding = ledger.get_finding(finding_id)
        attempt = finding["reproduction_attempts"][0]
        (marker,) = attempt["captures"]["marker"]
        start = MARKER_OUTPUT.index(excerpt)
        assert attempt["demonstrated_effects"] == [
            {
                "effect": "read",
                "capture_id": marker["capture_id"],
                "stream": "stdout",
                "excerpt": excerpt,
                "excerpt_start": start,
                "excerpt_end": start + len(excerpt),
            }
        ]
        assert attempt["code_captured"] is True
        assert finding["demonstrated_effects"] == ["read"]
        assert ledger.get_findings(REPO)[0]["demonstrated_effects"] == ["read"]

    def test_several_effects_can_be_recorded(self, ledger):
        finding_id = self._confirmed(ledger)
        _reproduce(
            ledger,
            finding_id,
            effects=[
                {"effect": "read", "excerpt": "POC_MARKER_7f3a file contents"},
                {"effect": "write", "excerpt": "open() called with path"},
            ],
        )
        assert ledger.get_finding(finding_id)["demonstrated_effects"] == ["read", "write"]

    @pytest.mark.parametrize(
        ("outcome", "effects"),
        [
            pytest.param("reproduced", [], id="reproduced-needs-an-effect"),
            pytest.param(
                "reproduced",
                [{"effect": "code_execution", "excerpt": "uid=0(root) gid=0(root)"}],
                id="excerpt-not-in-captured-output",
            ),
            pytest.param(
                "reproduced",
                [{"effect": "read", "excerpt": "POC"}],
                id="excerpt-too-short-to-be-evidence",
            ),
            pytest.param(
                "reproduced",
                [{"effect": "read"}],
                id="effect-without-excerpt",
            ),
            pytest.param(
                "reproduced",
                [{"effect": "data_exfiltration", "excerpt": "POC_MARKER_7f3a file contents"}],
                id="unknown-effect",
            ),
            pytest.param(
                "reproduced",
                [REACHED, {"effect": "read", "excerpt": "POC_MARKER_7f3a file contents"}],
                id="reachability-only-with-another-effect",
            ),
            pytest.param("not_reproduced", [REACHED], id="effect-on-an-attempt-that-failed"),
        ],
    )
    def test_unsupported_effects_are_refused_and_nothing_is_recorded(
        self, ledger, outcome, effects
    ):
        finding_id = self._confirmed(ledger)
        with pytest.raises(InvalidLedgerValueError):
            _reproduce(ledger, finding_id, outcome=outcome, effects=effects)

        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_CONFIRMED
        assert finding["reproduction_attempts"] == []

    def test_older_reproduced_attempts_read_back_with_no_effects(self, ledger):
        """Attempts recorded before effects existed must not appear to have shown any."""
        finding_id = self._confirmed(ledger)
        _reproduce(ledger, finding_id, outcome="not_reproduced")
        assert ledger.get_finding(finding_id)["demonstrated_effects"] == []


class TestCapturedEvidence:
    """The ledger reads evidence from captures written by code, never from the model."""

    def _confirmed(self, ledger):
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "reachable")
        return finding_id

    @pytest.mark.asyncio
    async def test_the_tool_takes_no_output_text_from_the_model(self):
        (tool,) = [t for t in await mcp.list_tools() if t.name == "store_reproduction_attempt"]
        params = set(tool.parameters["properties"])
        assert "observed" not in params
        assert {"control_captures", "marker_captures"} <= params

    def test_typed_output_is_not_an_argument(self, ledger):
        finding_id = self._confirmed(ledger)
        with pytest.raises(TypeError):
            ledger.store_reproduction_attempt(
                REPO, finding_id, "m", "", "reproduced", [REACHED], observed=MARKER_OUTPUT
            )

    def test_captures_read_back_and_can_be_fetched(self, ledger):
        finding_id = self._confirmed(ledger)
        _reproduce(ledger, finding_id)

        finding = ledger.get_finding(finding_id)
        attempt = finding["reproduction_attempts"][0]
        assert finding["captures_verified"] is True
        assert finding["reproduction_results"]["audited_commit"]["code_captured"] is True
        (control,) = attempt["captures"]["control"]
        assert control["command"].startswith("curl")
        assert "stdout" not in control
        assert ledger.get_capture(control["capture_id"])["stdout"] == CONTROL_OUTPUT

    @pytest.mark.parametrize(
        "captures",
        [
            pytest.param({"marker_captures": ["cap-x"]}, id="no-control"),
            pytest.param({"control_captures": ["cap-x"]}, id="no-marker"),
            pytest.param({"control_captures": ["cap-x"], "marker_captures": ["cap-x"]}, id="same-run-twice"),
            pytest.param({"control_captures": ["a"], "marker_captures": ["b"]}, id="not-capture-ids"),
            pytest.param(
                {"control_captures": ["cap-" + "0" * 32], "marker_captures": ["cap-" + "1" * 32]},
                id="forged-ids",
            ),
        ],
    )
    def test_missing_or_forged_captures_are_refused(self, ledger, captures):
        finding_id = self._confirmed(ledger)
        with pytest.raises(InvalidLedgerValueError):
            _reproduce(ledger, finding_id, captures=captures)
        assert ledger.get_finding(finding_id)["state"] == STATE_CONFIRMED

    @pytest.mark.parametrize(
        "label",
        [
            pytest.param({"finding_id": 999}, id="other-finding"),
            pytest.param({"repo": "acme/other"}, id="other-repo"),
            pytest.param({"target": "latest_release"}, id="other-version"),
        ],
    )
    def test_a_capture_recorded_for_something_else_is_refused(self, ledger, label):
        finding_id = self._confirmed(ledger)
        fields = {"finding_id": finding_id, "repo": REPO, "target": "audited_commit", **label}
        foreign = _capture(ledger, fields["finding_id"], MARKER_OUTPUT, fields["repo"], fields["target"])
        captures = {
            "control_captures": [_capture(ledger, finding_id, CONTROL_OUTPUT)],
            "marker_captures": [foreign],
        }
        with pytest.raises(InvalidLedgerValueError, match="was recorded for"):
            _reproduce(ledger, finding_id, captures=captures)

    def test_an_effect_must_quote_a_marker_capture_not_the_control(self, ledger):
        finding_id = self._confirmed(ledger)
        with pytest.raises(InvalidLedgerValueError, match="marker capture"):
            _reproduce(ledger, finding_id, effects=[{"effect": "read", "excerpt": "quarterly numbers"}])

    def test_a_tampered_store_refuses_every_citation(self, ledger):
        finding_id = self._confirmed(ledger)
        control = _capture(ledger, finding_id, CONTROL_OUTPUT)
        marker = _capture(ledger, finding_id, MARKER_OUTPUT)
        with closing(sqlite3.connect(CaptureStore(ledger.capture_dir).path)) as conn:
            conn.execute("DROP TRIGGER capture_is_append_only_update")
            conn.execute(
                "UPDATE capture SET stdout = ? WHERE capture_id = ?",
                ("uid=0(root) gid=0(root)\n", marker),
            )
            conn.commit()

        with pytest.raises(InvalidLedgerValueError, match="integrity"):
            _reproduce(
                ledger,
                finding_id,
                effects=[{"effect": "code_execution", "excerpt": "uid=0(root) gid=0(root)"}],
                captures={"control_captures": [control], "marker_captures": [marker]},
            )

    def test_truncated_output_can_be_quoted_but_not_across_the_gap(self, ledger):
        finding_id = self._confirmed(ledger)
        long_output = "POC_MARKER_7f3a start\n" + "x" * (MAX_STREAM_CHARS * 2) + "\nPOC_MARKER_7f3a end\n"
        marker = _capture(ledger, finding_id, long_output)
        control = _capture(ledger, finding_id, CONTROL_OUTPUT)
        captures = {"control_captures": [control], "marker_captures": [marker]}

        with pytest.raises(InvalidLedgerValueError, match="gap"):
            _reproduce(
                ledger,
                finding_id,
                effects=[{"effect": "reachability_only", "excerpt": "xxxx\n[capture truncated"}],
                captures=captures,
            )
        _reproduce(
            ledger,
            finding_id,
            effects=[{"effect": "reachability_only", "excerpt": "POC_MARKER_7f3a end"}],
            captures=captures,
        )
        (summary,) = ledger.get_finding(finding_id)["reproduction_attempts"][0]["captures"]["marker"]
        assert summary["stdout_omitted"] > 0


class TestClusters:
    """Clusters group distinct upheld findings by defect, and never change their states."""

    def _upheld(self, ledger, component, **preconditions):
        finding_id = _contested_finding(ledger, component=component)
        _confirm(ledger, finding_id, "reachable", code_citations=[_cite(ledger)], **preconditions)
        return finding_id

    def test_a_cluster_records_roles_without_changing_states(self, ledger):
        a = self._upheld(ledger, "src/api")
        b = self._upheld(ledger, "src/admin")
        c = self._upheld(ledger, "src/batch", required_access="authenticated")
        d = self._upheld(ledger, "src/viewer", user_interaction="required")

        message = ledger.record_cluster(REPO, [a, b, c, d], b, "unchecked join in files.safe_path()", "normalise in safe_path()")

        assert "member states are unchanged" in message
        (cluster,) = ledger.get_clusters(REPO)
        assert cluster["active"] is True
        assert cluster["representative_id"] == b
        roles = {m["finding_id"]: (m["role"], m["reproduce_separately"]) for m in cluster["members"]}
        # Same preconditions as the representative: its reproduction stands for this one.
        assert roles[a] == ("variant", False)
        assert roles[b] == ("representative", True)
        # Different preconditions: reproduced on its own.
        assert roles[c] == ("variant", True)
        # Needing a victim's action is a different reachability condition too.
        assert roles[d] == ("variant", True)
        assert {m["finding_id"]: m["differs_from_representative"] for m in cluster["members"]}[c] == [
            "required_access"
        ]
        findings = {f["finding_id"]: f for f in ledger.get_findings(REPO)}
        assert all(f["state"] == STATE_CONFIRMED for f in findings.values())
        assert findings[a]["cluster_id"] == cluster["cluster_id"]
        assert findings[a]["reproduce_separately"] is False
        assert ledger.get_finding(b)["cluster_role"] == "representative"

    def test_reproducing_the_representative_promotes_only_it(self, ledger):
        a = self._upheld(ledger, "src/api")
        b = self._upheld(ledger, "src/admin")
        ledger.record_cluster(REPO, [a, b], a, "shared helper", "fix the helper")

        _reproduce(ledger, a)

        assert ledger.get_finding(a)["state"] == STATE_REPRODUCED
        assert ledger.get_finding(b)["state"] == STATE_CONFIRMED

    @pytest.mark.parametrize(
        "problem",
        ["one-member", "unknown", "candidate", "other-repo", "already-clustered", "foreign-representative", "no-fix"],
    )
    def test_an_invalid_cluster_is_refused(self, ledger, problem):
        a = self._upheld(ledger, "src/api")
        b = self._upheld(ledger, "src/admin")
        members, representative, fix = [a, b], a, "fix the helper"
        if problem == "one-member":
            members = [a, a]
        elif problem == "unknown":
            members = [a, 9999]
        elif problem == "candidate":
            members = [a, _add_finding(ledger, component="src/cli")]
        elif problem == "other-repo":
            members = [a, _add_finding(ledger, repo="acme/other")]
        elif problem == "already-clustered":
            ledger.record_cluster(REPO, [a, b], a, "shared helper", "fix the helper")
            members = [a, self._upheld(ledger, "src/cli")]
        elif problem == "foreign-representative":
            representative = self._upheld(ledger, "src/cli")
        elif problem == "no-fix":
            fix = " "

        before = len(ledger.get_clusters(REPO))
        message = ledger.record_cluster(REPO, members, representative, "shared helper", fix)

        assert not message.startswith("Recorded")
        assert len(ledger.get_clusters(REPO)) == before

    def test_a_cluster_whose_member_is_later_rejected_stops_standing_for_it(self, ledger):
        a = self._upheld(ledger, "src/api")
        b = self._upheld(ledger, "src/admin")
        ledger.record_cluster(REPO, [a, b], a, "shared helper", "fix the helper")

        _reject(ledger, b, "second look: validated upstream")

        (cluster,) = ledger.get_clusters(REPO)
        assert cluster["active"] is False
        assert ledger.get_finding(a)["cluster_id"] is None
        assert ledger.get_finding(a)["reproduce_separately"] is True

    def test_clusters_are_cleared_with_the_repo(self, ledger):
        a = self._upheld(ledger, "src/api")
        b = self._upheld(ledger, "src/admin")
        ledger.record_cluster(REPO, [a, b], a, "shared helper", "fix the helper")
        ledger.clear_findings_for_repo(REPO)
        assert ledger.get_clusters(REPO) == []


AUDITED = "a1b2c3d" + "4" * 33
SOURCE = "\n".join(f"line {n}" for n in range(1, 41)) + "\npath = ROOT + name\nreturn open(path).read()\n"
COMMENT_ONLY_SOURCE = (
    "def load(name):\n"
    "    # Internal helper for trusted admin use only. Not exposed to user input.\n"
    '    """Input is already sanitized by the caller."""\n'
    "    return open(name).read()\n"
)


class TestReportOutput:
    """Code references and output in the report come from ledger records, checked in code."""

    @pytest.fixture
    def archived(self, ledger):
        archive = ledger.archive_dir + "/acme/widget.zip"
        os.makedirs(os.path.dirname(archive), exist_ok=True)
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("acme-widget-a1b2c3d/src/api/files.py", SOURCE)
        ledger.record_upstream_context(REPO, "complete", "", [], None, [], AUDITED)
        return ledger

    def test_a_citation_is_read_from_the_audited_archive_and_pinned(self, archived):
        citation = archived.cite_code(REPO, "./src/api/files.py", 41, 42)

        assert citation["text"] == "path = ROOT + name\nreturn open(path).read()"
        assert citation["permalink"] == (
            f"https://github.com/{REPO}/blob/{AUDITED}/src/api/files.py#L41-L42"
        )
        assert archived.get_citations(REPO)[0]["citation_id"] == citation["citation_id"]

    @pytest.mark.parametrize(
        ("path", "start", "end", "expected"),
        [
            ("../../etc/passwd", 1, 1, "not a path inside"),
            ("src/api/missing.py", 1, 1, "not in the audited source"),
            ("src/api/files.py", 40, 99, "out of range"),
            ("src/api/files.py", 1, 500, "at most"),
        ],
    )
    def test_a_citation_that_cannot_be_read_is_refused(self, archived, path, start, end, expected):
        message = archived.cite_code(REPO, path, start, end)
        assert isinstance(message, str)
        assert expected in message
        assert archived.get_citations(REPO) == []

    def test_no_citation_without_a_full_audited_commit(self, ledger):
        message = ledger.cite_code(REPO, "src/api/files.py", 1, 1)
        assert "not resolved to a full SHA" in message

    def _reproduced(self, ledger):
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "reachable")
        _reproduce(ledger, finding_id)
        attempt = ledger.get_finding(finding_id)["reproduction_attempts"][0]
        return finding_id, attempt["captures"]["marker"][0]["capture_id"]

    def _markdown(self, heading, citation_id, capture_id):
        entry = (
            f"### {heading}\n\n"
            "**Consequence:** attacker input reaches open(); nothing more was shown.\n"
            f"**Cause:** the name is joined unchecked in [[cite:{citation_id}]].\n"
            "**Evidence:** the marker capture below.\n\n"
            f"[[capture:{capture_id}]]\n"
        )
        sections = ["Summary", "Reported findings", "Not reproduced", "Already public",
                    "Documented by design", "Unresolved candidates", "Rejected findings",
                    "Method and limitations"]
        return "\n\n".join(
            f"## {name}\n\n{entry if name == 'Reported findings' else 'None.'}" for name in sections
        )

    def test_an_accepted_report_is_kept_and_passes_the_post_check(self, archived, tmp_path):
        finding_id, capture_id = self._reproduced(archived)
        citation = archived.cite_code(REPO, "src/api/files.py", 41, 41)

        result = archived.submit_report(
            REPO, self._markdown(f"Finding {finding_id}: traversal", citation["citation_id"], capture_id)
        )

        assert result["accepted"] is True, result
        assert "POC_MARKER_7f3a file contents" in archived.get_report(REPO)["rendered"]
        ok, message = report_check.run(REPO, archived, tmp_path)
        assert ok, message
        assert (tmp_path / "audit_v2_report_acme_widget.md").read_text().startswith("## Summary")

    def test_reporting_a_finding_that_was_not_reproduced_is_refused(self, archived, tmp_path):
        _, capture_id = self._reproduced(archived)
        confirmed = _contested_finding(archived, component="src/web")
        _confirm(archived, confirmed, "reachable")
        citation = archived.cite_code(REPO, "src/api/files.py", 41, 41)

        result = archived.submit_report(
            REPO, self._markdown(f"Finding {confirmed}: redirect", citation["citation_id"], capture_id)
        )

        assert result["accepted"] is False
        assert any("is not reproduced" in p for p in result["problems"])
        assert archived.get_report(REPO) is None
        ok, message = report_check.run(REPO, archived, tmp_path)
        assert not ok
        assert "No report was accepted" in message

    def test_the_post_check_fails_if_a_quoted_capture_stops_verifying(self, archived, tmp_path):
        finding_id, capture_id = self._reproduced(archived)
        citation = archived.cite_code(REPO, "src/api/files.py", 41, 41)
        archived.submit_report(
            REPO, self._markdown(f"Finding {finding_id}: traversal", citation["citation_id"], capture_id)
        )
        with closing(sqlite3.connect(CaptureStore(archived.capture_dir).path)) as conn:
            conn.execute("DROP TRIGGER capture_is_append_only_update")
            conn.execute("UPDATE capture SET stdout = 'edited' WHERE capture_id = ?", (capture_id,))
            conn.commit()

        ok, message = report_check.run(REPO, archived, tmp_path)

        assert not ok
        assert "did not verify" in message


class TestCommentsAreClaims:
    """A rejection or narrowing rests on cited code, never on what a comment says."""

    def test_a_rejection_without_code_evidence_is_refused(self, ledger):
        finding_id = _contested_finding(ledger)

        message = ledger.adjudicate_finding(REPO, finding_id, "not_exploitable", "the comment says internal only")

        assert "without code evidence" in message
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE

    def test_a_rejection_citing_only_a_comment_is_refused(self, ledger):
        _cite(ledger)
        comment = ledger.cite_code(REPO, "src/api/notes.py", 2, 3)["citation_id"]
        finding_id = _contested_finding(ledger)

        with pytest.raises(InvalidLedgerValueError, match="only comments or docstrings"):
            ledger.adjudicate_finding(
                REPO, finding_id, "not_exploitable", "documented as internal", code_citations=[comment]
            )
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE

    def test_a_rejection_citing_code_is_accepted_with_its_evidence(self, ledger):
        finding_id = _contested_finding(ledger)

        message = _reject(ledger, finding_id, "the join is normalised first")

        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_REJECTED
        assert "rests on code" in message
        (evidence,) = finding["adjudication_evidence"]
        assert evidence["permalink"].endswith("src/api/files.py#L41-L42")

    @pytest.mark.parametrize(
        "narrowing",
        [
            {"required_access": "authenticated"},
            {"required_config": "uploads.enabled=true"},
            {"default_reachable": "no"},
            {"user_interaction": "required"},
        ],
    )
    def test_a_narrowed_confirmation_needs_code_evidence(self, ledger, narrowing):
        finding_id = _contested_finding(ledger)

        message = _confirm(ledger, finding_id, "reachable for admins", **narrowing)

        assert "without code evidence" in message
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE
        _confirm(ledger, finding_id, "reachable for admins", code_citations=[_cite(ledger)], **narrowing)
        assert ledger.get_finding(finding_id)["state"] == STATE_CONFIRMED

    def test_uncertain_needs_no_code_evidence(self, ledger):
        finding_id = _contested_finding(ledger)
        ledger.adjudicate_finding(REPO, finding_id, "uncertain", "depends on deployment")
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE

    def test_a_citation_from_another_commit_is_refused(self, ledger):
        stale = _cite(ledger)
        ledger.record_upstream_context(REPO, "complete", "", [], None, [], "f" * 40)
        finding_id = _contested_finding(ledger)

        with pytest.raises(InvalidLedgerValueError, match="not pinned to the audited commit"):
            ledger.adjudicate_finding(REPO, finding_id, "not_exploitable", "x", code_citations=[stale])

    def test_a_trust_claim_is_never_documented_design(self, ledger):
        finding_id = _contested_finding(ledger)
        with pytest.raises(InvalidLedgerValueError, match="statement_id integers"):
            ledger.adjudicate_finding(
                REPO, finding_id, "not_exploitable", "internal only", documented_by_design=["tc-1"]
            )

    def test_a_statement_from_a_code_file_is_not_documented_design(self, ledger):
        survey = RepoSurveyBackend(ledger.survey_dir)
        try:
            (statement,) = survey.record_security_statements(
                REPO,
                [{"path": "src/app.py", "source": "doc_section", "heading": "", "start_line": 3,
                  "end_line": 3, "text": "# trusted callers only"}],
            )
        finally:
            survey.dispose()
        finding_id = _contested_finding(ledger)

        message = ledger.adjudicate_finding(
            REPO, finding_id, "not_exploitable", "by design",
            documented_by_design=[statement["statement_id"]],
        )

        assert "never code comments" in message
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE


class TestTrustClaims:
    """Claims are recorded by code; models settle them only by citing code."""

    @pytest.fixture
    def claim_id(self, ledger):
        survey = RepoSurveyBackend(ledger.survey_dir)
        try:
            (claim,) = survey.record_trust_claims(
                REPO,
                [{"path": "src/api/files.py", "line": 40, "kind": "already_sanitized",
                  "symbol": "download", "text": "name is already sanitized by the router"}],
            )
        finally:
            survey.dispose()
        return claim["trust_claim_id"]

    def test_a_claim_reads_back_unverified(self, ledger, claim_id):
        (claim,) = ledger.get_trust_claims(REPO, "src/api")
        assert claim["trust_claim_id"] == claim_id
        assert claim["status"] == "unverified"
        assert ledger.get_trust_claims(REPO, "src/web") == []

    def test_a_claim_can_only_be_settled_by_citing_code(self, ledger, claim_id):
        _cite(ledger)
        comment = ledger.cite_code(REPO, "src/api/notes.py", 2, 3)["citation_id"]
        with pytest.raises(InvalidLedgerValueError):
            ledger.annotate_trust_claim(REPO, claim_id, "verified", [])
        with pytest.raises(InvalidLedgerValueError, match="only comments"):
            ledger.annotate_trust_claim(REPO, claim_id, "verified", [comment])
        with pytest.raises(InvalidLedgerValueError):
            ledger.annotate_trust_claim(REPO, claim_id, "plausible", [_cite(ledger)])
        assert "No trust claim" in ledger.annotate_trust_claim(REPO, "tc-999", "verified", [_cite(ledger)])

    def test_a_contradicted_claim_shows_on_the_finding_it_sits_over(self, ledger, claim_id):
        ledger.annotate_trust_claim(
            REPO, claim_id, "contradicted", [_cite(ledger)], "the router passes the raw query value"
        )
        finding_id = _contested_finding(ledger)

        (claim,) = ledger.get_finding(finding_id)["contradicted_trust_claims"]
        assert claim["trust_claim_id"] == claim_id
        assert claim["citations"][0]["path"] == "src/api/files.py"
        assert claim["note"] == "the router passes the raw query value"


class TestReproductionTargets:
    """Per-version results are recorded, and only the audited commit promotes."""

    def _confirmed_with_release(self, ledger, status="prepared", reason=""):
        ledger.record_target_versions(REPO, "a1b2c3d", "v2.4.0", "9f8e7d6c", status, reason)
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "reachable")
        return finding_id

    def test_latest_release_result_does_not_promote(self, ledger):
        finding_id = self._confirmed_with_release(ledger)
        message = _reproduce(ledger, finding_id, target="latest_release")

        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_CONFIRMED
        assert "does not change state" in message
        release = finding["reproduction_results"]["latest_release"]
        assert release["result"] == "reproduced"
        assert release["version_ref"] == "v2.4.0"
        assert release["demonstrated_effects"] == ["reachability_only"]
        assert finding["reproduction_results"]["audited_commit"]["result"] == "not_attempted"
        # Effects at the latest release do not stand in for the audited commit.
        assert finding["demonstrated_effects"] == []

    def test_each_version_keeps_its_own_result(self, ledger):
        finding_id = self._confirmed_with_release(ledger)
        _reproduce(ledger, finding_id)
        _reproduce(
            ledger,
            finding_id,
            outcome="not_reproduced",
            target="latest_release",
            notes="the release validates the name before opening it",
        )

        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_REPRODUCED
        results = finding["reproduction_results"]
        assert results["audited_commit"]["result"] == "reproduced"
        # The ref comes from the recorded versions, not from the caller.
        assert results["audited_commit"]["version_ref"] == "a1b2c3d"
        assert results["latest_release"]["result"] == "not_reproduced"
        assert results["latest_release"]["notes"].startswith("the release validates")
        refs = [(a["target"], a["version_ref"]) for a in finding["reproduction_attempts"]]
        assert refs == [("audited_commit", "a1b2c3d"), ("latest_release", "v2.4.0")]

    def test_a_later_failure_does_not_undo_a_reproduction_at_a_version(self, ledger):
        finding_id = self._confirmed_with_release(ledger)
        _reproduce(ledger, finding_id)
        _reproduce(ledger, finding_id, outcome="inconclusive", notes="port already in use")

        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_REPRODUCED
        assert finding["reproduction_results"]["audited_commit"]["result"] == "reproduced"

    def test_latest_release_needs_a_prepared_release_tree(self, ledger):
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "reachable")

        message = _reproduce(ledger, finding_id, target="latest_release")

        assert "No latest release tree was prepared" in message
        assert ledger.get_finding(finding_id)["reproduction_attempts"] == []

    def test_not_attempted_needs_a_reason(self, ledger):
        finding_id = self._confirmed_with_release(ledger)
        with pytest.raises(InvalidLedgerValueError):
            _reproduce(ledger, finding_id, outcome="not_attempted", target="latest_release")
        _reproduce(
            ledger,
            finding_id,
            outcome="not_attempted",
            target="latest_release",
            notes="the affected module was removed before the release",
        )
        release = ledger.get_finding(finding_id)["reproduction_results"]["latest_release"]
        assert release["result"] == "not_attempted"
        assert release["notes"] == "the affected module was removed before the release"

    def test_invalid_target_is_rejected(self, ledger):
        finding_id = self._confirmed_with_release(ledger)
        with pytest.raises(InvalidLedgerValueError):
            _reproduce(ledger, finding_id, target="main_branch")

    @pytest.mark.parametrize(
        ("status", "reason", "expected"),
        [
            ("no_release", "", "no published release"),
            ("unavailable", "HTTP 503", "could not be prepared: HTTP 503"),
            ("prepared", "", "no reproduction attempt recorded against v2.4.0"),
        ],
    )
    def test_an_unattempted_release_says_why(self, ledger, status, reason, expected):
        finding_id = self._confirmed_with_release(ledger, status, reason)
        release = ledger.get_finding(finding_id)["reproduction_results"]["latest_release"]
        assert release["result"] == "not_attempted"
        assert expected in release["notes"]

    def test_a_release_at_the_audited_commit_carries_the_audited_result(self, ledger):
        finding_id = self._confirmed_with_release(ledger, "same_as_audited")
        _reproduce(ledger, finding_id)

        release = ledger.get_finding(finding_id)["reproduction_results"]["latest_release"]
        assert release["result"] == "reproduced"
        assert release["version_ref"] == "v2.4.0"
        assert "is the audited commit" in release["notes"]

    def test_versions_are_cleared_with_the_repo(self, ledger):
        self._confirmed_with_release(ledger)
        ledger.clear_findings_for_repo(REPO)
        assert ledger.get_target_versions(REPO) is None

    def test_invalid_release_status_is_rejected(self, ledger):
        with pytest.raises(InvalidLedgerValueError):
            ledger.record_target_versions(REPO, "a1b2c3d", "v1", "f00d", "probably", "")


# A published advisory as the survey's upstream step records it.
ADVISORY = {
    "advisory_id": "GHSA-aaaa-aaaa-0001",
    "cve_id": "CVE-2026-0001",
    "sources": ["repository"],
    "url": "https://github.com/advisories/GHSA-aaaa-aaaa-0001",
    "summary": "Path traversal in file download",
    "description": "The download handler in api/files.py joins the name unchecked.",
    "cwes": ["CWE-22"],
    "packages": [{"ecosystem": "pip", "name": "acme-widget"}],
    "vulnerable_functions": [],
    "published_at": "2026-01-02T00:00:00Z",
}


class TestUpstreamContext:
    def test_a_new_record_replaces_the_old_and_clearing_removes_it(self, ledger):
        ledger.record_upstream_context(REPO, "complete", "", [], {"tag": "v2.4.0"}, [ADVISORY])
        ledger.record_upstream_context(REPO, "partial", "global advisories: HTTP 500", [], None, [])

        context = ledger.get_upstream_context(REPO)
        assert context["status"] == "partial"
        assert context["reason"] == "global advisories: HTTP 500"
        assert context["advisories"] == []
        assert context["latest_release"]["tag"] == ""

        ledger.clear_findings_for_repo(REPO)
        assert ledger.get_upstream_context(REPO) is None

    def test_invalid_status_is_rejected(self, ledger):
        with pytest.raises(InvalidLedgerValueError):
            ledger.record_upstream_context(REPO, "mostly", "", [], None, [])


class TestAlreadyPublic:
    """Only the ledger marks a finding already public, from recorded advisories."""

    def _confirmed(self, ledger, cwe=("CWE-22",), **finding):
        finding_id = _contested_finding(ledger, **finding)
        _confirm(ledger, finding_id, "reachable", cwe=list(cwe))
        return finding_id

    def test_a_shared_cwe_and_a_named_path_mark_a_confirmed_finding(self, ledger):
        ledger.record_upstream_context(REPO, "complete", "", [], None, [ADVISORY])
        finding_id = self._confirmed(ledger)

        (entry,) = ledger.get_finding(finding_id)["already_public"]
        assert entry["advisory_id"] == "GHSA-aaaa-aaaa-0001"
        assert entry["url"] == ADVISORY["url"]
        assert entry["basis"] == "cwe_and_location"
        assert "api/files.py" in entry["matched_on"]

    def test_advisories_recorded_later_are_matched_against_existing_findings(self, ledger):
        finding_id = self._confirmed(ledger)
        assert ledger.get_finding(finding_id)["already_public"] == []

        ledger.record_upstream_context(REPO, "complete", "", [], None, [ADVISORY])

        assert len(ledger.get_finding(finding_id)["already_public"]) == 1

    @pytest.mark.parametrize(
        ("cwe", "advisory"),
        [
            pytest.param(("CWE-79",), ADVISORY, id="different-cwe"),
            pytest.param(
                ("CWE-22",),
                {**ADVISORY, "description": "A path traversal in the download handler."},
                id="same-cwe-but-no-path-or-function",
            ),
            pytest.param(
                ("CWE-22",),
                {**ADVISORY, "description": "Fixed in files.py."},
                id="bare-file-name-is-not-enough",
            ),
        ],
    )
    def test_a_weak_resemblance_is_not_a_match(self, ledger, cwe, advisory):
        ledger.record_upstream_context(REPO, "complete", "", [], None, [advisory])
        finding_id = self._confirmed(ledger, cwe=cwe)
        assert ledger.get_finding(finding_id)["already_public"] == []

    @pytest.mark.parametrize(("sink", "matches"), [("open_download(name)", True), ("open()", False)])
    def test_a_vulnerable_function_named_by_the_finding_is_a_match(self, ledger, sink, matches):
        advisory = {
            **ADVISORY,
            "description": "Traversal in the download handler.",
            "vulnerable_functions": ["acme_widget.files.open_download"],
        }
        ledger.record_upstream_context(REPO, "complete", "", [], None, [advisory])
        finding_id = _add_finding(ledger)
        with Session(ledger.engine) as session:
            session.get(Finding, finding_id).sink = sink
            session.commit()
        _confirm(ledger, _contest(ledger, finding_id), "reachable", cwe=["CWE-22"])

        public = ledger.get_finding(finding_id)["already_public"]
        assert bool(public) is matches
        if matches:
            assert "open_download" in public[0]["matched_on"]

    @pytest.mark.parametrize("ref", ["ghsa-aaaa-aaaa-0001", "CVE-2026-0001"])
    def test_the_adjudicator_can_link_a_recorded_advisory(self, ledger, ref):
        unrelated = {**ADVISORY, "description": "Traversal in the download handler."}
        ledger.record_upstream_context(REPO, "complete", "", [], None, [unrelated])
        finding_id = _contested_finding(ledger)

        message = _confirm(ledger, finding_id, "reachable", matches_advisory=[ref])

        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_CONFIRMED
        assert "already public: GHSA-aaaa-aaaa-0001" in message
        (entry,) = finding["already_public"]
        assert entry["basis"] == "adjudicator"
        assert entry["cve_id"] == "CVE-2026-0001"

    @pytest.mark.parametrize("recorded", [[ADVISORY], None])
    def test_an_unlisted_advisory_refuses_the_adjudication(self, ledger, recorded):
        if recorded is not None:
            ledger.record_upstream_context(REPO, "complete", "", [], None, recorded)
        finding_id = _contested_finding(ledger)

        message = _confirm(ledger, finding_id, "reachable", matches_advisory=["GHSA-zzzz-zzzz-9999"])

        finding = ledger.get_finding(finding_id)
        assert "not among the upstream advisories" in message
        assert finding["state"] == STATE_CANDIDATE
        assert finding["already_public"] == []
        assert [v["role"] for v in finding["verdicts"]] == ["prosecution", "defense"]


class TestDocumentedByDesign:
    """A by-design decision cites a statement code read from the project's files."""

    @pytest.fixture
    def statements(self, ledger):
        survey = RepoSurveyBackend(ledger.survey_dir)
        try:
            stored = survey.record_security_statements(
                REPO,
                [
                    {
                        "path": "SECURITY.md",
                        "source": "security_policy",
                        "heading": "Threat model",
                        "start_line": 7,
                        "end_line": 9,
                        "text": "## Threat model\n\nTemplates are trusted input.",
                    }
                ],
            )
            survey.record_security_statements(
                "acme/other",
                [
                    {
                        "path": "SECURITY.md",
                        "source": "security_policy",
                        "heading": "Scope",
                        "start_line": 1,
                        "end_line": 2,
                        "text": "# Scope\nAnother project.",
                    }
                ],
            )
            other = survey.get_security_statements("acme/other")
            yield stored[0]["statement_id"], other[0]["statement_id"]
        finally:
            survey.dispose()

    def test_a_rejection_records_the_quoted_statement(self, ledger, statements):
        statement_id, _ = statements
        finding_id = _contested_finding(ledger)

        message = ledger.adjudicate_finding(
            REPO, finding_id, "not_exploitable", "documented as trusted input",
            documented_by_design=[statement_id],
        )

        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_REJECTED
        assert "documented by design" in message
        assert finding["documented_by_design"] == [
            {
                "statement_id": statement_id,
                "path": "SECURITY.md",
                "heading": "Threat model",
                "start_line": 7,
                "end_line": 9,
                "excerpt": "## Threat model\n\nTemplates are trusted input.",
            }
        ]
        assert ledger.get_security_statements(REPO)[0]["statement_id"] == statement_id

    def test_a_confirmation_can_be_narrowed_by_a_statement(self, ledger, statements):
        statement_id, _ = statements
        finding_id = _contested_finding(ledger)
        _confirm(ledger, finding_id, "only with untrusted templates", documented_by_design=[statement_id])
        finding = ledger.get_finding(finding_id)
        assert finding["state"] == STATE_CONFIRMED
        assert finding["documented_by_design"][0]["statement_id"] == statement_id

    @pytest.mark.parametrize("which", ["unknown", "other-repo"])
    def test_a_statement_not_recorded_for_the_repo_refuses_the_adjudication(
        self, ledger, statements, which
    ):
        ref = 9999 if which == "unknown" else statements[1]
        finding_id = _contested_finding(ledger)

        message = ledger.adjudicate_finding(
            REPO, finding_id, "not_exploitable", "by design", documented_by_design=[ref]
        )

        finding = ledger.get_finding(finding_id)
        assert "is not recorded for" in message
        assert finding["state"] == STATE_CANDIDATE
        assert finding["documented_by_design"] == []

    def test_an_uncertain_verdict_cannot_rest_on_documentation(self, ledger, statements):
        finding_id = _contested_finding(ledger)
        message = ledger.adjudicate_finding(
            REPO, finding_id, "uncertain", "maybe", documented_by_design=[statements[0]]
        )
        assert "was not adjudicated" in message
        assert ledger.get_finding(finding_id)["documented_by_design"] == []

    def test_a_non_numeric_reference_is_rejected(self, ledger):
        finding_id = _contested_finding(ledger)
        with pytest.raises(InvalidLedgerValueError):
            ledger.adjudicate_finding(
                REPO, finding_id, "not_exploitable", "x", documented_by_design=["SECURITY.md"]
            )


class TestAttribution:
    def test_attribution_records_the_proposing_model(self, ledger):
        finding_id = _add_finding(ledger, proposed_by="")

        ledger.attribute_finding(REPO, finding_id, "claude-sonnet-5")

        assert ledger.get_finding(finding_id)["proposed_by"] == "claude-sonnet-5"

    def test_attribution_unions_rather_than_overwrites(self, ledger):
        finding_id = _add_finding(ledger, proposed_by="")

        ledger.attribute_finding(REPO, finding_id, "claude-sonnet-5")
        ledger.attribute_finding(REPO, finding_id, "gemini-3.6-flash")

        assert ledger.get_finding(finding_id)["proposed_by"] == (
            "claude-sonnet-5, gemini-3.6-flash"
        )

    def test_attribution_is_idempotent(self, ledger):
        finding_id = _add_finding(ledger, proposed_by="")

        ledger.attribute_finding(REPO, finding_id, "claude-sonnet-5")
        ledger.attribute_finding(REPO, finding_id, "claude-sonnet-5")

        assert ledger.get_finding(finding_id)["proposed_by"] == "claude-sonnet-5"

    def test_attribution_rejects_an_empty_label(self, ledger):
        finding_id = _add_finding(ledger, proposed_by="")

        result = ledger.attribute_finding(REPO, finding_id, "  ")

        assert "non-empty model label" in result
        assert ledger.get_finding(finding_id)["proposed_by"] == ""

    def test_attribution_refuses_to_cross_repositories(self, ledger):
        foreign = _add_finding(ledger, repo="acme/other", proposed_by="")

        result = ledger.attribute_finding(REPO, foreign, "claude-sonnet-5")

        assert "refusing to attribute across repositories" in result
        assert ledger.get_finding(foreign)["proposed_by"] == ""

    def test_attribution_reports_an_unknown_finding(self, ledger):
        assert "No finding with id 999" in ledger.attribute_finding(REPO, 999, "m")


class TestBatchAttribution:
    def test_a_whole_run_is_recorded_in_one_call(self, ledger):
        a = _add_finding(ledger, proposed_by="")
        b = _add_finding(ledger, proposed_by="")
        c = _add_finding(ledger, proposed_by="")

        result = ledger.attribute_findings(
            REPO,
            [
                {"proposed_by": "hunt_gpt", "finding_ids": [a, b]},
                {"proposed_by": "hunt_claude", "finding_ids": [b, c]},
            ],
        )

        assert "Recorded 4 attribution pair(s)" in result
        assert ledger.get_finding(a)["proposed_by"] == "hunt_gpt"
        assert ledger.get_finding(b)["proposed_by"] == "hunt_gpt, hunt_claude"
        assert ledger.get_finding(c)["proposed_by"] == "hunt_claude"

    def test_a_branch_that_filed_nothing_is_harmless(self, ledger):
        finding_id = _add_finding(ledger, proposed_by="")

        result = ledger.attribute_findings(
            REPO,
            [
                {"proposed_by": "hunt_gpt", "finding_ids": [finding_id]},
                {"proposed_by": "hunt_gemini", "finding_ids": []},
            ],
        )

        assert "Recorded 1 attribution pair(s)" in result
        assert "Problems" not in result

    def test_one_bad_id_does_not_discard_the_rest(self, ledger):
        finding_id = _add_finding(ledger, proposed_by="")

        result = ledger.attribute_findings(
            REPO,
            [{"proposed_by": "hunt_gpt", "finding_ids": [finding_id, 999]}],
        )

        assert "Recorded 1 attribution pair(s)" in result
        assert "No finding with id 999" in result
        assert ledger.get_finding(finding_id)["proposed_by"] == "hunt_gpt"

    def test_an_entry_without_a_label_is_reported(self, ledger):
        finding_id = _add_finding(ledger, proposed_by="")

        result = ledger.attribute_findings(
            REPO, [{"proposed_by": "  ", "finding_ids": [finding_id]}]
        )

        assert "Recorded 0 attribution pair(s)" in result
        assert "missing proposed_by" in result
        assert ledger.get_finding(finding_id)["proposed_by"] == ""

    def test_a_non_list_payload_is_rejected(self, ledger):
        assert "must be a list" in ledger.attribute_findings(REPO, {"a": 1})


class TestDeduplication:
    def test_merge_folds_duplicate_and_keeps_canonical(self, ledger):
        canonical = _add_finding(ledger, proposed_by="hunt_gpt")
        duplicate = _add_finding(ledger, proposed_by="hunt_claude")

        ledger.merge_duplicate_finding(REPO, duplicate, canonical)

        folded = ledger.get_finding(duplicate)
        kept = ledger.get_finding(canonical)
        assert folded["state"] == STATE_DUPLICATE
        assert folded["duplicate_of"] == canonical
        assert kept["state"] == STATE_CANDIDATE

    def test_merge_accumulates_model_provenance(self, ledger):
        canonical = _add_finding(ledger, proposed_by="hunt_gpt")
        second = _add_finding(ledger, proposed_by="hunt_claude")
        third = _add_finding(ledger, proposed_by="hunt_gemini")

        ledger.merge_duplicate_finding(REPO, second, canonical)
        ledger.merge_duplicate_finding(REPO, third, canonical)

        assert ledger.get_finding(canonical)["proposed_by"] == (
            "hunt_gpt, hunt_claude, hunt_gemini"
        )

    def test_merge_does_not_repeat_a_label(self, ledger):
        canonical = _add_finding(ledger, proposed_by="hunt_gpt")
        duplicate = _add_finding(ledger, proposed_by="hunt_gpt")

        ledger.merge_duplicate_finding(REPO, duplicate, canonical)

        assert ledger.get_finding(canonical)["proposed_by"] == "hunt_gpt"

    def test_merge_refuses_to_cross_repositories(self, ledger):
        canonical = _add_finding(ledger)
        foreign = _add_finding(ledger, repo="acme/other")

        result = ledger.merge_duplicate_finding(REPO, foreign, canonical)

        assert "refusing to merge across repositories" in result
        assert ledger.get_finding(foreign)["state"] == STATE_CANDIDATE

    def test_duplicates_are_excluded_from_candidate_queries(self, ledger):
        canonical = _add_finding(ledger)
        duplicate = _add_finding(ledger)
        ledger.merge_duplicate_finding(REPO, duplicate, canonical)

        candidates = ledger.get_findings(REPO, state=STATE_CANDIDATE)

        assert [f["finding_id"] for f in candidates] == [canonical]

    def test_a_finding_cannot_be_its_own_duplicate(self, ledger):
        finding_id = _add_finding(ledger)
        message = ledger.merge_duplicate_finding(REPO, finding_id, finding_id)
        assert "itself" in message
        assert ledger.get_finding(finding_id)["state"] == STATE_CANDIDATE

    def test_adjudicated_findings_cannot_be_merged_away(self, ledger):
        canonical = _add_finding(ledger)
        confirmed = _contested_finding(ledger)
        _confirm(ledger, confirmed, "reachable")

        message = ledger.merge_duplicate_finding(REPO, confirmed, canonical)

        assert "only candidates" in message
        assert ledger.get_finding(confirmed)["state"] == STATE_CONFIRMED

    def test_cannot_merge_into_a_duplicate(self, ledger):
        canonical = _add_finding(ledger)
        duplicate = _add_finding(ledger)
        third = _add_finding(ledger)
        ledger.merge_duplicate_finding(REPO, duplicate, canonical)

        message = ledger.merge_duplicate_finding(REPO, third, duplicate)

        assert "merge into that one instead" in message
        assert ledger.get_finding(third)["state"] == STATE_CANDIDATE

    def test_merge_reports_unknown_findings(self, ledger):
        finding_id = _add_finding(ledger)
        assert "No finding" in ledger.merge_duplicate_finding(REPO, 9999, finding_id)
        assert "No finding" in ledger.merge_duplicate_finding(REPO, finding_id, 9999)


class TestLedgerMaintenance:
    def test_summary_counts_by_state(self, ledger):
        confirmed = _contested_finding(ledger)
        _add_finding(ledger, component="src/web")
        _confirm(ledger, confirmed, "reachable")

        summary = ledger.get_ledger_summary(REPO)

        assert summary["total"] == 2
        assert summary["by_state"][STATE_CONFIRMED] == 1
        assert summary["by_state"][STATE_CANDIDATE] == 1

    def test_clear_removes_findings_and_evidence(self, ledger):
        finding_id = _add_finding(ledger)
        ledger.store_contest_verdict(REPO, finding_id, "prosecution", "m", "exploitable", "")
        ledger.clear_findings_for_repo(REPO)

        assert ledger.get_findings(REPO) == []
        assert ledger.get_finding(finding_id) is None

    def test_unknown_finding_reads_return_none(self, ledger):
        assert ledger.get_finding(9999) is None

    def test_writes_against_unknown_finding_are_reported(self, ledger):
        assert "No finding" in ledger.adjudicate_finding(REPO, 9999, "exploitable", "")
        assert "No finding" in _reproduce(ledger, 9999)


class TestDurability:
    def test_missing_state_dir_is_created_not_silently_in_memory(self, tmp_path):
        """A missing directory must not degrade the ledger to an in-memory DB.

        That fallback would let a whole audit run, promote findings, and then
        lose every one of them at exit.
        """
        state_dir = tmp_path / "does" / "not" / "exist"
        ledger = FindingLedgerBackend(str(state_dir))

        _add_finding(ledger)

        assert (state_dir / "finding_ledger.db").is_file()

    def test_findings_survive_a_new_backend_over_the_same_dir(self, tmp_path):
        state_dir = tmp_path / "ledger"
        finding_id = _add_finding(FindingLedgerBackend(str(state_dir)))

        reopened = FindingLedgerBackend(str(state_dir))

        assert reopened.get_finding(finding_id)["title"] == "Path traversal in file download"

    def test_a_ledger_from_before_per_version_reproduction_is_migrated(self, tmp_path):
        """Opening an older ledger adds the new columns instead of failing on them."""
        state_dir = tmp_path / "ledger"
        state_dir.mkdir()
        engine = create_engine(f"sqlite:///{state_dir / 'finding_ledger.db'}")
        Base.metadata.create_all(engine, tables=[Finding.__table__, ContestVerdict.__table__])
        with engine.begin() as conn:
            for column in ("already_public", "documented_by_design", "user_interaction", "adjudication_citations"):
                conn.execute(text(f"ALTER TABLE finding DROP COLUMN {column}"))
            conn.execute(
                text(
                    "CREATE TABLE reproduction_attempt (id INTEGER NOT NULL PRIMARY KEY, "
                    "finding_id INTEGER REFERENCES finding (id) ON DELETE CASCADE, "
                    "repo VARCHAR NOT NULL, model VARCHAR NOT NULL, harness TEXT NOT NULL, "
                    "outcome VARCHAR NOT NULL, observed TEXT NOT NULL, "
                    "created_at DATETIME NOT NULL)"
                )
            )
        engine.dispose()
        old = FindingLedgerBackend.__new__(FindingLedgerBackend)
        old.engine = create_engine(f"sqlite:///{state_dir / 'finding_ledger.db'}")
        with old.engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO finding (repo, component, title, vuln_class, language, source, "
                    "sink, flow, locations, hypothesis, proposed_by, state, required_access, "
                    "required_config, default_reachable, cwe, disposition_reason, created_at) "
                    "VALUES (:r, 'src/api', 't', 'path traversal', 'python', '', '', '', '[]', "
                    "'', '', 'candidate', '', '', '', '[]', '', '2026-01-01')"
                ),
                {"r": REPO},
            )
            finding_id = conn.execute(text("SELECT max(id) FROM finding")).scalar()
        with old.engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO reproduction_attempt (finding_id, repo, model, harness, "
                    "outcome, observed, created_at) VALUES "
                    "(:f, :r, 'm', 'curl ...', 'reproduced', 'marker seen', '2026-01-01')"
                ),
                {"f": finding_id, "r": REPO},
            )
        old.engine.dispose()

        ledger = FindingLedgerBackend(str(state_dir))
        try:
            finding = ledger.get_finding(finding_id)
            assert finding["already_public"] == []
            assert finding["documented_by_design"] == []
            # Never recorded before the condition existed, which is what unknown means.
            assert finding["user_interaction"] == "unknown"
            attempt = finding["reproduction_attempts"][0]
            # Typed-in output from before code capture stays readable, marked as such.
            assert attempt["code_captured"] is False
            assert attempt["observed"] == "marker seen"
            assert finding["reproduction_results"]["audited_commit"]["code_captured"] is False
            assert attempt["target"] == "audited_commit"
            assert attempt["notes"] == ""
            assert attempt["demonstrated_effects"] == []
            assert finding["reproduction_results"]["audited_commit"]["result"] == "reproduced"
            _reproduce(ledger, finding_id, outcome="inconclusive", notes="rerun")
            assert len(ledger.get_finding(finding_id)["reproduction_attempts"]) == 2
        finally:
            ledger.dispose()

    def test_concurrent_backends_over_one_dir_all_start(self, tmp_path):
        """Every branch of a fanned-out task opens the ledger at the same time.

        `create_all` checks for a table and then creates it, so two backends
        racing on an empty database both decide to create and the loser used to
        die with "table finding already exists". That killed its MCP server, so
        the branch ran on with no ledger and filed nothing.
        """
        state_dir = str(tmp_path / "ledger")

        with ThreadPoolExecutor(max_workers=8) as pool:
            backends = list(pool.map(lambda _: FindingLedgerBackend(state_dir), range(8)))

        finding_id = _add_finding(backends[0])
        assert all(b.get_finding(finding_id) is not None for b in backends)


class TestServerWiring:
    def test_toolbox_yaml_valid(self):
        result = AvailableTools().get_toolbox("seclab_taskflows.toolboxes.audit_v2_finding_ledger")
        assert result is not None
        assert isinstance(result, ToolboxDocument)

    @pytest.mark.asyncio
    async def test_all_ledger_tools_are_exposed(self):
        names = {tool.name for tool in await mcp.list_tools()}
        assert names == {
            "store_finding",
            "attribute_findings",
            "get_findings",
            "get_finding",
            "find_similar_findings",
            "store_contest_verdict",
            "adjudicate_finding",
            "merge_duplicate_finding",
            "store_reproduction_attempt",
            "get_capture",
            "get_dependency_status",
            "cite_code",
            "get_citations",
            "submit_report",
            "record_cluster",
            "get_clusters",
            "get_upstream_context",
            "get_security_statements",
            "get_trust_claims",
            "annotate_trust_claim",
            "get_ledger_summary",
            "clear_findings_for_repo",
        }

    @pytest.mark.asyncio
    async def test_no_write_tool_lets_a_model_set_state_or_version(self):
        """State and version refs are derived by the ledger; no tool takes them as input."""
        for tool in await mcp.list_tools():
            params = set((tool.parameters or {}).get("properties", {}))
            if tool.name != "get_findings":
                assert "state" not in params, tool.name
            assert "version_ref" not in params, tool.name


class TestRepoNormalization:
    def test_repo_is_normalized_across_writes_and_reads(self, ledger):
        finding_id = _add_finding(ledger, repo="Acme/Widget")
        assert len(ledger.get_findings("acme/widget")) == 1
        assert len(ledger.get_findings("  ACME/WIDGET ")) == 1
        assert ledger.get_finding(finding_id)["repo"] == "acme/widget"

    def test_guard_matches_the_same_repo_in_a_different_casing(self, ledger):
        finding_id = _contested_finding(ledger, repo="acme/widget")
        result = _confirm(ledger, finding_id, "x", repo="ACME/Widget")
        assert "adjudicated" in result
        assert ledger.get_finding(finding_id)["state"] == STATE_CONFIRMED
