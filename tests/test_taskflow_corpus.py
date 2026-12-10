# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Corpus gate for the taskflows shipped by this package.

Mirrors the agent's own example gate: every bundled grammar document must
validate against its model, and every bundled taskflow must lint clean. On top
of that, the audit_v2 prompts are actually *rendered*, because `--lint` only
checks Jinja syntax and will not notice a `{% include %}` pointing at a prompt
file that does not exist.
"""

from __future__ import annotations

import glob
import importlib.util
import re
import tempfile
from pathlib import Path

import pytest
import yaml

from seclab_taskflow_agent.available_tools import AvailableTools
from seclab_taskflow_agent.linting import lint_taskflow
from seclab_taskflow_agent.models import DOCUMENT_MODELS
from seclab_taskflow_agent.template_utils import evaluate_expression, render_template

from seclab_taskflows.mcp_servers.audit_v2.finding_ledger import FindingLedgerBackend
from seclab_taskflows.mcp_servers.audit_v2.repo_survey_models import (
    Component,
    component_to_dict,
)

_ROOT = "src/seclab_taskflows"

# A representative component and finding, shaped like the `outputs` contracts
# the audit_v2 stages declare. Rendering against these proves the prompts only
# reference fields the pipeline actually produces.
#
# The component is built from the survey's own projection rather than written
# out by hand, so a renamed column cannot leave this fixture agreeing with a
# prompt that no longer matches the server.
_COMPONENT = {
    **component_to_dict(
        Component(
            id=1,
            repo="acme/widget",
            location="src/api",
            kind="service",
            language="go",
            runtime="",
            is_app=True,
            is_library=False,
            notes="handles uploads",
        )
    )
}
_FINDING = {
    "finding_id": 1,
    "repo": "acme/widget",
    "component": "src/api",
    "title": "Path traversal in file download",
    "vuln_class": "CWE-22",
    "state": "confirmed",
    "required_access": "unauthenticated",
    "default_reachable": "no",
    "user_interaction": "required",
    "proposed_by": "hunt_gpt",
    "sink": "open()",
    "cwe": ["CWE-22"],
    "cluster_id": 1,
    "cluster_role": "representative",
    "reproduce_separately": True,
    "demonstrated_effects": ["reachability_only"],
    "already_public": [
        {
            "advisory_id": "GHSA-aaaa-aaaa-0001",
            "cve_id": "CVE-2026-0001",
            "url": "https://github.com/advisories/GHSA-aaaa-aaaa-0001",
            "basis": "adjudicator",
            "matched_on": "linked by the adjudicator",
        }
    ],
    "documented_by_design": [
        {
            "statement_id": 3,
            "path": "SECURITY.md",
            "heading": "Threat model",
            "start_line": 7,
            "end_line": 9,
            "excerpt": "Templates are trusted input.",
        }
    ],
    "reproduction_results": {
        "audited_commit": {
            "result": "reproduced",
            "version_ref": "a1b2c3d",
            "demonstrated_effects": ["reachability_only"],
            "attempt_ids": [1],
            "notes": "",
            "code_captured": True,
        },
        "latest_release": {
            "result": "not_reproduced",
            "version_ref": "v2.4.0",
            "demonstrated_effects": [],
            "attempt_ids": [2],
            "notes": "the release normalises the name first",
            "code_captured": True,
        },
    },
}
_OUTPUTS = {
    "components": [_COMPONENT],
    "candidates": [_FINDING],
    "raw_candidates": [_FINDING],
    "confirmed": [_FINDING],
    "upheld": [_FINDING],
    "reproduced": [_FINDING],
    "findings": [_FINDING],
    "versions": {
        "audited_commit": "a1b2c3d",
        "latest_release_tag": "v2.4.0",
        "latest_release_status": "prepared",
        "reason": "",
    },
    "draft": "# draft report",
    # A multi-model task aggregates one record per branch, shaped
    # {model, item, result}. Attribution reads the model label from here rather
    # than trusting a hunter to name itself, so the shape is load-bearing.
    "filings": [
        {"model": "hunt_claude", "item": 0, "result": {"component": "src/api", "filed": [1]}},
        {"model": "hunt_gemini", "item": 0, "result": {"component": "src/api", "filed": []}},
        # A branch that failed contributes a record with no result at all.
        {"model": "hunt_gpt", "item": 0, "result": None},
    ],
}

# Pre-existing corpus debt, unrelated to audit_v2: these prompts embed literal
# GitHub Actions `${{ ... }}` expressions, which Jinja tries to evaluate. They
# need `{% raw %}` fencing before they can lint or render.
_KNOWN_LINT_ERRORS = {
    "seclab_taskflows.taskflows.alert_triage_examples.triage_taskflows.triage_actions_code_injection",
}


def _dotted(path: str) -> str:
    # glob yields OS-native separators, so normalise backslashes to forward
    # slashes before deriving the dotted module path; otherwise every dotted
    # path on Windows keeps backslashes, which silently drops audit_v2 out of
    # `.audit_v2.` membership checks and breaks the known-lint-error xfail set.
    normalized = path.replace("\\", "/")
    return normalized.removeprefix("src/")[: -len(".yaml")].replace("/", ".")


def _grammar_files() -> list[str]:
    kept: list[str] = []
    for f in sorted(glob.glob(f"{_ROOT}/**/*.yaml", recursive=True)):
        data = yaml.safe_load(Path(f).read_text())
        if isinstance(data, dict) and "seclab-taskflow-agent" in data:
            kept.append(f)
    return kept


def _taskflow_dotted_paths() -> list[str]:
    paths: list[str] = []
    for f in sorted(glob.glob(f"{_ROOT}/taskflows/**/*.yaml", recursive=True)):
        data = yaml.safe_load(Path(f).read_text())
        filetype = (data.get("seclab-taskflow-agent") or {}).get("filetype")
        if filetype == "taskflow":
            paths.append(_dotted(f))
    return paths


def _lint_params() -> list[object]:
    params: list[object] = []
    for dotted in _taskflow_dotted_paths():
        if dotted in _KNOWN_LINT_ERRORS:
            params.append(
                pytest.param(
                    dotted,
                    marks=pytest.mark.xfail(
                        strict=True,
                        reason="pre-existing: literal GitHub Actions ${{ }} in prompts",
                    ),
                )
            )
        else:
            params.append(dotted)
    return params


def _audit_v2_dotted_paths() -> list[str]:
    return [p for p in _taskflow_dotted_paths() if ".audit_v2." in p]


@pytest.mark.parametrize("path", _grammar_files())
def test_bundled_document_validates(path: str) -> None:
    """Every shipped grammar document parses and validates against its model."""
    data = yaml.safe_load(Path(path).read_text())
    assert isinstance(data, dict), f"{path}: not a mapping"
    filetype = (data.get("seclab-taskflow-agent") or {}).get("filetype")
    model = DOCUMENT_MODELS.get(filetype)
    assert model is not None, f"{path}: unknown filetype {filetype!r}"
    model.model_validate(data)


@pytest.mark.parametrize("dotted", _lint_params())
def test_bundled_taskflow_lints_without_errors(dotted: str) -> None:
    """Every bundled taskflow lints clean (warnings allowed, no errors)."""
    issues = lint_taskflow(AvailableTools(), dotted)
    errors = [i for i in issues if i.severity == "error"]
    assert not errors, f"{dotted} has lint errors:\n" + "\n".join(
        f"  {i.code}: {i.message} [{i.location}]" for i in errors
    )


@pytest.mark.parametrize("dotted", _audit_v2_dotted_paths())
def test_audit_v2_prompts_render(dotted: str) -> None:
    """Every audit_v2 prompt renders, so `{% include %}` targets really exist."""
    tools = AvailableTools()
    taskflow = tools.get_taskflow(dotted)
    for index, step in enumerate(taskflow.taskflow):
        task = step.task
        if not task.user_prompt:
            continue
        where = f"{dotted}[{index}] {task.name or '(unnamed)'}"
        # `result` is whatever the branch is fanned out over; fall back to a
        # finding for plain (non-repeat) tasks.
        result = _FINDING
        if task.over:
            candidates = list(
                evaluate_expression(
                    task.over, tools, globals_dict={}, inputs_dict={}, outputs_dict=_OUTPUTS
                )
            )
            if candidates:
                result = candidates[0]
        rendered = render_template(
            template_str=task.user_prompt,
            available_tools=tools,
            globals_dict={"repo": "acme/widget"},
            inputs_dict={},
            result_value=result,
            outputs_dict=_OUTPUTS,
        )
        assert "{%" not in rendered, f"{where}: prompt still contains an unrendered Jinja block"
        assert "{{" not in rendered, f"{where}: prompt still contains an unrendered Jinja variable"
        assert rendered.strip(), f"{where}: prompt rendered empty"


@pytest.mark.parametrize("dotted", _audit_v2_dotted_paths())
def test_audit_v2_over_expressions_resolve(dotted: str) -> None:
    """Every `over` expression selects a real list from the declared outputs."""
    tools = AvailableTools()
    taskflow = tools.get_taskflow(dotted)
    for index, step in enumerate(taskflow.taskflow):
        task = step.task
        if not task.over:
            continue
        where = f"{dotted}[{index}] {task.name or '(unnamed)'}"
        value = evaluate_expression(
            task.over, tools, globals_dict={}, inputs_dict={}, outputs_dict=_OUTPUTS
        )
        assert isinstance(value, list), f"{where}: `over` did not yield a list"


def test_audit_v2_over_targets_are_produced_by_an_earlier_task() -> None:
    """An `over` referencing `outputs.<id>` must follow the task that sets it."""
    tools = AvailableTools()
    for dotted in _audit_v2_dotted_paths():
        taskflow = tools.get_taskflow(dotted)
        produced: set[str] = set()
        for index, step in enumerate(taskflow.taskflow):
            task = step.task
            if task.over and task.over.startswith("outputs."):
                # The expression may filter the output, e.g. `outputs.x | selectattr(...)`.
                name = re.match(r"outputs\.(\w+)", task.over).group(1)
                assert name in produced, (
                    f"{dotted}[{index}] iterates outputs.{name}, "
                    f"which no earlier task publishes (published so far: {sorted(produced)})"
                )
            if task.id:
                produced.add(task.id)


def _declared_output_properties(tools: AvailableTools, dotted: str, task_id: str) -> set[str]:
    taskflow = tools.get_taskflow(dotted)
    for step in taskflow.taskflow:
        if step.task.id == task_id:
            schema = step.task.outputs or {}
            return set((schema.get("items") or schema).get("properties", {}))
    msg = f"{dotted} has no task with id {task_id!r}"
    raise AssertionError(msg)


def test_component_outputs_match_what_the_survey_returns() -> None:
    """The declared component schema must match `component_to_dict`, not resemble it.

    A field named `id` here instead of `component_id` still lints, still renders,
    and still passes every static check, then fails at run time after the survey
    has already paid for a full mapping pass. That is exactly what happened, so
    the contract is asserted rather than assumed.
    """
    actual = set(_COMPONENT)
    tools = AvailableTools()
    for dotted in (
        "seclab_taskflows.taskflows.audit_v2.survey",
        "seclab_taskflows.taskflows.audit_v2.hunt",
    ):
        declared = _declared_output_properties(tools, dotted, "components")
        assert declared <= actual, (
            f"{dotted} declares component fields that get_components never returns: "
            f"{sorted(declared - actual)}"
        )


def test_report_stage_handles_an_empty_ledger() -> None:
    """The report stage must still say something when the ledger is empty.

    The draft and verification tasks are guarded on there being findings, so
    without an explicit empty branch a maintainer running `report` on a repo
    with nothing recorded gets the raw empty finding list back instead of a
    report. Assert one task runs precisely when there are no findings, and
    another (the draft) runs precisely when there are.
    """
    tools = AvailableTools()
    taskflow = tools.get_taskflow("seclab_taskflows.taskflows.audit_v2.report")

    def guard_holds(expr: str, findings: list) -> bool:
        # `draft` is captured by the draft task, so on an empty ledger, where
        # that task is skipped, it is simply absent. Modelling that is what
        # keeps this test honest: with `draft` always present the verification
        # task would look like an empty-ledger branch when it is not.
        outputs = {k: v for k, v in _OUTPUTS.items() if k != "draft"}
        outputs["findings"] = findings
        if findings:
            outputs["draft"] = _OUTPUTS["draft"]
        return bool(
            evaluate_expression(
                expr, tools, globals_dict={}, inputs_dict={}, outputs_dict=outputs
            )
        )

    empty_branches, populated_branches = [], []
    for step in taskflow.taskflow:
        task = step.task
        if task.id == "findings" or not task.if_:
            continue
        if guard_holds(task.if_, []):
            empty_branches.append(task.name)
        if guard_holds(task.if_, [_FINDING]):
            populated_branches.append(task.name)

    assert empty_branches, (
        "report stage has no task that runs when the ledger is empty; a "
        "maintainer would get the raw empty finding list instead of a report"
    )
    assert populated_branches, "report stage has no task that runs when findings exist"


def test_finding_outputs_match_what_the_ledger_returns() -> None:
    """Same guard for the finding schemas the contest and reproduce stages read."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        ledger = FindingLedgerBackend(tmp_dir)
        try:
            finding_id = ledger.store_finding(
                "acme/widget", "src/api", "t", "CWE-22", "python", "s", "k", "f", [], "h", "m"
            )
            actual = set(ledger.get_finding(finding_id))
        finally:
            ledger.dispose()

    tools = AvailableTools()
    for dotted, task_id in (
        ("seclab_taskflows.taskflows.audit_v2.contest", "candidates"),
        ("seclab_taskflows.taskflows.audit_v2.contest", "upheld"),
        ("seclab_taskflows.taskflows.audit_v2.reproduce", "confirmed"),
        ("seclab_taskflows.taskflows.audit_v2.reproduce", "reproduced"),
        ("seclab_taskflows.taskflows.audit_v2.report", "findings"),
    ):
        declared = _declared_output_properties(tools, dotted, task_id)
        assert declared <= actual, (
            f"{dotted} declares finding fields the ledger never returns: "
            f"{sorted(declared - actual)}"
        )


def test_version_outputs_match_what_the_ledger_records() -> None:
    """The reproduce stage reads the release status by name, so the contract is asserted."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        ledger = FindingLedgerBackend(tmp_dir)
        try:
            actual = set(
                ledger.record_target_versions("acme/widget", "a1b2c3d", "v1", "f00d", "prepared")
            )
        finally:
            ledger.dispose()

    declared = _declared_output_properties(
        AvailableTools(), "seclab_taskflows.taskflows.audit_v2.reproduce", "versions"
    )
    assert declared <= actual, (
        f"reproduce declares version fields the ledger never records: {sorted(declared - actual)}"
    )
    assert set(_OUTPUTS["versions"]) <= actual


def test_audit_v2_shell_steps_run_real_modules() -> None:
    """A `run:` step is not rendered by the prompt gate, so check what it runs exists.

    These steps are how code, rather than a model, records the survey's
    security statements and upstream context. A renamed module would fail only
    at run time, after the fetch.
    """
    tools = AvailableTools()
    seen = 0
    for dotted in _audit_v2_dotted_paths():
        for index, step in enumerate(tools.get_taskflow(dotted).taskflow):
            task = step.task
            if not task.run:
                continue
            where = f"{dotted}[{index}] {task.name or '(unnamed)'}"
            modules = re.findall(r"python -m ([\w.]+)", task.run)
            assert modules, f"{where}: shell step runs no python module"
            for module in modules:
                assert importlib.util.find_spec(module) is not None, f"{where}: no module {module}"
            assert "AUDIT_V2_REPO" in task.env, f"{where}: shell step is not told which repo"
            seen += len(modules)
    assert seen >= 2


def test_reproduction_skips_variants_their_representative_stands_for() -> None:
    """The reproduce fan-out runs a cluster once unless a variant's preconditions differ."""
    tools = AvailableTools()
    taskflow = tools.get_taskflow("seclab_taskflows.taskflows.audit_v2.reproduce")
    (fan_out,) = [s.task for s in taskflow.taskflow if "confirmed" in (s.task.over or "")]
    confirmed = [
        {**_FINDING, "finding_id": 1, "cluster_role": "representative", "reproduce_separately": True},
        {**_FINDING, "finding_id": 2, "cluster_role": "variant", "reproduce_separately": False},
        {**_FINDING, "finding_id": 3, "cluster_role": "variant", "reproduce_separately": True},
        {**_FINDING, "finding_id": 4, "cluster_id": None, "cluster_role": "", "reproduce_separately": True},
    ]
    selected = evaluate_expression(
        fan_out.over, tools, globals_dict={}, inputs_dict={}, outputs_dict={**_OUTPUTS, "confirmed": confirmed}
    )
    assert [f["finding_id"] for f in selected] == [1, 3, 4]
