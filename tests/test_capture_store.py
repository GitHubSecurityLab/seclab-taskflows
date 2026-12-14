# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Tests for the reproduction capture store and the shell server that writes it."""

import sqlite3
from contextlib import closing

import pytest

from seclab_taskflows.mcp_servers import container_shell
from seclab_taskflows.mcp_servers.audit_v2 import reproduction_shell
from seclab_taskflows.mcp_servers.audit_v2.capture_store import (
    MAX_STREAM_CHARS,
    CaptureIntegrityError,
    CaptureStore,
    bound_stream,
)

REPO = "acme/widget"


def _append(store, **overrides):
    fields = {
        "repo": REPO,
        "finding_id": 1,
        "target": "audited_commit",
        "backend": "test",
        "command": "curl -s http://127.0.0.1:8080/",
        "workdir": "/workspace",
        "exit_code": 0,
        "timed_out": False,
        "stdout": "POC_MARKER_7f3a reached open()\n",
        "stderr": "",
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:00:01+00:00",
        **overrides,
    }
    return store.append(**fields)


def test_appended_captures_read_back_verified(tmp_path):
    store = CaptureStore(tmp_path)
    first = _append(store)
    second = _append(store, exit_code=7, stderr="boom\n")

    found = CaptureStore(tmp_path, read_only=True).get([first["capture_id"], second["capture_id"], "cap-unknown"])

    assert set(found) == {first["capture_id"], second["capture_id"]}
    assert found[second["capture_id"]]["prev_digest"] == first["digest"]
    assert found[second["capture_id"]]["stderr"] == "boom\n"
    assert first["capture_id"] != second["capture_id"]


def test_long_output_keeps_head_and_tail_around_a_marked_gap():
    text = "a" * MAX_STREAM_CHARS + "b" * 500
    stored, omitted, start, end = bound_stream(text)

    assert omitted == len(text) - (len(stored) - (end - start))
    assert stored.startswith("a")
    assert stored.endswith("b" * 500)
    assert "characters omitted" in stored[start:end]
    assert bound_stream("short") == ("short", 0, None, None)


def test_rows_cannot_be_updated_or_deleted(tmp_path):
    store = CaptureStore(tmp_path)
    _append(store)
    with closing(sqlite3.connect(store.path)) as conn:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("UPDATE capture SET stdout = 'forged'")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("DELETE FROM capture")


@pytest.mark.parametrize("tamper", ["edit", "delete-earlier"])
def test_tampering_is_detected_on_read(tmp_path, tamper):
    store = CaptureStore(tmp_path)
    first = _append(store)
    second = _append(store)
    with closing(sqlite3.connect(store.path)) as conn:
        conn.execute("DROP TRIGGER capture_is_append_only_update")
        conn.execute("DROP TRIGGER capture_is_append_only_delete")
        if tamper == "edit":
            conn.execute("UPDATE capture SET stdout = 'forged' WHERE capture_id = ?", (second["capture_id"],))
        else:
            conn.execute("DELETE FROM capture WHERE capture_id = ?", (first["capture_id"],))
        conn.commit()

    with pytest.raises(CaptureIntegrityError):
        store.get([second["capture_id"]])


def test_a_read_only_store_cannot_append_and_a_missing_one_is_empty(tmp_path):
    reader = CaptureStore(tmp_path / "absent", read_only=True)
    assert reader.get(["cap-anything"]) == {}
    with pytest.raises(PermissionError):
        _append(reader)


@pytest.fixture
def shell(tmp_path, monkeypatch):
    monkeypatch.setattr(reproduction_shell, "CAPTURE_DIR", tmp_path / "data")
    monkeypatch.setattr(reproduction_shell, "REPO", REPO)
    monkeypatch.setattr(reproduction_shell, "TARGET", "latest_release")
    monkeypatch.setattr(container_shell, "CONTAINER_WORKSPACE", str(tmp_path / "data" / "repo_under_test"))
    monkeypatch.setattr(container_shell, "exec_in_container", _fake_exec)
    return tmp_path / "data"


def _fake_exec(*_args, **_kwargs):
    return container_shell.ExecResult("POC_MARKER_7f3a\n", "warning: x\n", 3, False)


def test_every_command_is_recorded_by_the_server(shell):
    reply = reproduction_shell.container_shell_exec(command="./run.sh", finding_id=5)

    capture_id = reply.split("]", 1)[0].removeprefix("[capture: ")
    record = CaptureStore(shell, read_only=True).get([capture_id])[capture_id]
    assert record["repo"] == REPO
    assert record["finding_id"] == 5
    assert record["target"] == "latest_release"
    assert record["command"] == "./run.sh"
    assert (record["stdout"], record["stderr"], record["exit_code"]) == ("POC_MARKER_7f3a\n", "warning: x\n", 3)
    assert "[exit code: 3]" in reply


def test_a_capture_store_inside_the_workspace_is_refused(shell, monkeypatch):
    monkeypatch.setattr(container_shell, "CONTAINER_WORKSPACE", str(shell))
    reply = reproduction_shell.container_shell_exec(command="true", finding_id=5)
    assert reply.startswith("Refusing to run")
    assert not (shell / "reproduction_captures.db").exists()
