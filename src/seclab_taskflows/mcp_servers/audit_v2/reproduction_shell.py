# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Container shell for the audit v2 reproduce stage, recording every command.

This exposes the same ``container_shell_exec`` tool as the generic container
shell and runs commands through the same code, but writes each command, its
exit code and its separate stdout and stderr to the capture store
(`capture_store`) as it executes. The finding ledger accepts reproduction
evidence only by reference to those captures, so what a reproduction cites
is what the container printed, not what a model says it printed.

The repo and the version being reproduced come from the task, through
``AUDIT_V2_REPO`` and ``AUDIT_V2_TARGET``. The finding id is a label the
caller passes on each command; the ledger refuses a capture labelled for a
different finding. Captures are written to ``AUDIT_V2_CAPTURE_DIR``, which
must not be inside the container's workspace mount: the code under test
would otherwise be able to write its own evidence.

Container configuration is the generic container shell's; see
``seclab_taskflows.mcp_servers.container_shell``.
"""

import logging
import os
from pathlib import Path
from typing import Annotated

from fastmcp import FastMCP
from pydantic import Field
from seclab_taskflow_agent.path_utils import mcp_data_dir

from .. import container_shell
from ..utils import normalize_repo
from .capture_store import CaptureStore, utcnow

BACKEND = "docker-cli"

CAPTURE_DIR = mcp_data_dir("seclab-taskflows", "reproduction_captures", "AUDIT_V2_CAPTURE_DIR")
REPO = normalize_repo(os.environ.get("AUDIT_V2_REPO", ""))
TARGET = (os.environ.get("AUDIT_V2_TARGET") or "").strip().lower()

mcp = FastMCP("ReproductionShell")


def _capture_dir_problem() -> str:
    """Why captures cannot be trusted in this configuration, or "" if they can."""
    if not REPO or not TARGET:
        return "AUDIT_V2_REPO and AUDIT_V2_TARGET must be set by the task"
    workspace = container_shell.CONTAINER_WORKSPACE
    if workspace:
        mount = Path(workspace).resolve()
        store = Path(CAPTURE_DIR).resolve()
        if store == mount or mount in store.parents:
            return (
                f"the capture store {store} is inside the container's workspace mount "
                f"{mount}, so code in the container could write its own evidence"
            )
    return ""


@mcp.tool()
def container_shell_exec(
    command: Annotated[str, Field(description="Shell command to execute inside the container")],
    finding_id: Annotated[
        int,
        Field(description="The finding this command is run for. Only captures labelled with a finding can be cited for it."),
    ],
    timeout: Annotated[int, Field(description="Timeout in seconds")] = container_shell.CONTAINER_TIMEOUT,
    workdir: Annotated[
        str, Field(description="Working directory inside the container")
    ] = "/workspace",
) -> str:
    """Execute a shell command in the reproduction container and record it as a capture.

    The reply starts with the capture id. Cite that id in
    `store_reproduction_attempt`; the ledger reads the output from the capture
    itself.
    """
    problem = _capture_dir_problem()
    if problem:
        return f"Refusing to run: {problem}."
    started = utcnow()
    try:
        result = container_shell.exec_in_container(command, timeout, workdir, errors="replace")
    except RuntimeError as e:
        return f"Failed to start container: {e}"
    record = CaptureStore(CAPTURE_DIR).append(
        repo=REPO,
        finding_id=finding_id or None,
        target=TARGET,
        backend=BACKEND,
        command=command,
        workdir=workdir,
        exit_code=result.returncode,
        timed_out=result.timed_out,
        stdout=result.stdout,
        stderr=result.stderr,
        started_at=started,
        finished_at=utcnow(),
    )
    logging.debug("recorded capture %s for finding %s", record["capture_id"], finding_id)
    lines = [f"[capture: {record['capture_id']}]"]
    for stream in ("stdout", "stderr"):
        if record[stream]:
            lines.append(f"[{stream}]\n{record[stream]}")
        if record[f"{stream}_omitted"]:
            lines.append(f"[{stream} truncated: {record[f'{stream}_omitted']} characters omitted]")
    lines.append(
        f"[exit code: timeout after {timeout}s]" if result.timed_out else f"[exit code: {result.returncode}]"
    )
    return "\n".join(lines)


if __name__ == "__main__":
    mcp.run(show_banner=False)
