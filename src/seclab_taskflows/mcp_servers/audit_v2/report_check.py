# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""Deterministic post-check for the audit v2 report stage.

Run as the stage's last step, with no model involved:

    python -m seclab_taskflows.mcp_servers.audit_v2.report_check owner/repo

It loads the latest report the ledger accepted and checks it again, in code,
against the ledger as it is now (see `report_render.check`): every code link
is a recorded citation pinned to the audited commit, every quoted block is a
recorded capture or citation, and every reported finding is reproduced and
not already public. It writes the report to
``$DATA_DIR/audit_v2_report_<owner>_<repo>.md`` and exits 0 only if it
passes; otherwise it prints every problem and exits 1, which fails the stage.
"""

import os
import sys
from pathlib import Path

from ..utils import normalize_repo
from .finding_ledger import backend as ledger_backend


def run(repo: str, ledger, output_dir) -> tuple[bool, str]:
    repo = normalize_repo(repo)
    report = ledger.get_report(repo)
    if report is None:
        return False, f"No report was accepted for {repo}; the report stage produced none."
    problems = ledger.recheck_report(repo)
    if problems:
        return False, f"The report for {repo} fails the deterministic check:\n- " + "\n- ".join(problems)
    owner, name = repo.split("/", 1)
    path = Path(output_dir) / f"audit_v2_report_{owner}_{name}.md"
    path.write_text(report["rendered"], encoding="utf-8")
    return True, f"The report for {repo} passed the deterministic check and was written to {path}."


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0].count("/") != 1:
        print("usage: report_check <owner/repo>", file=sys.stderr)
        return 2
    ok, message = run(args[0], ledger_backend, os.environ.get("DATA_DIR") or ".")
    print(message, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
