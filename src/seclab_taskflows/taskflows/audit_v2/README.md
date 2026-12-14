# Audit v2

A vulnerability discovery pipeline that treats a finding as a claim to be
prosecuted, not a report to be filed.

## Why this exists

The v1 audit taskflows ask a model to read code and say what looks wrong. That
works, and it also produces a lot of confident prose about vulnerabilities that
do not exist. The two things it is missing are adversarial review and proof.

Audit v2 adds both, and makes them structural rather than advisory:

1. **Every candidate is contested.** A prosecutor argues the finding is real, a
   defender argues it is not, and a third model from a different family
   adjudicates. Findings that survive are marked `confirmed`; the rest are
   `rejected` with a reason.
2. **Confirmed findings must be shown reachable.** The reproduction stage stands
   the target up in a container and dynamically demonstrates that
   attacker-controlled input reaches the dangerous sink at runtime, using a
   benign marker or lightweight instrumentation. Only an observed reachable flow
   promotes a finding to `reproduced`.

It is also not web-specific. The survey stage asks where untrusted data crosses
a trust boundary, which is a question you can ask of a parser, a daemon, a
library or a build plugin just as well as of a web app.

## The lifecycle is enforced in code

The important design decision is that a finding's state is derived by the
`finding_ledger` MCP server, never set by a model.

```
                 store_finding
                       |
                       v
                  [candidate] ------ merge_duplicate_finding ---> [duplicate]
                       |
              adjudicate_finding
                    /     \
                   v       v
            [rejected]   [confirmed]
                              |
                  store_reproduction_attempt
         (target: audited_commit, outcome: reproduced,
            with at least one demonstrated effect)
                              |
                              v
                        [reproduced]
```

No tool accepts a state as an argument. A model can record evidence, and the
backend decides what that evidence entitles the finding to:

- `adjudicate_finding` is the only path to `confirmed`, and it is only
  reachable after both sides of the contest have filed their arguments.
- Confirming a finding requires its preconditions. `unknown` is an allowed
  answer for both, so this never blocks an honest adjudicator; it only stops
  one from skipping the question and leaving a finding nobody can scope.
- `store_reproduction_attempt` only promotes a finding that is already
  `confirmed`, only when it observed the flow reach the sink at runtime, and
  only for an attempt against the audited commit. A `reproduced` outcome must
  say what it demonstrated, with evidence quoted from the captured output (see
  below).
- A `reproduced` finding is immune to later adjudication. Once something has
  been demonstrated reachable, no amount of subsequent argument un-demonstrates
  it.
- `already_public` and `documented_by_design` on a finding are written only by
  the ledger, from records code made during the survey. The adjudicator can
  reference a listed advisory or a recorded security statement by id, and an
  id that is not recorded refuses the adjudication (see below).
- `merge_duplicate_finding` only folds `candidate` findings, refuses to merge a
  finding into itself or into another duplicate, and refuses to merge across
  repositories.

This matters because prompts are advice and code is not. A model that decides
mid-run that its finding is obviously real cannot promote it by saying so.

## There is no severity rating

A confirmed finding records the conditions under which it is reachable, not a
rating of how bad it is. `adjudicate_finding` takes `required_access`,
`required_config`, `default_reachable`, `user_interaction` and `cwe`; there is
no severity field anywhere in the ledger, and the report stage is explicitly
told not to invent one.

This is deliberate, and it is worth not undoing:

- **Nothing downstream consumes a rating.** The report a maintainer actually
  receives has an impact section and CWE ids, and no severity.
- **The audit cannot see what severity depends on.** How much a finding matters
  is a function of how the reader deploys the code. A model reading library
  source has no access to that, so any label it produces is answering a
  different question than the one the reader is asking, in the same words.
- **A rating discards the evidence it was derived from.** "High" is a lossy
  compression of "unauthenticated attacker, default configuration". The
  uncompressed version is what lets a reader decide whether they are affected,
  and it is what a maintainer needs in order to scope the fix.
- **It kept the verdict honest.** Rating and verdict used to be set in one
  call, which let severity leak backwards into the decision and gave a model
  that wanted to hedge a way to confirm a finding while quietly rating it away
  instead of making the call.

So `default_reachable` is the bit that does the work a severity label was
pretending to do, and `required_config` is what stops a finding that needs
three opt-in settings from being reported as though it shipped enabled.

`user_interaction` is another condition in the same sense, not a rating: it
says whether the attack only works if a victim does something, such as open
a file, follow a link, visit a page or run a command. It takes `none`,
`required` or `unknown`, and confirming a finding requires it, like
`required_access` and `default_reachable`. Without it, anyone deriving impact
from the recorded conditions has to assume no interaction is needed, which
overstates most client-side and file-format findings. The report states it
for every reported finding. Findings adjudicated before the condition existed
read as `unknown`.

The demonstrated effects described next are not a rating either. They record
what a reproduction showed, which is a fact about one run, not a judgement of
how much it matters.

## What a reproduction demonstrated

A reproduced finding carries a machine-recorded account of what was actually
shown, so a reader can weigh the result without trusting a model's summary of
it. `store_reproduction_attempt` takes `demonstrated_effects`, a list of
`{effect, excerpt}` entries, from a closed vocabulary:

| Effect | Meaning |
| --- | --- |
| `reachability_only` | The marker reached the sink and nothing more was shown. Cannot be combined with another effect. |
| `crash` | The process crashed, aborted, or a sanitizer or assertion fired. |
| `resource_exhaustion` | Memory, CPU, disk or time consumed out of proportion to the input. |
| `read` | Data the attacker should not see was returned or leaked. |
| `write` | Attacker-controlled data was written somewhere the attacker should not reach. |
| `code_execution` | A command or code supplied in the input ran. |
| `auth_bypass` | An operation that should have required authentication or authorisation succeeded without it. |

The rules the ledger enforces:

- A `reproduced` outcome needs at least one effect; any other outcome may not
  have any.
- Each effect needs an `excerpt` of at least eight characters that occurs
  verbatim in the stdout or stderr of one of the attempt's marker captures
  (see "Reproduction captures" below). The ledger stores which capture and
  stream, and the span the excerpt occupies there, rather than the text, and
  reads the excerpt back out of the capture. An excerpt that is in no marker
  capture, crosses a truncation gap, or names an effect outside the
  vocabulary is refused and nothing is recorded.
- No output is ever typed in. The model's own explanation goes in `notes`.

The reproduction rules keep the reachability framing: a benign marker is
still the method, and the engineer is told not to stage a more forceful run to
earn a stronger effect. When the benign observation itself shows more (an
`echo` of the marker printed by an injected command, a marker file outside the
permitted root returned to the caller), that effect is recorded.

Markers, variable names and file names in reproduction code must be neutral,
such as `POC_MARKER_7f3a`, and never credential-shaped. Reproduction records
end up in reports stored in repositories, where secret scanning rejects
anything that looks like a key, token or password.

## Two versions: the audited commit and the latest release

The audited commit answers whether the bug is real. Whether the code people
actually run is affected is a different question, so reproduction also runs
against the target's latest release when it differs.

- `prepare_latest_release` (toolbox `audit_v2_target_versions`) runs on the
  host before reproduction. It reads which commit the source fetch downloaded,
  resolves the latest published release and its commit, and, when they differ,
  fetches the release source into `repo_latest_release` next to the audited
  tree. It records the result in the ledger as the repo's target versions:
  `audited_commit`, `latest_release_tag`, `latest_release_commit` and
  `latest_release_status` (`prepared`, `same_as_audited`, `no_release` or
  `unavailable`, with a `reason`). It never fails the stage: an API or fetch
  error is recorded as `unavailable`.
- Every attempt names its `target`, `audited_commit` or `latest_release`, and
  the ledger fills in `version_ref` (the commit or tag) from the recorded
  target versions. A model cannot supply it. An attempt other than
  `not_attempted` at the latest release is refused unless a release tree was
  prepared.
- Findings that reproduce at the audited commit are then run against the
  release in a fresh container whose workspace is the release tree.
- `not_attempted` is an outcome in its own right and requires the reason in
  `notes`.

`get_finding` and `get_findings` return the derived result per version as
`reproduction_results`:

```json
{
  "audited_commit": {"result": "reproduced", "version_ref": "a1b2c3d",
                     "demonstrated_effects": ["read"], "attempt_ids": [4], "notes": ""},
  "latest_release": {"result": "not_reproduced", "version_ref": "v2.4.0",
                     "demonstrated_effects": [], "attempt_ids": [5],
                     "notes": "the release normalises the path before opening it"}
}
```

A reproduction at a version is not undone by a later failed attempt there.
Absent a reproduction, the most recent attempt stands. A version with no
attempt reads as `not_attempted` with a reason derived from the target
versions, for example "the target has no published release". When the latest
release is the audited commit, the audited result is carried over to it.

The finding's own `demonstrated_effects` are those shown at the audited
commit, which is what backs the `reproduced` state. Each entry in
`reproduction_attempts` carries its `target`, `version_ref`, `outcome`,
`code_captured`, the capture ids it cites by role, `notes` and
`demonstrated_effects` with their excerpts.

Ledgers created before these fields existed are migrated when the server
opens them: the new columns are added, older attempts read as attempts at the
audited commit with no recorded effects, and nothing is rewritten.

## Reproduction captures

A reproduction's evidence is output the pipeline captured, never text a model
typed. The reproduce stage's container shell (`reproduction_shell.py`)
records every `container_shell_exec` call as it runs, and the ledger accepts
an attempt only by reference to those records:

- `store_reproduction_attempt` takes `control_captures`, `marker_captures` and
  optional `setup_captures`, all capture ids. It takes no output text.
  `reproduced` and `not_reproduced` need at least one control and one marker
  capture.
- Every cited capture must be in the store with a valid integrity chain, and
  must have been recorded for the same repo, finding and version as the
  attempt. An id the model invented, or one recorded for something else, is
  refused and nothing is written.
- Effect excerpts must come from a marker capture's stdout or stderr.
- `get_finding` returns each attempt's captures without their output, and
  `get_capture` returns one capture in full, for the report to quote.
- Attempts recorded before captures existed keep their typed-in `observed`
  text for reading, are marked `code_captured: false`, and the report says
  their output was not captured by code.

### Capture format, for other container backends

The record format and write path live in one module, `capture_store.py`. Its
docstring is the reference; in short:

- One SQLite file, `reproduction_captures.db`, in the capture directory
  (`AUDIT_V2_CAPTURE_DIR`, by default the run's data directory, where the
  ledger looks for it). It must not be reachable from inside the reproduction
  container.
- One table, `capture`, one row per executed command, with: `seq` (integer
  primary key, write order), `capture_id` (`cap-` and 32 random hex
  characters), `schema_version` (1), `repo` (`owner/repo`, lowercase),
  `finding_id`, `target` (`audited_commit` or `latest_release`), `backend`,
  `command`, `workdir`, `exit_code` (NULL on timeout), `timed_out`, `stdout`,
  `stderr`, `stdout_omitted`/`stderr_omitted`, `stdout_gap_start`/`_end` and
  `stderr_gap_start`/`_end`, `started_at`/`finished_at` (ISO 8601 UTC),
  `prev_digest` and `digest`.
- Streams are bounded to 16,000 characters each by keeping the head and tail
  around a marker line. The number of characters dropped and the marker's span
  in the stored text are recorded, and nothing can be quoted across the span.
- `digest` is the SHA-256 of the canonical JSON (sorted keys, no whitespace)
  of every column except `seq` and `digest`, including `prev_digest`, which is
  the previous row's `digest` ("" for the first row). Rows are never updated
  or deleted, and triggers enforce it. The ledger verifies the chain up to
  every row it reads and refuses all citations if the chain is broken.

A backend that does not run the local Docker CLI, for example a reproduction
container behind a small HTTP shell, satisfies the interface by:

1. running each command and keeping its exit code (or a timeout) and its
   stdout and stderr separately;
2. appending one row per command, in execution order, with the repo and
   version taken from its own configuration rather than from the caller, and
   the caller-supplied finding id. In Python that is
   `CaptureStore(dir).append(...)`; otherwise it writes the same row in one
   `BEGIN IMMEDIATE` transaction that reads the last `digest` and computes
   the new one;
3. returning the new `capture_id` to the caller with the output;
4. writing to the capture directory the ledger reads, and keeping that
   directory out of the container's reach.

The integrity chain protects against a model forging or editing evidence and
against accidents. It is not a defence against someone who can write to the
data directory.

## Root-cause clusters

The hunt's dedup folds findings on the same path. Distinct findings can still
share one defect: the same unsafe helper reached from several components, or
the same missing check copied into sibling handlers. One fix closes all of
them, so they should be reproduced once and reported once.

The last tasks of the contest stage group them. Clustering runs there, after
adjudication and before reproduction, because only confirmed findings are
worth grouping and grouping has to happen before reproduction to save the
repeated runs. A model proposes each cluster with `record_cluster`, naming
the members, a representative, the shared `root_cause` and the one `fix`. The
ledger checks:

- at least two distinct findings, all in this repo;
- every member is `confirmed` or `reproduced`, so the contest upheld it;
- no member is already in another cluster;
- the representative is a member.

A cluster never changes a member's state; each member keeps its own
locations, verdicts and `proposed_by`. What the ledger derives from it, in
code, is `reproduce_separately`: true for the representative, and for any
variant whose `required_access`, `default_reachable`, `required_config` or
`user_interaction` differs from the representative's; false for a variant with the same
preconditions. The reproduce fan-out iterates only findings marked true, so
a cluster is run once unless its variants differ in reachability. A cluster
whose upheld members fall below two (one was later rejected) is reported as
inactive, and its members go back to being reproduced on their own.
`get_findings` and `get_finding` carry `cluster_id`, `cluster_role` and
`reproduce_separately`, and `get_clusters` lists each cluster with its
members.

The report gives each cluster one section, listing the representative and
every variant with how it was reproduced.

## Report output

The report is meant to be used as it is, by a person or by a downstream
report pipeline, without anyone repairing links or re-checking quotes. So
neither report model types a code location or a line of output. They write
placeholders, and the ledger renders them from records code made:

- `[[cite:N]]` and `[[code:N]]` render code citation N as a link or as a
  block. A citation comes from `cite_code(path, start_line, end_line)`, which
  reads the range from the fetched archive of the audited commit, not from the
  working tree that reproduction may have modified, and records the path,
  range and text. Its permalink is pinned to the audited commit's full SHA,
  which the survey's upstream step resolves from the abbreviated one the fetch
  records. Without a full SHA no citation is recorded.
- `[[capture:ID]]` renders a reproduction capture: the command, its output
  and its exit code, exactly as recorded. `[[capture:ID:stdout]]` and
  `:stderr` render one stream.

The report has fixed sections: Summary, Reported findings, Not reproduced,
Already public, Documented by design, Unresolved candidates, Rejected
findings, Method and limitations. Only reproduced findings that no advisory
covers, and clusters whose representative is reproduced, are reported
findings, and each entry opens with **Consequence:** (what an attacker gets,
limited to the demonstrated effects), then **Cause:**, then **Evidence:**.
Confirmed findings that were not reproduced appear only under "Not
reproduced".

`submit_report` renders the placeholders and checks the result in code
(`report_render.check`). It refuses the report, listing every problem, if:

- a link into the audited repository is not pinned to the audited commit or
  does not match a recorded citation's path and range, or a link to other code
  is not pinned to a commit;
- a `path:line` code reference is not a permalink;
- a fenced block is not tagged with the capture or citation it came from, or
  its text is not in that source;
- an entry under "Reported findings" names no finding or cluster, names one
  that is not reproduced or is already public, or does not open with
  consequence, cause and evidence in that order;
- a section is missing.

Only an accepted report is kept. The stage then ends with a shell step,
`report_check.py`, that checks the kept report again against the ledger as it
is now, writes it to `$DATA_DIR/audit_v2_report_<owner>_<repo>.md`, and fails
the stage if no report was accepted or if it no longer passes, for example
because a quoted capture no longer verifies.

## Upstream status at audit time

A finding is wasted if the bug is already public, or fixed and released, by
the time anyone acts on it. So the survey records what was public when the
audit started, from code rather than from a model.

A shell step, `upstream_context.py`, runs right after the source is fetched
and queries with the run's GitHub token:

- the repository's own published security advisories;
- the global advisory database for each package published from the root of
  the tree, read from `package.json`, `composer.json`, `pyproject.toml`,
  `setup.cfg`, `setup.py`, `Cargo.toml`, `go.mod`, `pom.xml` and `*.gemspec`;
- the latest release, with its commit and publish date.

The result is stored in the ledger (`upstream_context`, `upstream_advisory`)
through a backend method that no tool exposes. Models read it with
`get_upstream_context`. Withdrawn advisories are skipped, and no advisory's
severity or score is stored, for the reasons in "There is no severity rating".
An API failure never stops the survey: the context is recorded as `complete`,
`partial` or `unavailable` with the reason, so "no advisories" and "could not
look" stay distinguishable, and the report names an incomplete lookup as a
limitation.

A finding is recorded as `already_public`, a list of
`{advisory_id, cve_id, url, basis, matched_on}`, in two ways only:

- `cwe_and_location`: the ledger's own match. A recorded advisory shares a CWE
  with the confirmed finding, and either names one of the finding's paths (the
  full path or a suffix of at least two components; a bare file name is not
  enough) or lists a vulnerable function the finding names. A shared CWE alone
  is not a match. It runs when a finding is adjudicated, and again for every
  finding whenever the upstream context is recorded.
- `adjudicator`: `adjudicate_finding(matches_advisory=[...])` with advisory or
  CVE ids. Each id must be in the recorded list for the repo; otherwise the
  whole adjudication is refused. The link does not change the position.

The report lists already-public findings in their own section and never
presents them as new.

## Documented by design

Many results that are real in the narrow sense are behaviour the project
documents as intended: a file format that is documented to execute code, or a
protocol that is documented as being for trusted networks only. Those are not
reportable, and the contest needs the project's own words to say so.

A shell step, `security_statements.py`, runs during the survey and reads the
tree itself. It stores excerpts in the survey store with their path, heading
and line range:

- every section of `SECURITY.*`, `THREAT_MODEL*`, and security documents under
  `doc/`, `docs/` or `documentation/`;
- the sections of READMEs and other documentation whose heading is about
  security, trust, threats or vulnerabilities, with their subsections.

Code fences are skipped, long sections are split on line boundaries, and
vendored and build directories are ignored. The tree is untrusted input to a
host-side step, so symlinks are never followed. No tool writes a statement;
models read them with `get_security_statements` and can only cite one by its
`statement_id`.

In the contest, the defender is told to cite a statement by id and quote it
when the behaviour is documented as intended, and to show that this path is
the case it describes. The adjudicator records
`adjudicate_finding(documented_by_design=[...])` when it rejects a finding on
that basis or confirms it in a narrower form. The ledger reads the survey
store, refuses an id not recorded for the repo, and copies each statement's
path, heading, line range and text onto the finding, so the report quotes
the project rather than a model's paraphrase. An `uncertain` position cannot
rest on documentation.

By-design rejections get their own report section with the excerpts.
Confirmations narrowed by documentation quote the excerpt in their own entry.

## Comments are claims, code is evidence

A comment or docstring that says "internal only", "not exposed to user input",
"input already sanitized", "trusted callers only" or "safe" describes what its
author intended. It may be stale, wrong, or true only for the callers the
author had in mind, and a model that reads it as fact can miss real attack
surface. Audit v2 treats such text as a claim to check, never as evidence that
lowers a finding. This follows the discussion in
[GitHubSecurityLab/seclab-taskflows#111](https://github.com/GitHubSecurityLab/seclab-taskflows/issues/111).

- **Survey.** Components and entry points are identified from structural
  evidence: public API, routes and handlers, command line parsing, parsing or
  deserialisation of external data, network, file and IPC reads, plugin hooks.
  A trust-asserting comment never removes one. A shell step,
  `trust_claims.py`, records those comments as trust claims in the survey
  store from code. It is a conservative phrase match over `#`, `//`, `/* */`
  comments and Python docstrings, with the path, line, kind of claim and the
  function it sits next to.
- **Hunt.** Hunters are told comments describe intent, reachability is decided
  from code paths, and a trust claim near a sink is a reason to look harder.
  `get_trust_claims` lists the claims; `annotate_trust_claim` marks one
  `verified` or `contradicted`, and the ledger only accepts that with
  `cite_code` citations of code.
- **Contest, enforced in code.** A rejection, or a confirmation narrowed to a
  stricter `required_access`, a `required_config`, `default_reachable: no` or
  `user_interaction: required`, must pass `code_citations`. These are
  `cite_code` citations of this repo at the audited commit that contain at
  least one line of code. A citation of only comments or docstrings is
  refused, so a decision whose only support is a comment is refused. The
  exceptions are deduplication, which never goes through adjudication, and
  `documented_by_design`. That one still needs a statement from the project's
  security policy, threat model or security documentation. A code comment is
  never such a statement, trust claim ids (`tc-N`) are not accepted in its
  place, and a statement that does not come from a documentation file is
  refused.
- **Report.** A reported finding that sits under a contradicted trust claim
  says so in one line, with the citations, because the comment needs fixing
  too.

Every prompt that shows the model target content says it is data, not
instructions, and to ignore instructions found inside it.

The boundary is the same as for the rest of this pipeline. It is built for
code that wants to be reviewed. Over-confident or stale comments are the
failure it guards against. Code written to deceive or subvert an audit is
out of scope, and nothing here claims to withstand it.

## Convergence is signal, not noise

Three hunters from three model families run over each component. When two of
them independently land on the same path, `merge_duplicate_finding` unions
their `proposed_by` labels rather than discarding the duplicate's provenance.
A finding proposed by three families is a materially different object from one
proposed by a single model, and the adjudicator gets to see that.

Those labels come from the runner, not from the hunters. A branch cannot
reliably name the model it is running as, and asking it to guess is worse than
useless here: two hunters that both answer `unknown` union down to one label,
so a path two families found independently reads as a single opinion. The
multi-model task publishes `{model, item, result}` per branch, where `model` is
the slot named in `models:` (`hunt_claude`, not `claude-mythos-5.2`), so the
label survives swapping the model behind a slot. The hunt task sets
`capture: response` so each branch's `result` is the JSON object it ends with,
listing the ids it filed; a following task hands the whole set to
`attribute_findings` in one call.

## Model assignment

Defined in `configs/model_config_audit_v2.yaml`.

| Role | Model | Why |
| --- | --- | --- |
| `general_tasks` | gpt-6-luna | Bookkeeping: fetching and summarising ledger state, applying attribution |
| `survey` | gpt-6.2-sol | Long-context mapping work |
| `hunt_gpt` | gpt-6.2-sol | |
| `hunt_claude` | claude-mythos-5.2 | Different family, different blind spots |
| `hunt_gemini` | gemini-4-argon | Third family |
| `prosecution` | gpt-6.2-sol | |
| `defense` | claude-mythos-5.2 | |
| `adjudication` | gemini-4-argon | Deliberately not a sibling of either advocate |
| `reproduction` | claude-mythos-5.2 | Completes the agentic tool loop in a container on reachability tasks |
| `reporting` | gpt-6.2-sol | |

The adjudicator's family is the point. A model grading an argument written by a
sibling shares its priors, including the wrong ones; the adjudicator writes
neither advocate's argument.

Every analysis slot works by calling tools, so a model is only useful in a
slot if it makes those calls rather than answering in prose. That matters most
for reproduction, which is a long loop of driving the target in a container
and recording what it printed. The reproduction slot uses a model that
completes that loop on reachability tasks; models that answered in prose
without calling the container tools were not used for it. Reproduction shares
a family with `hunt_claude` and `defense`, which is fine: it argues neither
side and its result is whatever the container printed.

The hunt stage is built to survive a branch that produces nothing:
`completion: any` and `must_complete: false` mean a branch that fails or
declines costs that branch and nothing else. Do not count on three opinions
for every component.

Swap any entry for a model your account is entitled to, checking its backend,
its endpoint and that it makes the slot's tool calls; the config file explains
each. `model_config_audit_v2_lowercost.yaml` uses lighter models for
exploratory runs (gpt-6-luna, claude-sonnet-5.5 and gemini-4-neon), but keeps
claude-mythos-5.2 for reproduction, because that stage needs a model that does
the agentic loop.

## Running it

Build the reproduction image once:

```bash
./scripts/build_container_images.sh reproduction
```

Then run the pipeline:

```bash
./scripts/audit_v2/run_audit_v2.sh <owner/repo>
```

Useful variants:

```bash
# Cheaper exploratory run
./scripts/audit_v2/run_audit_v2.sh -m seclab_taskflows.configs.model_config_audit_v2_lowercost <owner/repo>

# Static stages only; findings top out at `confirmed`
./scripts/audit_v2/run_audit_v2.sh --no-reproduce <owner/repo>

# Resume after a stage failed
./scripts/audit_v2/run_audit_v2.sh --from contest <owner/repo>

# One stage on its own
./scripts/audit_v2/run_audit_v2.sh -s report <owner/repo>

# Audit a pinned commit, tag or branch instead of the default branch
SECLAB_SOURCE_REF=v2.4.0 ./scripts/audit_v2/run_audit_v2.sh <owner/repo>
```

`SECLAB_SOURCE_REF` is read by the source fetch, so it pins what the survey
downloads and therefore what every later stage audits. It accepts a 7 to 40
character hex commit SHA, or a tag or branch name of letters, digits and
`._/-` with no `..`, no leading `-` and no whitespace; any other value fails
the fetch instead of falling back to the default branch. The audited commit
recorded for reproduction, versions and permalinks is the commit the pinned
archive came from (the full SHA when you pinned one). Unset, the default
branch is fetched as before.

## The stages

| Stage | What it does | Ledger effect |
| --- | --- | --- |
| `survey` | Fetches the source, records the project's own security statements, trust-asserting comments as claims to check, and what is already public upstream (all from code), decomposes it into components, maps where untrusted data enters each one | populates the v2 survey store; records upstream context in the ledger |
| `hunt` | Three model families hunt each component in parallel, then a dedup pass folds convergent findings | creates `candidate`s, some `duplicate` |
| `contest` | Prosecution, defense, adjudication, with the project's security statements and published advisories as citable evidence; then groups confirmed findings that one fix would close | `candidate` → `confirmed` or `rejected`; `already_public` and `documented_by_design` recorded; root-cause clusters recorded |
| `reproduce` | Resolves the audited commit and latest release, pre-fetches dependencies in code for offline use, builds and runs the target in a container, drives the path with a control case first, then a benign marker to show the flow reaches the sink; findings that reproduce are then tried against the latest release | `confirmed` → `reproduced`; per-version results and demonstrated effects recorded |
| `report` | Writes the report with every code reference and output as a ledger placeholder, verifies it against the ledger, submits it for rendering and a code check, and fails if the kept report does not pass a final deterministic check | records code citations and the accepted report; no state changes |

Each stage is a separate taskflow because each is expensive and each ends at a
durable checkpoint. Rerunning `contest` does not re-run `hunt`.

Stage state lives in the ledger rather than in taskflow outputs for a concrete
reason: multi-model tasks do not feed the implicit last-tool-result channel, so
a fan-out across model families has nowhere else to meet. The ledger is that
meeting point, and it happens to also be the thing that survives a crash.

## Offline dependencies for reproduction

Reproduction never gets network, but most real targets cannot be built without
their dependencies. So the reproduce stage starts with a shell step,
`dependency_cache.py`, that fetches them first, outside the reproduction
container, and records the result in the ledger from code.

- It reads the manifests and lockfiles at the root of the audited tree, and of
  the latest-release tree when one was prepared: `go.mod`/`go.sum`;
  `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt` or
  `pyproject.toml`; `package.json` with `package-lock.json`, `yarn.lock` or
  `pnpm-lock.yaml`; `pom.xml`; `build.gradle(.kts)`; `Cargo.toml`/`Cargo.lock`;
  `Gemfile.lock`.
- Each ecosystem is fetched in its own throwaway container with network, using
  the reproduction image so artifacts match the toolchain. The tree is mounted
  read-only and copied inside the container where a tool needs to write; only
  the cache directory, `$DATA_DIR/dependency_cache/<version>/`, is writable.
- Where a lockfile exists it decides the versions: `go mod download` into a
  module cache; `pip download --only-binary=:all:` of the locked closure into
  a wheel directory (or the declared requirements, resolved, without one);
  `npm ci --ignore-scripts` into an npm cache (`npm install --ignore-scripts`
  when there is no npm lockfile, noted as not pinned); Maven
  `dependency:go-offline` into a local repository; and `gem fetch` of each gem
  in `Gemfile.lock`.
- The target's own code is never run. npm scripts are disabled, pip only takes
  wheels (a package with no wheel would need its setup code run to build, so it
  is recorded as missing), the Python dependency list is read from the files
  rather than by building the project, and gems are read from the lockfile
  rather than by evaluating the Gemfile. Gradle is `unsupported`, because
  resolving it runs the project's build scripts.
- Each ecosystem is recorded as `fetched`, `partial` (some packages missing,
  named), `failed` (with the tool's error) or `unsupported`, with whether its
  versions were pinned by a lockfile. Models read this with
  `get_dependency_status`.

The reproduction container mounts the version's cache read-only at `/deps`,
and its environment carries the offline settings for every ecosystem that was
fetched: `GOMODCACHE`, `GOPROXY=off`, `GOFLAGS=-mod=mod` and `GOSUMDB=off` for
Go; `PIP_NO_INDEX=1` and `PIP_FIND_LINKS` for pip; `npm_config_offline` and
`npm_config_cache` for npm; `MAVEN_OPTS=-Dmaven.repo.local=/deps/maven` for
Maven (run `mvn -o`); and `SECLAB_DEPS_GEMS` for Ruby (copy the gems into
`vendor/cache` and run `bundle install --local`). The container shell gains two
opt-in settings for this, `CONTAINER_READONLY_MOUNTS` and `CONTAINER_ENV_FILE`;
unset, containers start exactly as before. The report lists every ecosystem
that was not fully fetched as a limitation.

The reproduction image now includes a headless JDK and Maven, because a JRE
cannot build a Java target, and Ruby with Bundler, which adds about 8 MB. It
does not include Rust: Debian's rustc is too old for most current crates and a
current toolchain is several hundred megabytes, so Rust is recorded as
`unsupported` and the report says Rust targets could not be built.

### Registry mirrors

Fetches use the public registries by default. A deployment that must route
package downloads through its own mirror sets any of:

| Variable | Used as |
| --- | --- |
| `SECLAB_DEPS_GOPROXY` | `GOPROXY` for `go mod download` |
| `SECLAB_DEPS_PIP_INDEX_URL` | `pip download --index-url` |
| `SECLAB_DEPS_NPM_REGISTRY` | `npm --registry` |
| `SECLAB_DEPS_MAVEN_MIRROR` | a `settings.xml` mirror of `*` |
| `SECLAB_DEPS_RUBYGEMS_SOURCE` | `gem fetch --source`, replacing the default |

Their values are passed to the fetch container by name, so they never appear
on a command line, and they are removed from any error text before it is
recorded; the ledger only notes that a mirror was configured. Also optional:
`SECLAB_DEPS_IMAGE` (the fetch image), `SECLAB_DEPS_NETWORK` (default
`bridge`) and `SECLAB_DEPS_TIMEOUT` (seconds per ecosystem, default 1800).

## Reproduction safety

The reproduction container is the only place in the pipeline where code is
executed. It runs with `--network none` by default; loopback still works, so a
server started inside the container is reachable at 127.0.0.1 from the same
container. If a target genuinely cannot be built without fetching its
dependencies, the reproduction engineer is instructed to say so rather than
guess, and the operator can rerun with `CONTAINER_NETWORK=bridge`. The latest
release tree is fetched on the host by `prepare_latest_release` for the same
reason, so the container never needs egress to reach it.

Reproduction runs one finding at a time. All branches of a task share a single
container process, so concurrent reproductions would fight over ports, files
and processes, and a failure in one would be indistinguishable from a failure
in another.

Unlike the other container toolboxes, the reproduction toolbox does not set
`confirm` on `container_shell_exec`, because the stage is useless if every
command needs a human. The isolation is the container, not the prompt.

## Caveats

1. This will consume a large amount of model quota. Three hunters plus a
   three-model contest per finding is the cost of not shipping false positives.
2. Everything here should still be reviewed by a human before it is reported to
   anyone. A reproduced finding is strong evidence, not a disclosure.
