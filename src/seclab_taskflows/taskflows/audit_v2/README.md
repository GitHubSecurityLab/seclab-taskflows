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
- `merge_duplicate_finding` only folds `candidate` findings, refuses to merge a
  finding into itself or into another duplicate, and refuses to merge across
  repositories.

This matters because prompts are advice and code is not. A model that decides
mid-run that its finding is obviously real cannot promote it by saying so.

## There is no severity rating

A confirmed finding records the conditions under which it is reachable, not a
rating of how bad it is. `adjudicate_finding` takes `required_access`,
`required_config`, `default_reachable` and `cwe`; there is no severity field
anywhere in the ledger, and the report stage is explicitly told not to invent
one.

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
  verbatim in the attempt's `observed` output. The ledger stores the span it
  occupies there (`excerpt_start`, `excerpt_end`) rather than the text, and
  reads the excerpt back out of `observed`, so an effect can only ever point
  at output that was captured. An excerpt that is not in `observed`, or an
  effect outside the vocabulary, is refused and nothing is recorded.
- `observed` is for literal container output only. The model's own
  explanation goes in `notes`.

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
`reproduction_attempts` carries its `target`, `version_ref`, `observed`,
`notes` and `demonstrated_effects` with their excerpts.

Ledgers created before these fields existed are migrated when the server
opens them: the new columns are added, older attempts read as attempts at the
audited commit with no recorded effects, and nothing is rewritten.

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
```

## The stages

| Stage | What it does | Ledger effect |
| --- | --- | --- |
| `survey` | Fetches the source, decomposes it into components, maps where untrusted data enters each one | populates the v2 survey store |
| `hunt` | Three model families hunt each component in parallel, then a dedup pass folds convergent findings | creates `candidate`s, some `duplicate` |
| `contest` | Prosecution, defense, adjudication | `candidate` → `confirmed` or `rejected` |
| `reproduce` | Resolves the audited commit and latest release, builds and runs the target in a container, drives the path with a control case first, then a benign marker to show the flow reaches the sink; findings that reproduce are then tried against the latest release | `confirmed` → `reproduced`; per-version results and demonstrated effects recorded |
| `report` | Writes the report, stating demonstrated effects and per-version results only as the ledger records them, then verifies every claim in it against the ledger | read-only |

Each stage is a separate taskflow because each is expensive and each ends at a
durable checkpoint. Rerunning `contest` does not re-run `hunt`.

Stage state lives in the ledger rather than in taskflow outputs for a concrete
reason: multi-model tasks do not feed the implicit last-tool-result channel, so
a fan-out across model families has nowhere else to meet. The ledger is that
meeting point, and it happens to also be the thing that survives a crash.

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
