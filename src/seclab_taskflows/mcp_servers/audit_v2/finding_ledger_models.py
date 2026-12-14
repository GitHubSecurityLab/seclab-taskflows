# SPDX-FileCopyrightText: GitHub, Inc.
# SPDX-License-Identifier: MIT

"""SQLAlchemy models for the audit v2 finding ledger.

The ledger tracks a finding through an explicit lifecycle:

``candidate`` -> (adversarial contest) -> ``confirmed`` | ``rejected``
``confirmed`` -> (dynamic reproduction at the audited commit) -> ``reproduced``
``candidate`` -> (deduplication) -> ``duplicate``

State is never set directly by a model. It is derived by the backend from
adjudication and reproduction records, so a finding cannot reach a stronger
state than its recorded evidence supports.
"""

from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


# Lifecycle states, ordered weakest to strongest.
STATE_CANDIDATE = "candidate"
STATE_DUPLICATE = "duplicate"
STATE_REJECTED = "rejected"
STATE_CONFIRMED = "confirmed"
STATE_REPRODUCED = "reproduced"

FINDING_STATES = (
    STATE_CANDIDATE,
    STATE_DUPLICATE,
    STATE_REJECTED,
    STATE_CONFIRMED,
    STATE_REPRODUCED,
)

# Contest roles and the positions a role may take.
ROLE_PROSECUTION = "prosecution"
ROLE_DEFENSE = "defense"
ROLE_ADJUDICATION = "adjudication"
CONTEST_ROLES = (ROLE_PROSECUTION, ROLE_DEFENSE, ROLE_ADJUDICATION)

POSITION_EXPLOITABLE = "exploitable"
POSITION_NOT_EXPLOITABLE = "not_exploitable"
POSITION_UNCERTAIN = "uncertain"
CONTEST_POSITIONS = (POSITION_EXPLOITABLE, POSITION_NOT_EXPLOITABLE, POSITION_UNCERTAIN)

# Reproduction outcomes. `not_attempted` exists so a version that was skipped
# says why, instead of being indistinguishable from one nobody thought about.
OUTCOME_REPRODUCED = "reproduced"
OUTCOME_NOT_REPRODUCED = "not_reproduced"
OUTCOME_INCONCLUSIVE = "inconclusive"
OUTCOME_NOT_ATTEMPTED = "not_attempted"
REPRODUCTION_OUTCOMES = (
    OUTCOME_REPRODUCED,
    OUTCOME_NOT_REPRODUCED,
    OUTCOME_INCONCLUSIVE,
    OUTCOME_NOT_ATTEMPTED,
)

# Which version of the target a reproduction attempt ran against. Only the
# audited commit can promote a finding: it is the code every earlier stage
# read. The latest release is recorded so a reader can tell whether shipped
# code is affected, which is a different question from whether the bug is real.
TARGET_AUDITED_COMMIT = "audited_commit"
TARGET_LATEST_RELEASE = "latest_release"
REPRODUCTION_TARGETS = (TARGET_AUDITED_COMMIT, TARGET_LATEST_RELEASE)

# What a reproduction actually demonstrated, as opposed to what the finding
# claims the sink could do. Each recorded effect points at a span of the
# attempt's captured output, so a reader can score impact from what was shown
# without trusting a model's summary of it. This is not a severity rating: it
# records an observation, not a judgement of how much the observation matters.
EFFECT_REACHABILITY_ONLY = "reachability_only"
EFFECT_CRASH = "crash"
EFFECT_RESOURCE_EXHAUSTION = "resource_exhaustion"
EFFECT_READ = "read"
EFFECT_WRITE = "write"
EFFECT_CODE_EXECUTION = "code_execution"
EFFECT_AUTH_BYPASS = "auth_bypass"
DEMONSTRATED_EFFECTS = (
    EFFECT_REACHABILITY_ONLY,
    EFFECT_CRASH,
    EFFECT_RESOURCE_EXHAUSTION,
    EFFECT_READ,
    EFFECT_WRITE,
    EFFECT_CODE_EXECUTION,
    EFFECT_AUTH_BYPASS,
)

# Shortest excerpt accepted as evidence. Anything shorter is likely to occur in
# any output by chance ("ok", "1", "200"), which would let an effect cite
# output that does not show it.
MIN_EFFECT_EXCERPT_CHARS = 8

# Whether a latest release tree was made available for reproduction, and if
# not, why. Set by code that resolved the release, never by a model.
RELEASE_PREPARED = "prepared"
RELEASE_SAME_AS_AUDITED = "same_as_audited"
RELEASE_NONE = "no_release"
RELEASE_UNAVAILABLE = "unavailable"
LATEST_RELEASE_STATUSES = (
    RELEASE_PREPARED,
    RELEASE_SAME_AS_AUDITED,
    RELEASE_NONE,
    RELEASE_UNAVAILABLE,
)

# What an attacker must already have to reach the source. This is half of the
# precondition pair that replaced a severity rating: severity was a single
# label standing in for facts a triager has to re-derive anyway, and nothing
# downstream consumed it. These are the facts.
ACCESS_UNAUTHENTICATED = "unauthenticated"
ACCESS_AUTHENTICATED = "authenticated"
ACCESS_PRIVILEGED = "privileged"
ACCESS_LOCAL = "local"
ACCESS_UNKNOWN = "unknown"

REQUIRED_ACCESS = (
    ACCESS_UNAUTHENTICATED,
    ACCESS_AUTHENTICATED,
    ACCESS_PRIVILEGED,
    ACCESS_LOCAL,
    ACCESS_UNKNOWN,
)

# Whether the path is reachable in the target's default, documented
# configuration. This is the single most decision-relevant bit about a
# finding: a bug reachable only under opt-in configuration is a materially
# different report from one that ships enabled.
REACHABLE_YES = "yes"
REACHABLE_NO = "no"
REACHABLE_UNKNOWN = "unknown"

DEFAULT_REACHABILITY = (REACHABLE_YES, REACHABLE_NO, REACHABLE_UNKNOWN)

# Whether exploitation needs a victim to do something: open a file, follow a
# link, visit a page, run a command. Like the other preconditions this is a
# recorded condition, not a rating. Without it a reader deriving impact has to
# assume no interaction, which overstates client-side and file-format bugs.
INTERACTION_NONE = "none"
INTERACTION_REQUIRED = "required"
INTERACTION_UNKNOWN = "unknown"

USER_INTERACTION = (INTERACTION_NONE, INTERACTION_REQUIRED, INTERACTION_UNKNOWN)


# How much of the upstream context could be fetched. A partial or unavailable
# record still says so, so a reader can tell "no advisories" from "could not
# look".
UPSTREAM_COMPLETE = "complete"
UPSTREAM_PARTIAL = "partial"
UPSTREAM_UNAVAILABLE = "unavailable"
UPSTREAM_STATUSES = (UPSTREAM_COMPLETE, UPSTREAM_PARTIAL, UPSTREAM_UNAVAILABLE)

# Where an advisory was listed: published by the repository itself, or in the
# global advisory database for one of the repository's packages.
ADVISORY_SOURCE_REPOSITORY = "repository"
ADVISORY_SOURCE_GLOBAL = "global"
ADVISORY_SOURCES = (ADVISORY_SOURCE_REPOSITORY, ADVISORY_SOURCE_GLOBAL)

# Why a finding is recorded as already public. `cwe_and_location` is the
# ledger's own match: a recorded advisory shares a CWE with the finding and
# names one of its paths or functions. `adjudicator` is a link the adjudicator
# made to an advisory id the ledger checked was in the recorded list.
PUBLIC_BASIS_CWE_AND_LOCATION = "cwe_and_location"
PUBLIC_BASIS_ADJUDICATOR = "adjudicator"


class Finding(Base):
    """A single candidate or confirmed vulnerability in a repository."""

    __tablename__ = "finding"

    id: Mapped[int] = mapped_column(primary_key=True)
    repo: Mapped[str]
    component: Mapped[str]
    title: Mapped[str]
    vuln_class: Mapped[str]
    language: Mapped[str] = mapped_column(default="")
    # Taint-style triple describing the claimed issue.
    source: Mapped[str] = mapped_column(Text, default="")
    sink: Mapped[str] = mapped_column(Text, default="")
    flow: Mapped[str] = mapped_column(Text, default="")
    # JSON-encoded list of "path:line" strings.
    locations: Mapped[str] = mapped_column(Text, default="[]")
    hypothesis: Mapped[str] = mapped_column(Text, default="")
    # Comma-separated model labels. More than one means independent hunters
    # converged on the same path, which is a meaningful prior.
    proposed_by: Mapped[str] = mapped_column(default="")
    state: Mapped[str] = mapped_column(default=STATE_CANDIDATE)
    # Preconditions, set when the finding is resolved. Recorded as facts rather
    # than compressed into a rating, because the downstream consumer needs to
    # know *when* the path is reachable, not how bad someone thought it was.
    required_access: Mapped[str] = mapped_column(default="")
    required_config: Mapped[str] = mapped_column(Text, default="")
    default_reachable: Mapped[str] = mapped_column(default="")
    user_interaction: Mapped[str] = mapped_column(default="")
    # JSON-encoded list of "CWE-nnn" strings, most specific first.
    cwe: Mapped[str] = mapped_column(Text, default="[]")
    disposition_reason: Mapped[str] = mapped_column(Text, default="")
    # Code citation ids the adjudication rests on: the guard or trust boundary
    # behind a rejection or a narrowing. JSON list.
    adjudication_citations: Mapped[str] = mapped_column(Text, default="[]")
    # Advisories that already cover this finding, as a JSON list of
    # {"advisory_id", "cve_id", "url", "basis", "matched_on"}. Only the ledger
    # writes it, from the recorded upstream advisories.
    already_public: Mapped[str] = mapped_column(Text, default="[]")
    # The project's own security statements the adjudication rests on, as a
    # JSON list of {"statement_id", "path", "heading", "start_line",
    # "end_line", "excerpt"}, copied from the survey store when the
    # adjudicator's reference was checked.
    documented_by_design: Mapped[str] = mapped_column(Text, default="[]")
    # Set when this finding was folded into another as a duplicate.
    duplicate_of: Mapped[int | None] = mapped_column(Integer, default=None, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    def __repr__(self):
        return (
            f"<Finding(id={self.id}, repo={self.repo}, component={self.component}, "
            f"vuln_class={self.vuln_class}, state={self.state}, "
            f"default_reachable={self.default_reachable}, title={self.title})>"
        )


class ContestVerdict(Base):
    """One role's position on a finding during adversarial validation."""

    __tablename__ = "contest_verdict"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id = Column(Integer, ForeignKey("finding.id", ondelete="CASCADE"))
    repo: Mapped[str]
    role: Mapped[str]
    model: Mapped[str] = mapped_column(default="")
    position: Mapped[str]
    rationale: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    def __repr__(self):
        return (
            f"<ContestVerdict(id={self.id}, finding_id={self.finding_id}, role={self.role}, "
            f"position={self.position}, model={self.model})>"
        )


class ReproductionAttempt(Base):
    """A dynamic attempt to show a finding's flow reaching its sink inside a sandboxed container."""

    __tablename__ = "reproduction_attempt"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id = Column(Integer, ForeignKey("finding.id", ondelete="CASCADE"))
    repo: Mapped[str]
    model: Mapped[str] = mapped_column(default="")
    harness: Mapped[str] = mapped_column(Text, default="")
    outcome: Mapped[str]
    # Output as typed in by the model. Only attempts recorded before output
    # was captured in code have it; it is kept for reading and is never
    # accepted as evidence.
    observed: Mapped[str] = mapped_column(Text, default="")
    # Capture ids by role, as JSON {"control": [...], "marker": [...],
    # "setup": [...]}. Each id names a row the reproduction shell wrote to the
    # capture store when the command ran.
    captures: Mapped[str] = mapped_column(Text, default="{}")
    # True when the evidence is captures recorded by code. False for attempts
    # from before that, whose output was typed in by a model.
    code_captured: Mapped[bool] = mapped_column(default=False)
    # The model's explanation: where it stopped, why a version was skipped.
    notes: Mapped[str] = mapped_column(Text, default="")
    target: Mapped[str] = mapped_column(default=TARGET_AUDITED_COMMIT)
    # Commit or tag the attempt ran against, filled in from the recorded
    # target versions rather than taken from the model.
    version_ref: Mapped[str] = mapped_column(default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    def __repr__(self):
        return (
            f"<ReproductionAttempt(id={self.id}, finding_id={self.finding_id}, "
            f"target={self.target}, outcome={self.outcome}, model={self.model})>"
        )


class ReproductionEffect(Base):
    """One effect a reproduction demonstrated, backed by a span of its captured output.

    The evidence is stored as a span of one capture's stdout or stderr, not as
    a separate string, so it cannot say anything the captured output does
    not. Effects recorded before captures existed have no ``capture_id`` and
    span the attempt's ``observed`` text instead.
    """

    __tablename__ = "reproduction_effect"

    id: Mapped[int] = mapped_column(primary_key=True)
    attempt_id = Column(Integer, ForeignKey("reproduction_attempt.id", ondelete="CASCADE"))
    finding_id = Column(Integer, ForeignKey("finding.id", ondelete="CASCADE"))
    effect: Mapped[str]
    capture_id: Mapped[str] = mapped_column(default="")
    stream: Mapped[str] = mapped_column(default="")
    excerpt_start: Mapped[int]
    excerpt_end: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    def __repr__(self):
        return (
            f"<ReproductionEffect(id={self.id}, attempt_id={self.attempt_id}, "
            f"effect={self.effect}, span={self.excerpt_start}:{self.excerpt_end})>"
        )


class TargetVersion(Base):
    """The versions of a repository that reproduction runs against.

    One row per repository, written by the code that fetched the source and
    resolved the latest release. Attempts take their ``version_ref`` from here,
    so the commit or tag a result is reported against is never model-supplied.
    """

    __tablename__ = "target_version"

    repo: Mapped[str] = mapped_column(primary_key=True)
    audited_commit: Mapped[str] = mapped_column(default="")
    latest_release_tag: Mapped[str] = mapped_column(default="")
    latest_release_commit: Mapped[str] = mapped_column(default="")
    latest_release_status: Mapped[str] = mapped_column(default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    def __repr__(self):
        return (
            f"<TargetVersion(repo={self.repo}, audited_commit={self.audited_commit}, "
            f"latest_release_tag={self.latest_release_tag}, "
            f"latest_release_status={self.latest_release_status})>"
        )


class UpstreamContext(Base):
    """What was already public about a repository when it was audited.

    One row per repository, written by code that queried the advisory APIs
    during the survey. Models can read it and never write it: a finding is
    only treated as already public on the strength of what is recorded here.
    """

    __tablename__ = "upstream_context"

    repo: Mapped[str] = mapped_column(primary_key=True)
    # The audited commit, resolved to a full SHA when the API could be
    # reached, so report permalinks can be pinned to it.
    audited_commit: Mapped[str] = mapped_column(default="")
    status: Mapped[str] = mapped_column(default=UPSTREAM_UNAVAILABLE)
    reason: Mapped[str] = mapped_column(Text, default="")
    # JSON list of {"ecosystem", "name", "manifest"} the advisories were looked up for.
    packages: Mapped[str] = mapped_column(Text, default="[]")
    latest_release_tag: Mapped[str] = mapped_column(default="")
    latest_release_commit: Mapped[str] = mapped_column(default="")
    latest_release_published_at: Mapped[str] = mapped_column(default="")
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class UpstreamAdvisory(Base):
    """A published, non-withdrawn advisory that applies to the audited repository.

    Advisory severity and scores are deliberately not stored. The ledger
    records no severity for its own findings, and copying one in from an
    advisory would bring the rating back through a side door.
    """

    __tablename__ = "upstream_advisory"

    id: Mapped[int] = mapped_column(primary_key=True)
    repo: Mapped[str] = mapped_column(index=True)
    advisory_id: Mapped[str]
    cve_id: Mapped[str] = mapped_column(default="")
    # JSON list drawn from ADVISORY_SOURCES.
    sources: Mapped[str] = mapped_column(Text, default="[]")
    url: Mapped[str] = mapped_column(default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    # JSON lists.
    cwes: Mapped[str] = mapped_column(Text, default="[]")
    packages: Mapped[str] = mapped_column(Text, default="[]")
    vulnerable_functions: Mapped[str] = mapped_column(Text, default="[]")
    published_at: Mapped[str] = mapped_column(default="")


class FindingCluster(Base):
    """Distinct findings that share one defect, so one fix would close them all.

    A model proposes a cluster; the ledger checks every member exists, belongs
    to the repo, is confirmed or reproduced and is in no other cluster. A
    cluster never changes a member's state: it only says that reproducing the
    representative stands for variants with the same preconditions, and that
    the report should present them as one defect.
    """

    __tablename__ = "finding_cluster"

    id: Mapped[int] = mapped_column(primary_key=True)
    repo: Mapped[str] = mapped_column(index=True)
    root_cause: Mapped[str] = mapped_column(Text)
    fix: Mapped[str] = mapped_column(Text)
    representative_id: Mapped[int]
    model: Mapped[str] = mapped_column(default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class ClusterMember(Base):
    """One finding's membership in a cluster. A finding is in at most one."""

    __tablename__ = "cluster_member"

    id: Mapped[int] = mapped_column(primary_key=True)
    cluster_id = Column(Integer, ForeignKey("finding_cluster.id", ondelete="CASCADE"))
    finding_id: Mapped[int] = mapped_column(unique=True)
    repo: Mapped[str] = mapped_column(index=True)


class CodeCitation(Base):
    """A range of audited source the ledger read itself, for a pinned permalink.

    Written by `cite_code` from the fetched archive of the audited commit, so
    the path, line range and text a report links to are what that commit
    contains, not what a model typed.
    """

    __tablename__ = "code_citation"

    id: Mapped[int] = mapped_column(primary_key=True)
    repo: Mapped[str] = mapped_column(index=True)
    path: Mapped[str]
    start_line: Mapped[int]
    end_line: Mapped[int]
    commit: Mapped[str]
    text: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


class AuditReport(Base):
    """A report that passed the deterministic check when it was submitted."""

    __tablename__ = "audit_report"

    id: Mapped[int] = mapped_column(primary_key=True)
    repo: Mapped[str] = mapped_column(index=True)
    source: Mapped[str] = mapped_column(Text)
    rendered: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


# How the offline dependency cache for one ecosystem came out.
DEPS_FETCHED = "fetched"
DEPS_PARTIAL = "partial"
DEPS_FAILED = "failed"
DEPS_UNSUPPORTED = "unsupported"
DEPENDENCY_STATUSES = (DEPS_FETCHED, DEPS_PARTIAL, DEPS_FAILED, DEPS_UNSUPPORTED)


class DependencyFetch(Base):
    """One ecosystem's dependency pre-fetch for one version of the target.

    Written by the code that ran the fetch, never by a model, so the report
    can say exactly which dependencies reproduction had and which it lacked.
    """

    __tablename__ = "dependency_fetch"

    id: Mapped[int] = mapped_column(primary_key=True)
    repo: Mapped[str] = mapped_column(index=True)
    target: Mapped[str]
    ecosystem: Mapped[str]
    status: Mapped[str]
    # Whether versions came from a lockfile rather than being resolved at fetch time.
    pinned: Mapped[bool] = mapped_column(default=False)
    # JSON list of the manifest and lockfile paths the fetch read.
    manifests: Mapped[str] = mapped_column(Text, default="[]")
    reason: Mapped[str] = mapped_column(Text, default="")
    # "default" or "configured"; the configured URL itself is never stored.
    registry: Mapped[str] = mapped_column(default="default")
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)


# What citing code showed about a trust claim.
CLAIM_VERIFIED = "verified"
CLAIM_CONTRADICTED = "contradicted"
CLAIM_STATUSES = (CLAIM_VERIFIED, CLAIM_CONTRADICTED)


class TrustClaimAnnotation(Base):
    """A model's verdict on a trust claim, recorded only with code citations.

    The claim itself lives in the survey store and is written by code. This
    records whether the code bears it out; the most recent annotation of a
    claim is the one that stands.
    """

    __tablename__ = "trust_claim_annotation"

    id: Mapped[int] = mapped_column(primary_key=True)
    repo: Mapped[str] = mapped_column(index=True)
    claim_id: Mapped[int]
    status: Mapped[str]
    # JSON list of code citation ids.
    citation_ids: Mapped[str] = mapped_column(Text, default="[]")
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)
