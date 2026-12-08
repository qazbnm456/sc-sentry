"""The harness: one Solidity file and the classes asked for, each answered in one of three modes.

What it does beyond asking a model to "find bugs", each for a measured reason:

- **A class with no candidate sites costs nothing.** `sc_sentry.checks` finds where a class could
  be, and a class with no candidates in the file is never asked about. That is cheaper, and it is
  the only way to avoid an invented finding.
- **The planner in `explore` holds tools** (`sites.py`). A planner given a prose instruction and
  the source as a string ran for 171 seconds and produced nothing, because it had nothing to plan
  with.
- **Findings are ordered by the model's own confidence**, which is kept on each finding, so
  whoever reads the report can cut it where they like.
- **Every finding is screened by its class's definition** (`checks.rejects`). A rejected finding
  is kept in the report with the reason and never dropped, because a reader deciding whether the
  screen is too strict needs to see what it took.

The model comes from the environment (`RLM_*`, see `.env.example`), because here there is nothing
else to ask: this is the whole run.
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sc_sentry.briefs import BRIEFS
from sc_sentry.checks import CHECKS, parse
from sc_sentry.classes import VulnClass
from sc_sentry.sites import tools_for
from sc_sentry.task import Proposal, Proposals, audit_task

if TYPE_CHECKING:
    from rlm_harness import RLMConfig

    from sc_sentry.triage import Budget

__all__ = [
    "Answer",
    "ClassResult",
    "Finding",
    "Report",
    "SettingsError",
    "ask",
    "audit",
    "check_settings",
    "configure_once",
    "max_tokens_in_force",
    "settings",
    "usage_of",
]


@dataclass(frozen=True, slots=True)
class Answer:
    """One planner run: its proposals, most confident first, and what it cost."""

    proposals: tuple[Proposal, ...]
    tokens: int
    seconds: float
    failed: str | None = None
    usage: tuple[tuple[str, int, int], ...] = ()
    """Each language model the run reached, as `(model, calls, tokens)`.

    `tokens` is their sum. The rows are kept apart because a planner and its sub-model are different
    models with different costs, and a figure that adds them cannot say which one a change made
    cheaper. A provider that reports no usage leaves this empty, and `tokens` is then zero.
    """


@dataclass(frozen=True, slots=True)
class Finding:
    """One cited defect, and whether the class definition let it stand."""

    vuln: VulnClass
    file: str
    start_line: int
    end_line: int
    function: str | None
    contract: str | None
    quote: str
    reasoning: str
    confidence: int
    rejected: str | None = None
    """What the class definition did not find established at these lines, or `None` when the
    finding stands."""
    origin: str = "model"
    """`static` for a candidate the harness cited without a model, `model` for one a
    planner proposed. Whoever reads a report should be able to tell which they hold."""


@dataclass(frozen=True, slots=True)
class ClassResult:
    vuln: VulnClass
    candidates: int
    asked: bool
    findings: tuple[Finding, ...] = ()
    tokens: int = 0
    seconds: float = 0.0
    failed: str | None = None


@dataclass(frozen=True, slots=True)
class Report:
    file: str
    model: str
    results: tuple[ClassResult, ...] = field(default_factory=tuple)

    @property
    def findings(self) -> tuple[Finding, ...]:
        return tuple(f for r in self.results for f in r.findings)


_CONFIGURED = False
_MAX_TOKENS: int | None = None

DEFAULT_MAX_TOKENS = 32_768
"""Generous, because a reasoning model's chain of thought and its structured answer share one cap,
and a turn that overruns it is cut off mid-JSON."""

OWNED_LM_KEYS = frozenset({"temperature", "cache", "max_tokens", "max_completion_tokens"})
"""Keys removed from `RLM_MAIN_LM_KWARGS` and `RLM_SUB_LM_KWARGS`, because sc-sentry's own settings
govern them: the temperature pin, `--cache`, and the generation cap (`--max-tokens`, under either of
its names). rlm-harness lets a role's kwargs override `cache` and the cap, so without this a
`{"cache": true}` there would turn the cache on without the warning `--cache` prints, and a cap
there would disagree with the one a budgeted triage call sets and fail every such call."""


class SettingsError(Exception):
    """Raised when the model settings in the environment cannot be used, with the reason as its
    message.

    Raised before any model is called, so a command can end with one line instead of a traceback,
    and an adapter can end its import instead of failing every unit.
    """


def resolve_max_tokens(given: int | None) -> int:
    if given is not None:
        return given
    env = os.environ.get("RLM_MAX_TOKENS", "").strip()
    return int(env) if env else DEFAULT_MAX_TOKENS


def max_tokens_in_force() -> int:
    """The per-call generation cap of this process: what `configure_once` set, `--max-tokens`
    included, or what it would set from the environment before it has run."""
    return _MAX_TOKENS if _MAX_TOKENS is not None else resolve_max_tokens(None)


def _own_numbers() -> float:
    """Check sc-sentry's numeric variables, naming the one that is wrong, and return the
    temperature.

    `RLM_MAX_TOKENS` is checked here whatever `--max-tokens` says, because rlm-harness parses it as
    well, with an error that does not name it.
    """
    raw = os.environ.get("SC_SENTRY_TEMPERATURE", "0.0")
    try:
        temperature = float(raw)
    except ValueError:
        raise SettingsError(f"SC_SENTRY_TEMPERATURE must be a number, not {raw!r}") from None
    cap = os.environ.get("RLM_MAX_TOKENS", "").strip()
    if cap:
        try:
            int(cap)
        except ValueError:
            raise SettingsError(f"RLM_MAX_TOKENS must be an integer, not {cap!r}") from None
    return temperature


def settings(
    *, max_tokens: int | None, max_calls: int, max_iterations: int, cache: bool = False
) -> RLMConfig:
    """The rlm-harness configuration for a run: models and endpoint from the environment, limits
    from the arguments. Builds no model and calls nothing.

    Caching is off by default, because dspy caches on disk and a cached answer comes back in two
    seconds having spent zero tokens, which makes the cost figure describe a different run.
    `cache=True` is for iterating on everything downstream of the model, where the cached answer is
    exactly what is wanted.

    `max_tokens=None` means `RLM_MAX_TOKENS` if set, else `DEFAULT_MAX_TOKENS`: an explicit flag
    wins over the environment, and the environment over ours.

    `RLM_MAIN_LM_KWARGS` and `RLM_SUB_LM_KWARGS` reach their models without the keys in
    `OWNED_LM_KEYS`. Raises `SettingsError` for a value rlm-harness or sc-sentry refuses.
    """
    from dataclasses import replace

    from rlm_harness import RLMConfig

    temperature = _own_numbers()
    try:
        env = RLMConfig.from_env()
    except (ValueError, TypeError) as refused:
        raise SettingsError(str(refused)) from refused

    def role(kwargs: dict[str, Any] | None) -> dict[str, Any]:
        # Temperature is pinned on both roles. Unpinned, it is the server's default (typically 1.0),
        # and two runs over one file are two samples of an unrecorded distribution. It is set here
        # and not on `dspy.settings.lm`, which holds the main LM alone and would leave the sub LM
        # that `explore` calls unpinned.
        kept = {k: v for k, v in (kwargs or {}).items() if k not in OWNED_LM_KEYS}
        return {**kept, "temperature": temperature}

    try:
        return replace(
            env,
            main_lm_kwargs=role(env.main_lm_kwargs),
            sub_lm_kwargs=role(env.sub_lm_kwargs),
            # The per-LM flag gates dspy's store, so `configure_cache` alone caches nothing. This
            # carries the switch to both roles.
            lm_cache=cache,
            # Sub-agents are off. On dspy 3.5, code in the sandbox could otherwise build sub-agents
            # that run on the host, charge `max_llm_calls` and are handed this task's tools, so the
            # budget and the tool boundary would no longer be this harness's. With them off,
            # rlm-harness does not give the sandbox dspy either.
            sandbox_sub_agents=False,
            max_tokens=resolve_max_tokens(max_tokens),
            max_llm_calls=max_calls,
            max_iterations=max_iterations,
            # Without retries, 4 of 64 calls failed as "Failed to produce a valid 'findings' after 1
            # attempts". That is reasoning-model truncation: the chain of thought and the structured
            # answer share one `max_tokens`, and a turn that overruns it is cut off mid-JSON.
            max_retries=3,
        )
    except (ValueError, TypeError) as refused:
        raise SettingsError(str(refused)) from refused


def _apply(cfg: RLMConfig, *, cache: bool) -> None:
    """Hand `cfg` to rlm-harness, which builds the models and refuses what they could not send."""
    import dspy
    from rlm_harness import configure

    dspy.configure_cache(enable_disk_cache=cache, enable_memory_cache=cache)
    try:
        configure(cfg)
    except (ValueError, ImportError, TypeError) as refused:
        raise SettingsError(str(refused)) from refused


def configure_once(
    *, max_tokens: int | None, max_calls: int, max_iterations: int, cache: bool = False
) -> None:
    """`settings(...)` applied, once per process. Raises `SettingsError` if it is refused."""
    global _CONFIGURED, _MAX_TOKENS
    if _CONFIGURED:
        return
    cfg = settings(
        max_tokens=max_tokens, max_calls=max_calls, max_iterations=max_iterations, cache=cache
    )
    _apply(cfg, cache=cache)
    _MAX_TOKENS = cfg.max_tokens
    _CONFIGURED = True


def check_settings() -> None:
    """Refuse unusable model settings now, before any unit is audited. Raises `SettingsError`.

    It applies the settings with the default limits and leaves the process unconfigured, so the
    first `configure_once` replaces them with the real limits. When the process is already
    configured it does nothing, because applying the defaults then would replace the limits a
    command has set.
    """
    if _CONFIGURED:
        return
    _apply(settings(max_tokens=None, max_calls=4, max_iterations=6), cache=False)


def usage_of(
    usage_data: Mapping[str, Sequence[Mapping[str, Any]]],
) -> tuple[tuple[str, int, int], ...]:
    """dspy's usage tracker as `(model, calls, tokens)` rows."""
    return tuple(
        (
            str(model),
            len(calls),
            sum(
                int(call.get("total_tokens") or 0)
                or (int(call.get("prompt_tokens") or 0) + int(call.get("completion_tokens") or 0))
                for call in calls
            ),
        )
        for model, calls in usage_data.items()
    )


def ask(source: str, brief: str) -> Answer:
    """One planner run for one class on one file. Never raises."""
    import dspy

    task = audit_task(source, tools_for(source))
    started = time.monotonic()
    usage_data: Mapping[str, Sequence[Mapping[str, Any]]] = {}
    try:
        with dspy.track_usage() as tracker:
            try:
                result = task.run(brief=brief, source=source)
            finally:
                # Read on failure as well. A call that raised was still made and what it spent
                # is spent, and a cost that counted only successes would let a sweep that kept
                # failing report that it cost nothing.
                usage_data = dict(getattr(tracker, "usage_data", {}))
    except Exception as failure:
        usage = usage_of(usage_data)
        return Answer(
            proposals=(),
            tokens=sum(tokens for _, _, tokens in usage),
            seconds=time.monotonic() - started,
            failed=f"{type(failure).__name__}: {failure}",
            usage=usage,
        )
    usage = usage_of(usage_data)
    proposals = (
        result.findings if isinstance(result, Proposals) else getattr(result, "findings", [])
    )
    ordered = sorted(proposals, key=lambda p: -getattr(p, "confidence", 3))
    return Answer(
        proposals=tuple(ordered),
        tokens=sum(tokens for _, _, tokens in usage),
        seconds=time.monotonic() - started,
        usage=usage,
    )


MODES = ("triage", "explore", "static")

DEFAULT_STATIC_LIMIT = 9
"""How many findings a class keeps per file without a model: the benchmark's default cap."""


def audit(
    source: str,
    path: str,
    classes: Iterable[VulnClass] | None = None,
    *,
    mode: str = "triage",
    limit: int | None = DEFAULT_STATIC_LIMIT,
    sent: int = 20,
    budget: Budget | None = None,
    withdraw: bool = False,
) -> Report:
    """Audit one file for each class asked (every class by default).

    `mode` is how a class is answered:

    - `explore`: a planner with tools investigates and cites what it finds.
    - `triage`: the harness's candidate functions go to the model in one call, which decides
      which are instances. The citations are the code's, and the report keeps every
      candidate, the model's picks first. At most `sent` go to the model. With a `budget`,
      the file's classes share it: their calls run one after another, and a class the budget
      does not cover keeps its static order. Candidates the model ruled out stay in the report
      below the rest, and `withdraw` marks them rejected instead.
    - `static`: no model. The candidate functions are the findings, likeliest first.

    Both of the last two keep at most `limit` findings for a class.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}, not {mode!r}")
    from sc_sentry import triage

    wanted = list(classes) if classes is not None else list(VulnClass)
    parsed = parse(source)
    results: list[ClassResult] = []
    budgeted = (
        triage.run_budgeted(wanted, source, sent=sent, budget=budget)
        if mode == "triage" and budget is not None and budget.bounded
        else None
    )
    for vuln in wanted:
        check = CHECKS[vuln]
        candidates = check.find(source)
        if not candidates:
            results.append(ClassResult(vuln=vuln, candidates=0, asked=False))
            continue
        if mode == "triage":
            entries, shown, triaged = (
                budgeted[vuln]
                if budgeted is not None
                else triage.run(vuln, source, path, sent=sent)
            )
            answer_t = triaged or triage.TriageAnswer(verdicts={}, tokens=0, seconds=0.0)
            results.append(
                ClassResult(
                    vuln=vuln,
                    candidates=len(candidates),
                    asked=shown > 0,
                    findings=triage.triage_findings(
                        vuln, source, path, entries, shown, answer_t, limit=limit, withdraw=withdraw
                    ),
                    tokens=answer_t.tokens,
                    seconds=answer_t.seconds,
                    failed=answer_t.failed,
                )
            )
            continue
        if mode == "static":
            from sc_sentry.static import static_findings

            results.append(
                ClassResult(
                    vuln=vuln,
                    candidates=len(candidates),
                    asked=False,
                    findings=static_findings(vuln, source, path, limit=limit),
                )
            )
            continue
        answer = ask(source, BRIEFS[vuln])
        spans = [candidate.span for candidate in candidates]
        findings = tuple(
            Finding(
                vuln=vuln,
                file=path,
                start_line=p.start_line,
                end_line=max(p.end_line, p.start_line),
                function=p.function,
                contract=p.contract,
                quote=p.quote,
                reasoning=p.reasoning,
                confidence=p.confidence,
                rejected=check.rejects(parsed, spans, p.start_line, max(p.end_line, p.start_line)),
            )
            for p in answer.proposals
        )
        results.append(
            ClassResult(
                vuln=vuln,
                candidates=len(candidates),
                asked=True,
                findings=findings,
                tokens=answer.tokens,
                seconds=answer.seconds,
                failed=answer.failed,
            )
        )
    return Report(file=path, model=os.environ.get("RLM_MAIN_MODEL", ""), results=tuple(results))
