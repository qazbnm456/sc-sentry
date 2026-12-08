"""What rlm-harness 2 (dspy 3.5) changes for sc-sentry, pinned against a stub endpoint on 127.0.0.1.

- The triage request on the wire: the generation cap's field per endpoint dialect, the response
  schema, the pinned temperature, and the digest of what the model reads, which is the request the
  published triage figures were measured with.
- A budgeted call: its own cap on the wire, never above the command's `--max-tokens`, and a timeout
  that is not retried.
- The settings: `RLM_*_LM_KWARGS` reach the models without the keys sc-sentry governs, and a setting
  that cannot be used ends the command with one line and exit 2.
- `explore` end to end on the real sandbox, with dspy's sandbox sub-agents off, and on as the
  control that shows the check can fail.

No model call leaves 127.0.0.1. The sandbox test needs Deno and skips without it; the sandbox may
download Pyodide on its first run.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from sc_sentry import audit, cli, triage
from sc_sentry.briefs import BRIEFS
from sc_sentry.classes import VulnClass

pytestmark = pytest.mark.usefixtures("isolated_dspy")

VAULT = """\
pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
"""

TRIAGE_MESSAGES_SHA256 = "c9c8db18f2c491c137e2d6009b6a79f2c25586357d11067a6c4583c8fc087fcc"
"""The digest of the messages of a triage call for `VAULT` and reentrancy, under the default `json`
adapter over a `base_url` Chat Completions endpoint, as `_digest` computes it. Recorded on
rlm-harness 1.20.0 with dspy 3.4.1, and equal on rlm-harness 2.0.0 with dspy 3.5.0. If it changes,
the model reads something other than what the published triage figures were measured with, and
`docs/benchmark.md` has to say so."""
TRIAGE_SCHEMA_SHA256 = "16f943564666615458cf5860097f23f448da09002784271c5799c9e16b698c63"
"""The digest of the same call's `response_format`, recorded on both stacks the same way."""

VERDICT = {
    "verdicts": {
        "verdicts": [{"id": 1, "instance": True, "confidence": 4, "reasoning": "state after call"}]
    }
}


def _digest(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Stub:
    """A chat-completions endpoint that records each request body and answers with `content`."""

    def __init__(self, content: Callable[[dict[str, Any]], str], delay: float = 0.0) -> None:
        self.bodies: list[dict[str, Any]] = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_: Any) -> None:
                pass

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))))
                stub.bodies.append(body)
                time.sleep(delay)
                data = json.dumps(
                    {
                        "id": "stub",
                        "object": "chat.completion",
                        "created": 0,
                        "model": "stub",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "stop",
                                "message": {"role": "assistant", "content": content(body)},
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 100,
                            "completion_tokens": 20,
                            "total_tokens": 120,
                        },
                    }
                ).encode()
                try:
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass  # the client gave up on a slow answer, which is what a timeout test wants

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def model_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> pytest.MonkeyPatch:
    """A temporary working directory, so no real `.env` is read, and every model setting cleared."""
    monkeypatch.chdir(tmp_path)
    for name in (
        "RLM_MAIN_MODEL",
        "RLM_SUB_MODEL",
        "RLM_BASE_URL",
        "RLM_API_KEY",
        "RLM_ADAPTER",
        "RLM_ENDPOINT_DIALECT",
        "RLM_MAIN_LM_KWARGS",
        "RLM_SUB_LM_KWARGS",
        "RLM_MAX_TOKENS",
        "RLM_NATIVE_REASONING",
        "SC_SENTRY_TEMPERATURE",
    ):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def _stub(
    model_env: pytest.MonkeyPatch, content: Callable[[dict[str, Any]], str], delay: float = 0.0
) -> Iterator[Stub]:
    stub = Stub(content, delay)
    model_env.setenv("RLM_MAIN_MODEL", "probe-model")
    model_env.setenv("RLM_BASE_URL", stub.url)
    model_env.setenv("RLM_API_KEY", "k")
    try:
        yield stub
    finally:
        stub.close()


@pytest.fixture
def verdicts(model_env: pytest.MonkeyPatch) -> Iterator[Stub]:
    yield from _stub(model_env, lambda _: json.dumps(VERDICT))


def _configure() -> None:
    audit.configure_once(max_tokens=None, max_calls=4, max_iterations=6)


class TestTheTriageRequest:
    @pytest.mark.parametrize(
        ("dialect", "cap", "absent"),
        [
            (None, "max_completion_tokens", "max_tokens"),
            ("openai", "max_completion_tokens", "max_tokens"),
            ("vllm", "max_tokens", "max_completion_tokens"),
        ],
    )
    def test_the_cap_goes_out_in_the_dialects_field(
        self,
        verdicts: Stub,
        model_env: pytest.MonkeyPatch,
        dialect: str | None,
        cap: str,
        absent: str,
    ) -> None:
        if dialect is not None:
            model_env.setenv("RLM_ENDPOINT_DIALECT", dialect)
        _configure()
        _, shown, answer = triage.run(VulnClass.REENTRANCY, VAULT, "Vault.sol")
        assert (shown, answer is not None and answer.failed) == (1, None)
        [body] = verdicts.bodies
        assert body[cap] == audit.DEFAULT_MAX_TOKENS
        assert absent not in body
        assert body["response_format"]["type"] == "json_schema"
        assert body["temperature"] == 0.0

    def test_what_the_model_reads_is_what_the_figures_were_measured_with(
        self, verdicts: Stub
    ) -> None:
        _configure()
        triage.run(VulnClass.REENTRANCY, VAULT, "Vault.sol")
        [body] = verdicts.bodies
        assert _digest(body["messages"]) == TRIAGE_MESSAGES_SHA256
        assert _digest(body["response_format"]) == TRIAGE_SCHEMA_SHA256

    @pytest.mark.parametrize(
        ("dialect", "cap"), [(None, "max_completion_tokens"), ("vllm", "max_tokens")]
    )
    def test_a_budgeted_call_sends_its_own_cap(
        self, verdicts: Stub, model_env: pytest.MonkeyPatch, dialect: str | None, cap: str
    ) -> None:
        if dialect is not None:
            model_env.setenv("RLM_ENDPOINT_DIALECT", dialect)
        _configure()
        results = triage.run_budgeted(
            [VulnClass.REENTRANCY], VAULT, budget=triage.Budget(seconds=60, tokens=20_000)
        )
        _, shown, answer = results[VulnClass.REENTRANCY]
        assert shown == 1 and answer is not None and answer.failed is None
        [body] = verdicts.bodies
        assert triage.MIN_COMPLETION_TOKENS <= body[cap] < 20_000


class TestTheCommandsCap:
    def test_bounds_a_budgeted_call_on_the_wire(
        self, verdicts: Stub, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "Vault.sol").write_text(VAULT, encoding="utf-8")
        argv = ["audit", "Vault.sol", "--class", "reentrancy", "--max-tokens", "3000"]
        assert cli.main([*argv, "--budget-tokens", "350000"]) == 0
        [body] = verdicts.bodies
        assert body["max_completion_tokens"] == 3000


class TestABudgetedTimeout:
    @pytest.fixture
    def slow(self, model_env: pytest.MonkeyPatch) -> Iterator[Stub]:
        yield from _stub(model_env, lambda _: json.dumps(VERDICT), delay=3.0)

    def test_is_not_retried(self, slow: Stub) -> None:
        # Without `_no_retries` the stub saw 4 requests over 15 seconds for this one call.
        _configure()
        cli._no_retries()
        started = time.monotonic()
        answer = triage.ask("definition", "#1 x", count=1, config={"timeout": 1.0})
        assert answer.failed is not None
        assert time.monotonic() - started < 2.5
        assert len(slow.bodies) == 1


class TestTheSettings:
    def test_role_kwargs_arrive_without_the_keys_sc_sentry_governs(
        self, model_env: pytest.MonkeyPatch
    ) -> None:
        model_env.setenv("RLM_MAIN_MODEL", "m")
        model_env.setenv(
            "RLM_MAIN_LM_KWARGS",
            json.dumps(
                {
                    "model_type": "chat",
                    "temperature": 0.7,
                    "cache": True,
                    "max_tokens": 5,
                    "max_completion_tokens": 5,
                }
            ),
        )
        model_env.setenv("RLM_SUB_LM_KWARGS", json.dumps({"top_p": 0.5, "temperature": 0.9}))
        model_env.setenv("SC_SENTRY_TEMPERATURE", "0.2")
        cfg = audit.settings(max_tokens=1234, max_calls=9, max_iterations=6, cache=False)
        assert cfg.main_lm_kwargs == {"model_type": "chat", "temperature": 0.2}
        assert cfg.sub_lm_kwargs == {"top_p": 0.5, "temperature": 0.2}
        assert (cfg.max_tokens, cfg.max_llm_calls, cfg.lm_cache) == (1234, 9, False)
        assert cfg.sandbox_sub_agents is False

    def test_check_settings_then_configure_once_keeps_the_real_limits(
        self, model_env: pytest.MonkeyPatch
    ) -> None:
        import dspy
        from rlm_harness import get_config

        model_env.setenv("RLM_MAIN_MODEL", "m")
        model_env.setenv("RLM_BASE_URL", "http://127.0.0.1:9/v1")
        audit.check_settings()
        assert get_config().max_llm_calls == 4
        audit.configure_once(max_tokens=1234, max_calls=9, max_iterations=6, cache=True)
        assert get_config().max_llm_calls == 9
        assert dspy.settings.lm.kwargs["max_tokens"] == 1234
        assert dspy.settings.lm.cache is True

    def test_the_shipped_env_example_loads(self, model_env: pytest.MonkeyPatch) -> None:
        from rlm_harness import RLMConfig

        from sc_sentry import dotenv

        example = Path(__file__).resolve().parents[1] / ".env.example"
        # `dotenv.load` writes to `os.environ` itself, which monkeypatch would not undo.
        with mock.patch.dict(os.environ):
            dotenv.load(example)
            RLMConfig.from_env()


REFUSALS = [
    ({"RLM_ENDPOINT_DIALECT": "bogus"}, "endpoint_dialect"),
    ({"RLM_MAIN_LM_KWARGS": '{"top_k": 20}'}, "top_k"),
    ({"RLM_MAIN_LM_KWARGS": "[1]"}, "RLM_MAIN_LM_KWARGS"),
    ({"SC_SENTRY_TEMPERATURE": "abc"}, "SC_SENTRY_TEMPERATURE"),
    ({"RLM_MAX_TOKENS": "abc"}, "RLM_MAX_TOKENS"),
]


class TestARefusedSetting:
    @pytest.mark.parametrize("flags", [[], ["--max-tokens", "100"]])
    @pytest.mark.parametrize(("env", "named"), REFUSALS)
    def test_ends_the_audit_with_one_line_and_exit_2(
        self,
        model_env: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        env: dict[str, str],
        named: str,
        flags: list[str],
    ) -> None:
        (tmp_path / "Vault.sol").write_text(VAULT, encoding="utf-8")
        model_env.setenv("RLM_MAIN_MODEL", "m")
        model_env.setenv("RLM_BASE_URL", "http://127.0.0.1:9/v1")
        for name, value in env.items():
            model_env.setenv(name, value)
        code = cli.main(["audit", "Vault.sol", "--class", "reentrancy", *flags])
        err = capsys.readouterr().err
        assert code == 2
        assert err.count("\n") == 1 and "Traceback" not in err
        assert err.startswith(cli.REFUSED) and named in err

    @pytest.mark.skipif(
        importlib.util.find_spec("litellm") is not None, reason="litellm is installed"
    )
    def test_a_litellm_route_without_litellm_names_the_extra(
        self, model_env: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "Vault.sol").write_text(VAULT, encoding="utf-8")
        model_env.setenv("RLM_MAIN_MODEL", "vllm/x")
        assert cli.main(["audit", "Vault.sol", "--class", "reentrancy"]) == 2
        err = capsys.readouterr().err
        assert err.count("\n") == 1 and "sc-sentry[litellm]" in err and "vllm/x" in err


SUB_AGENTS = "build sub-agents"
"""Words from dspy 3.5's instructions for sandbox sub-agents, which the planner reads when they are
on."""

SUBMIT = (
    "print(outline())\n"
    "SUBMIT(findings={'findings': [{'start_line': 6, 'end_line': 6, 'quote': 'x', "
    "'reasoning': 'r', 'function': 'withdraw', 'confidence': 4}]})"
)


@pytest.mark.skipif(shutil.which("deno") is None, reason="the sandbox needs Deno")
class TestExploreOnTheSandbox:
    @pytest.fixture
    def planner(self, model_env: pytest.MonkeyPatch) -> Iterator[Stub]:
        yield from _stub(model_env, lambda _: json.dumps({"plan": "look, submit", "code": SUBMIT}))

    def test_a_planner_run_submits_with_sub_agents_off(self, planner: Stub) -> None:
        audit.configure_once(max_tokens=None, max_calls=4, max_iterations=3)
        answer = audit.ask(VAULT, BRIEFS[VulnClass.REENTRANCY])
        assert answer.failed is None, answer.failed
        assert [(p.function, p.start_line) for p in answer.proposals] == [("withdraw", 6)]
        prompt = json.dumps(planner.bodies[0]["messages"])
        assert "You are auditing one Solidity source unit" in prompt
        assert SUB_AGENTS not in prompt

    def test_the_sub_agent_text_appears_only_when_the_pin_is_lifted(
        self, planner: Stub, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The control for the test above: with the pin lifted, the planner prompt carries dspy's
        # sub-agent instructions, so their absence there is the pin's doing and not a string that
        # matches nothing.
        from dataclasses import replace

        pinned = audit.settings
        monkeypatch.setattr(
            audit, "settings", lambda **kw: replace(pinned(**kw), sandbox_sub_agents=True)
        )
        audit.configure_once(max_tokens=None, max_calls=4, max_iterations=3)
        audit.ask(VAULT, BRIEFS[VulnClass.REENTRANCY])
        assert SUB_AGENTS in json.dumps(planner.bodies[0]["messages"])
