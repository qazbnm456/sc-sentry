# Development

## Three defaults that are measurements, not taste

- **The model cache is off.** dspy caches on disk, and a cached answer comes back in two seconds having spent zero tokens, so a sweep that re-ran a pair would report a cost of nothing. `--cache` turns it on for iterating on everything downstream of the model, and prints that the cost column then means nothing.
- **Temperature is pinned to 0.0** for the main model and the sub model alike (`SC_SENTRY_TEMPERATURE` overrides it). Unpinned means the server's default, often 1.0, and two runs of one harness over one unit are then two samples of an unrecorded distribution, so comparing them measures the sampler.
- **`max_retries=3`.** In 4 of 64 calls the adapter could not parse the reply. That is reasoning-model truncation, where the chain of thought and the structured answer share one `max_tokens`, and it looks like a model that cannot follow a schema, which calls for a different fix.

## The model stack

sc-sentry runs on rlm-harness 2, which runs on dspy 3.5. The model settings are rlm-harness's own `RLM_*` variables, read from `.env` or the environment, and `.env.example` lists the ones that matter here.

- **The engine.** A model behind `RLM_BASE_URL` is called through dspy's native engine, not litellm, which dspy no longer installs. `RLM_ENDPOINT_DIALECT` names the kind of server at that address, which decides how a request is written. The default, `openai`, sends the generation cap as `max_completion_tokens`, and a server that ignores that field needs `vllm`, which sends `max_tokens`. The other values are `ollama`, `openrouter`, `groq` and `together_ai`.
- **The litellm route.** A model string dspy's native engine cannot route, such as `vllm/<id>` with no `RLM_BASE_URL`, needs dspy's litellm engine, which `pip install 'sc-sentry[litellm]'` installs. An option the native engine would not send, such as `extra_body` or `top_k`, needs the same extra and `"engine": "litellm"` in the role's kwargs.
- **Options for each model.** `RLM_MAIN_LM_KWARGS` and `RLM_SUB_LM_KWARGS` are JSON objects passed to the main and the sub model. sc-sentry removes `temperature`, `cache`, `max_tokens` and `max_completion_tokens` from them, because the temperature pin, `--cache` and `--max-tokens` govern those, and a cap given there would disagree with the one a budgeted triage call sets.
- **The routes that were measured.** The published model figures are for the default `json` adapter over a `base_url` Chat Completions endpoint. `RLM_ADAPTER=default` is dspy's XMLAdapter, and an `openai/` or `azure/` model with no `RLM_BASE_URL` goes to the Responses API unless the role's kwargs hold `"model_type": "chat"`. `RLM_NATIVE_REASONING` is off by default, and turned on it changes what `explore`'s planner reads. [Which versions the model figures hold for](benchmark.md#which-versions-the-model-figures-hold-for) says what was compared.
- **Refused settings end the command.** rlm-harness refuses at startup what it could not send, and sc-sentry checks its own `SC_SENTRY_TEMPERATURE` and `RLM_MAX_TOKENS` by name, so `sc-sentry audit` and `sc-sentry-contract-assay run` print one line and exit with 2 before any file is audited. The adapter's caller makes the same check when it is imported, so `contract-assay run --model-caller` ends with one line instead of recording every unit as a transport failure. The other numeric `RLM_*` variables rlm-harness reads, such as `RLM_MAX_LLM_CALLS` or `RLM_REQUEST_TIMEOUT`, are refused the same way, with rlm-harness's own message, which does not name the variable.
- **Sandbox sub-agents stay off.** On dspy 3.5, code in `explore`'s sandbox could otherwise build sub-agents that run on the host, spend the call budget and hold the task's tools, so sc-sentry turns them off whatever `RLM_SANDBOX_SUB_AGENTS` says.

## Editing a class

A class has two places to change. The finder is `candidates/<class>.py`, and the skill is `skills/<class>/SKILL.md`. A change to a finder moves recall, because a defect the finder does not offer cannot be found, and a change to a skill moves what the model rules out. The sections of a skill that decide the score are **what is not an instance** (precision) and, in `explore`, **how to cite**.

Develop a finder against the public corpus and nothing else, and split it by repository as in [The figure is a fit](benchmark.md#the-figure-is-a-fit), because a finder fitted to a record's own location measures how well it was fitted. Record which run file a figure came from, because a figure without its run cannot be reproduced.
