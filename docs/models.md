# Models: routes, budgets, and prices

This page is for task authors whose roles use models, and for operators who configure upstreams. A workflow's model route says which APIs and models a role can use. The operator configures the upstream that serves each model, its prices, and its key.

![The harness sends a request to sandboxd. The driver checks the model and budget, records the exchange, and sends the request upstream with the upstream's key.](figures/model-route.svg)

## Harnesses

The task repository owns its harness adapters and version pins. To migrate a task that loads `@pumpkin//harness/…`, copy the adapters you use from `examples/harness/` into `harness/` beside your `PUMPKIN.star`, including each adapter's `layer/` directory. Pi, Qwen Code and ZCode also need `harness/node/`. Change loads and image contexts to start with `//harness/`. For example, the [Codex task](../examples/codex/task.star) uses `load("//harness/codex/codex.star", "codex")`.

## A route

List the route's entries under the role's `egress.model`. The [Codex harness](../examples/harness/codex/codex.star) lets its agent use the model that the workflow selects, through the Responses API.

<!-- include: examples/harness/codex/codex.star#model-route -->

<!-- prettier-ignore -->
```python
"egress": {"model": [{
    "api": "responses",
    "models": [model],
    "request_headers": _REQUEST_HEADERS,
    "response_headers": _RESPONSE_HEADERS,
}]},
```

<!-- endinclude -->

Choose an `api` from the schema's [`Api` values](../crates/schema/src/ir.rs). Several entries may use the same API, but each model can appear only once per API. If a request names an unavailable model, the route lists the allowed models for that API.

The route refuses requests that use provider-side state, run provider-side tools, or ask the model provider to fetch external URLs.

Each API passes its own headers. Use `request_headers` to forward additional headers upstream and `response_headers` to pass others back to the code in the sandbox. `pumpkin check` refuses names that it knows carry a credential, select an account, or sign a request, such as `authorization`. It cannot know every such header, so keep any it misses off the lists.

Inside the sandbox, a harness sends requests without a key to `MODEL_URL`, the endpoint that `sandboxd` serves.

## A budget

Set `budget.microusd` in millionths of a US dollar. For example, `15 * USD` gives the role $15 to spend across all models in that entry. Omit `budget` to leave the entry unbounded.

Pumpkin charges the tokens each response reports, including usage received before a stream was cut short, at the prices in the machine's configuration. A run needs prices for every token kind of every budgeted model. `pumpkin check` also checks those prices when it finds a configuration at `--config` or `~/.config/pumpkin/pumpkin.toml`.

Once recorded spend reaches the budget, later requests through that entry get HTTP 400 with the entry's model names. Other entries remain available. Requests already in flight are still answered, so spend can pass the budget. A response that reports no usage adds nothing, so a budget never caps an upstream that doesn't report usage.

In the `pumpkin wait` summary, each `budget <role> (<models>)` line compares spend with the entry's budget.

## Upstreams and prices

For each upstream, add an `[upstreams.<name>]` table to the machine's configuration. Give its base URL and the path to its key file. For each model, map the workflow's name to the upstream's name and set `usd_per_mtok`, its price in US dollars per million tokens of each kind. Run `pumpkin help config` for the keys and an example.

A read from a model provider can wait 300 seconds by default. If a model goes quiet while producing a response, you can allow longer gaps by setting `idle_read_timeout_seconds = 600` in its upstream table. For a controller run, set it on the machine that submits the run. The setting applies to every model on that upstream. The request deadline and cancellation still apply.

In `log.jsonl`, look for `"kind":"idle_read"` and the configured number of seconds in the answer's cut reason. If the agent itself gives up sooner, increasing this setting won't extend the agent's wait.

The driver reads the key and adds it to admitted requests. See the [record](record.md) for exchanges and the prices in effect at startup.

`pumpkin run` reads each upstream's key file as it starts a run, and the run uses that key until it ends. A run on a controller gets the key that `pumpkin run` read on the member's machine. So a replaced key file affects only the runs started after it, and the old key can be revoked once the earlier runs have ended.

### An OAuth token

An upstream of the Messages API can take an OAuth access token, such as a Claude subscription's, in place of an API key. Set `auth = "oauth"` in its table. The route then sends the token as `authorization: Bearer <token>` and adds the beta `oauth-2025-04-20` to the request's `anthropic-beta` header. A route that reaches the upstream through another API is refused.

```toml
[upstreams.claude]
url = "https://api.anthropic.com/v1"
key_file = "claude-token"
auth = "oauth"
```

Such a token expires within hours, so a long run outlives it. Whatever renews it writes the new token to the key file. When the provider refuses a token with a 401, the route reads the key file again. If the file holds another token, the route sends the request again with it before the agent hears anything, and sends every later request with it too. Only when the file still holds the refused token does the route end, as it does when the provider refuses an API key. Write the new token to a file beside the key file and rename it over the key file, so the route never reads half a token.

A run on a controller gets the token that `pumpkin run` read on the member's machine, in a copy that nothing renews. So a controller run ends once that token expires.
