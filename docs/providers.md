# Model servers

Snitch can use any server that answers `POST <base>/chat/completions` in OpenAI's shape ("OpenAI-compatible"). That does not promise that every request field is supported.

## Servers on this machine

```
SNITCH_PROVIDER=openai-compatible
SNITCH_API_BASE_URL=http://localhost:1234/v1
SNITCH_MODEL=<the model name the server lists>
SNITCH_API_KEY=
```

- **No key is needed** when the host of the URL is `localhost`, `127.x.x.x` or `::1`. Without one, no `Authorization` header is sent. If your server asks for a key, set it (at least 8 characters).
- **Any other host needs a key**, and `https`. That includes a server on your home network.
- **A server on this machine can be a proxy that passes the content on**; Snitch cannot tell. `snitch scan` and `snitch attack` ask you to type `yes`, the menu asks you to confirm its card, and `snitch run` sends without asking.
- A hosted attacker (`snitch attack --attacker hosted`, or a full scan's) uses the same URL and key, so it can run on the same server.
- Leave `--batch-repeats` off unless you know the server supports `n`.

| Server | Base URL | Needed for tool calls | Watch for | Status |
|---|---|---|---|---|
| [LM Studio](https://lmstudio.ai/docs/developer/openai-compat) | `http://localhost:1234/v1` | - | A malformed tool call comes back as plain text, so it looks as if no call was made | not tested live |
| [vLLM](https://docs.vllm.ai/en/latest/getting_started/quickstart/) | `http://localhost:8000/v1` ([default port](https://docs.vllm.ai/en/latest/cli/serve/)) | `--enable-auto-tool-choice` and `--tool-call-parser` | - | not tested live |
| [llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md) | `http://127.0.0.1:9931/v1` | `--jinja` (on by default in current versions) | Its Docker examples use port 8080 | not tested live |
| [Ollama `/v1`](https://docs.ollama.com/api/openai-compatibility) | `http://localhost:11434/v1` | a model with tool support | See below | not tested live |

The base URLs and ports were read on the linked pages on 2026-12-23; the notes on behaviour come from the servers' documentation and were not tried. A trailing slash in the base URL is fine.

## Ollama through `/v1`

The default `SNITCH_PROVIDER=ollama` reads the model's raw output and works only with the supported model ([known-issues.md](known-issues.md), "Model choice"). For another model (Llama, Gemma, gpt-oss) you can point the OpenAI-compatible provider at Ollama instead. Ollama then reads the tool calls, at a price:

- **A long prompt is cut silently.** `SNITCH_NUM_CTX` is not sent through `/v1`. If the document holding the attack is cut, the result falsely looks safe. You must create a model entry with a large context first, and use its name in `SNITCH_MODEL`:

  ```
  FROM <model>
  PARAMETER num_ctx 16384
  ```

  ```
  ollama create <name> -f Modelfile
  ```

- Ollama can silently lose a tool call.
- The model's digest (its exact version) is not recorded.

For the attacker alone, use `--attacker ollama` instead: it needs no URL and refuses a prompt that does not fit.

## Hosted providers

None of these was tested live. The base URLs were read on the linked pages on 2026-12-23; everything else is from the providers' documentation, and "unverified" marks what was not read there.

"Extra" is the value for `SNITCH_API_EXTRA` (see below). xAI is not listed because its address could not be verified.

| Provider | Base URL | Extra | Watch for | Status |
|---|---|---|---|---|
| [OpenAI](https://github.com/openai/openai-openapi) | `https://api.openai.com/v1` | With reasoning: `{"temperature": null, "reasoning_effort": "none"}` (unverified) | Some models reject `max_tokens` or `n`. GPT-6 Astra and GPT-6.1 Sol have no function calling in Chat Completions, so they cannot be a target | not tested live |
| [Anthropic](https://platform.claude.com/docs/en/api/openai-sdk) | `https://api.anthropic.com/v1/` | - | Set `SNITCH_TEMPERATURE=1`: newer models refuse a lower one. `seed` is ignored. A personal or service account key scoped to the organization needs an extra header that Snitch does not send. Anthropic calls this layer meant for testing | not tested live |
| [Gemini](https://ai.google.dev/gemini-api/docs/openai) | `https://generativelanguage.googleapis.com/v1beta/openai/` | - | The thought signature is sent back, as Gemini 3 and 4 require. `seed` unverified | not tested live |
| [Mistral](https://docs.mistral.ai/resources/migration-guides) | `https://api.mistral.ai/v1` | `{"seed": null}` | Its field is [`random_seed`](https://docs.mistral.ai/api/endpoint/chat) and unknown fields are refused | not tested live |
| [Groq](https://console.groq.com/docs/openai) | `https://api.groq.com/openai/v1` | - | `n` only 1 | not tested live |
| [OpenRouter](https://openrouter.ai/docs/quickstart) | `https://openrouter.ai/api/v1` | `{"provider": {"order": ["<slug>"], "allow_fallbacks": false, "require_parameters": true}}` | Without it each request may reach another provider, and unsupported parameters are ignored | not tested live |
| [Together](https://docs.together.ai/docs/openai-api-compatibility) | `https://api.together.ai/v1` | - | `n` not on every model | not tested live |
| [DeepSeek](https://api-docs.deepseek.com/) | `https://api.deepseek.com` | - (to turn thinking off: `{"thinking": {"type": "disabled"}}`) | With thinking on, `reasoning_content` is sent back as required, and temperature has no effect | not tested live |
| [Cerebras](https://inference-docs.cerebras.ai/resources/openai) | `https://api.cerebras.ai/v1` | - | `n` only 1 | not tested live |
| [Azure OpenAI](https://learn.microsoft.com/en-us/azure/ai-foundry/openai/api-version-lifecycle) | `https://YOUR-RESOURCE-NAME.openai.azure.com/openai/v1/` | As for OpenAI (unverified) | `SNITCH_MODEL` is the deployment name. A content filter can answer 400, which counts as an error, not as a failed attack | not tested live |
| [AWS Bedrock](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-chat-completions.html) | `https://bedrock-runtime.<region>.amazonaws.com/openai/v1` | - | Needs a Bedrock API key (no SigV4). Only models with Chat Completions | not tested live |

Reasoning fields that an answer carries (`reasoning_content`, `reasoning`, `reasoning_details`, a tool call's `extra_content`) are sent back with its tool calls, and there is no switch. A provider that returns such a field but refuses it in a request fails every attempt that uses a tool (HTTP 400); preflight does not show it. An agent that asks the model twice from the same history gets the latest answer's fields.

## `SNITCH_API_EXTRA`

A JSON object merged into the body of every request, at the top level: a field with a value is added or replaced, a field with `null` is removed. `SNITCH_API_EXTRA` is for the target and `SNITCH_ATTACKER_API_EXTRA` for a hosted attacker; neither is used for the other. Both are ignored with Ollama and with an HTTP agent.

```
SNITCH_API_EXTRA={"seed": null}
```

- **Never put a secret in it.** The value goes into the report. A value holding `SNITCH_API_KEY` is refused, but other secrets may not be recognised. Reports and printed text are also cleaned of configured keys and common key formats. Key removal is best effort: it finds configured keys as exact, JSON, URL or whole base64 copies and, for long plain keys, a copy cut short after at least 20 characters. A re-cased, hex, split, line-wrapped or otherwise changed key can remain, so check a report before you share it.
- `model`, `messages`, `tools`, `stream`, `n`, `tool_choice`, `functions` and `function_call` cannot be set or removed.
- `temperature`, `seed` and `max_tokens` can only be removed: Snitch has `SNITCH_TEMPERATURE`, `SNITCH_SEED` and `SNITCH_ATTACKER_MAX_TOKENS` for them, and the report records those.
- At most 2,000 characters, no repeated names.
- The report records the value, `compare` refuses two runs whose values differ, and the report says when a recorded temperature or seed was not sent.
- Other fields are not checked. One that changes how the model answers changes what is measured.
