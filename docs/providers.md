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
- **You still type `yes` before a run.** A server on this machine can be a proxy that passes the content on; Snitch cannot tell.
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
