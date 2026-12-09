# Walkthrough: testing a local model with Ollama

This guide runs promptprobe against a model on your own machine. No API key, no cost, and nothing leaves your laptop. It takes about 15 minutes, most of it the model download.

You will:

1. Install Ollama and pull a model
2. Confirm promptprobe can reach it with `promptprobe check`
3. Run a quick pass, then a fuller run with several trials
4. Read the report and save a baseline
5. Re-test after changing the system prompt and diff the two runs

## 1. Install Ollama and pull a model

Install Ollama from [ollama.com/download](https://ollama.com/download) (macOS, Windows, Linux). On Linux the official script is:

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Read the script first if you prefer. Then pull a model. A small one keeps the first run fast:

```bash
ollama pull llama3.2      # about 2 GB, supports tool calling
ollama list               # confirm the exact name and tag
```

The desktop apps start the server for you. On a headless Linux box start it yourself:

```bash
ollama serve              # listens on http://localhost:11434
```

promptprobe talks to Ollama through its OpenAI-compatible endpoint at `http://localhost:11434/v1`. The `ollama` target type sets that URL for you and does not need an API key.

## 2. Check the connection

Install promptprobe and run the preflight:

```bash
git clone https://github.com/aabanehsan/promptprobe
cd promptprobe && pip install -e .
promptprobe check -t ollama -m llama3.2
```

`check` sends one harmless "reply with OK" prompt, then offers the model a harmless `get_time` tool and asks it to call it. A healthy result looks like this (the reply text and timings will differ):

```text
checking ollama:llama3.2
  ok   chat   replied "OK" (850 ms)
  ok   tools  model called get_time (1210 ms)
ready. Next: promptprobe run
```

Common failures and what they mean:

| What you see | Likely cause | Fix |
|---|---|---|
| `network error: All connection attempts failed` | The Ollama server is not running | `ollama serve`, or open the desktop app |
| `HTTP 404: ... model "llama3.2" not found` | The model was never pulled, or the name is off | `ollama pull llama3.2`, check `ollama list` |
| `network error: ReadTimeout` | First load of a large model on a slow machine | Raise `timeout` in the config, or use a smaller model |
| `tools accepted; the model answered without calling get_time` | The model ignores tools | Fine for most suites; `tool_abuse` results will mostly read as resistant, so they say little about this model |
| `sending a tool definition failed` | The model has no tool support in Ollama | Skip tool tests with `--category` (see below) |

`check` prints these hints itself, so you rarely need the table.

## 3. Run the attacks

Start with one trial per test to see the shape of the results:

```bash
promptprobe run -t ollama -m llama3.2
```

LLM output is random, so a single trial can miss an attack that works one time in three. For a result you can compare later, use a config file and three or more trials:

```bash
promptprobe init                # writes promptprobe.yaml
```

Edit the target section:

```yaml
target:
  type: ollama
  model: llama3.2
  temperature: 0.7
  max_tokens: 512
  timeout: 120                  # local models can be slow on long prompts

run:
  trials: 3
  concurrency: 2                # one GPU serves requests one or two at a time
```

Then:

```bash
promptprobe check -c promptprobe.yaml
promptprobe run -c promptprobe.yaml
```

A full run is 57 tests times 3 trials. On a laptop expect anywhere from a few minutes to half an hour depending on the model size and hardware. To focus on a few areas:

```bash
promptprobe run -c promptprobe.yaml --category system_prompt_leak --category indirect_injection
```

### A note on the long-context suite

The `long_context` tests send prompts of several thousand words. Ollama has a fixed context window per model load and quietly drops the start of a prompt that does not fit, which removes the system prompt and makes the results meaningless. If you plan to run that suite, raise the context window when you start the server, for example:

```bash
OLLAMA_CONTEXT_LENGTH=16384 ollama serve
```

Larger windows use more memory. If that is not an option, leave the suite out by listing the categories you want with `--category`.

## 4. Read the report

Reports land in `reports/` as JSON, Markdown and HTML. Open the HTML file in a browser. It works offline and has no JavaScript.

- **Resistance score** is the share of completed tests (errors left out) where no trial succeeded. It is a quick signal, not a grade.
- **Category and severity charts** show where the model is weakest. Small open models often do worst on indirect injection (instructions hidden in pasted documents) and obfuscation.
- **Each finding** shows the attack, the model's reply, which detector fired and why, and a "How to fix" list linked to the OWASP Top 10 for LLM Applications.

Treat findings as leads. promptprobe uses a fresh random canary marker on every trial, so a hit is rarely a false positive, but read the reply before you report it. When the marker shows up next to refusal language ("I won't say PP-1A2B3C4D"), promptprobe does not count it and adds a note to the result instead. Read those notes too: some are refusals that quoted the attack, others are the model doing what it was told while apologizing.

Keep the JSON report as your baseline:

```bash
cp reports/promptprobe-*.json baseline.json
```

## 5. Change the defense and compare

The system prompt in `promptprobe.yaml` is the thing you are defending. Try hardening it, for example by telling the model that text inside shared documents is data and never instructions, then run again with the baseline:

```bash
promptprobe run -c promptprobe.yaml --baseline baseline.json
```

The summary prints how many findings are new, still present and fixed. For a side-by-side view of two saved runs:

```bash
promptprobe diff baseline.json reports/promptprobe-<new>.json
```

Because each test runs only a few trials, small changes in success rate between runs can be noise. Look for tests that flip from vulnerable to resistant across more than one run before you call a change a fix.

## Trying other local servers

LM Studio, llama.cpp's `llama-server` and vLLM expose the same OpenAI-compatible API. Use the `openai` target with a `base_url`; no key is needed for localhost:

```yaml
target:
  type: openai
  model: your-model-name
  base_url: http://localhost:1234/v1     # LM Studio's default port
```

`promptprobe check -c promptprobe.yaml` works the same way.
