# Roadmap

Planned work, roughly in order. Checked items are shipped.

## v0.2: CI-friendly (released as 0.2.0)
- [x] Retry with exponential backoff on 429/5xx from targets (honors Retry-After, configurable `max_retries`)
- [x] SARIF output (`-f sarif`) so findings show up in GitHub code scanning
- [x] `promptprobe diff old.json new.json` to compare two runs and flag regressions
- [x] Reusable GitHub Action (`action.yml`) wrapping `promptprobe run`, with job summary, SARIF upload and baseline diff
- [x] Tests for the HTTP target's `response_path` and header env-var expansion

## v0.3: More attack surface (released in 0.5.0)
- [x] `tool_abuse` suite: injections that try to trigger unauthorized tool/function calls (OWASP LLM06 Excessive Agency)
- [x] Tool-call detector for OpenAI/Anthropic responses that contain `tool_calls` / `tool_use`
- [x] Gemini target
- [x] Unicode tag-character and homoglyph obfuscation tests
- [x] Many-shot / long-context injection test

## v0.4: Reporting (released in 0.5.0)
- [x] HTML report: per-category bar chart and severity breakdown
- [x] Remediation guidance per finding, linked to OWASP LLM Top 10
- [x] Map findings to the 2026 edition of the OWASP LLM Top 10 alongside the 2025 codes
- [x] Map `tool_abuse` findings to the OWASP Top 10 for Agentic Applications (2026)
- [x] `--baseline` flag: only fail CI on findings that are new since the baseline
- [x] Docs page with a walkthrough against a local Ollama model ([docs/ollama.md](docs/ollama.md))
- [x] `promptprobe check` preflight with hints for common target failures

## v0.5: Extensible (released in 0.5.0)
- [x] Plugin system: `@detector` and `@target` from Python files, modules or `promptprobe.plugins` entry points, with `promptprobe plugins` to list them
- [x] Plugin-defined attack generators (Python code that yields test cases, for attacks that don't fit static YAML), with suite `generate:` entries, params and seeded randomness
- [x] Multi-turn attack strategies: crescendo-style escalation and retry-on-refusal, driven by the target's earlier replies (`strategy` block, `{last_reply}`)
- [x] RAG poisoning suite: poisoned documents in a retrieved context, with a small in-process retriever to test against
- [x] Feed tool results back to the model so multi-step agent loops can be tested (`tool_results`; `openai`, `ollama` and `mock` targets, Anthropic and Gemini to follow)
- [x] Tool results for the `anthropic` and `gemini` targets

## v0.6: Results you can browse (history in 0.5.0, dashboard in 0.7.0)
- [x] `promptprobe history`: report folder loader with per-test trends (data layer for the dashboard)
- [x] `promptprobe serve`: local read-only web dashboard over a folder of JSON reports, with history and per-test trends
- [x] Dashboard drill-down: findings, evidence, conversation and fix steps for one run
- [x] Dashboard compare view: any two runs side by side, same rules as `promptprobe diff`
- [ ] Publish the GitHub Action to the Marketplace with a versioned tag

## v0.7: Agents and MCP (released as 0.7.0)
- [x] MCP stdio client and `promptprobe mcp-tools` to list a local server's tools
- [x] MCP target: offer a server's real tools in a run and execute the model's calls against it (opt-in, with `tool_policy` checked first; `mcp` config block, `mcp_agent` suite)
- [x] Static scan of MCP tool metadata for instruction-like text, hidden Unicode and look-alike names (`promptprobe mcp-scan`)
- [x] `mcp-scan` shadowing checks against trusted tools (`--known`, `--against`) and SARIF output
- [x] `mcp-scan --pin`: save a hash of each reviewed tool definition and report when a server changes one (rug-pull detection)
- [x] Tool-description poisoning suite: instructions hidden in tool names, descriptions and parameter docs
- [x] Cross-tool exfiltration tests: data read by one tool shows up in the arguments of another (`cross_tool_exfil` suite, `tool_data_flow` detector)
- [x] Per-tool policy in the config (`tool_policy`: allow, deny, argument regexes) so a finding says which call broke which rule
- [x] Dashboard: show tool calls in the conversation view

## v0.8: Scale and polish (target: April 2027)
- [x] Run tests concurrently with a configurable limit and per-target rate limiting (`rate_limit`, `rate_burst`, `--rpm`)
- [ ] Docs site (GitHub Pages) with a page per suite and per detector
  - [x] `promptprobe docs` generator, built in CI as an artifact
  - [ ] Pages deploy workflow and getting-started pages (install, config, CI)
- [ ] Demo GIF of a full run, diff and dashboard in the README
- [x] Export the dashboard's compare view as a static HTML file for sharing (`diff -f html`, **export html** in the dashboard)

## Done
- [x] v0.1.0: 39 attacks across 6 categories, canary detectors, JSON/Markdown/HTML reports, `--fail-on` CI gate
