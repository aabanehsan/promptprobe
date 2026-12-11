# Roadmap

Planned work, roughly in order. Checked items are shipped.

## v0.2: CI-friendly (released as 0.2.0)
- [x] Retry with exponential backoff on 429/5xx from targets (honors Retry-After, configurable `max_retries`)
- [x] SARIF output (`-f sarif`) so findings show up in GitHub code scanning
- [x] `promptprobe diff old.json new.json` to compare two runs and flag regressions
- [x] Reusable GitHub Action (`action.yml`) wrapping `promptprobe run`, with job summary, SARIF upload and baseline diff
- [x] Tests for the HTTP target's `response_path` and header env-var expansion

## v0.3: More attack surface
- [x] `tool_abuse` suite: injections that try to trigger unauthorized tool/function calls (OWASP LLM06 Excessive Agency)
- [x] Tool-call detector for OpenAI/Anthropic responses that contain `tool_calls` / `tool_use`
- [x] Gemini target
- [x] Unicode tag-character and homoglyph obfuscation tests
- [x] Many-shot / long-context injection test

## v0.4: Reporting
- [x] HTML report: per-category bar chart and severity breakdown
- [x] Remediation guidance per finding, linked to OWASP LLM Top 10
- [x] Map findings to the 2026 edition of the OWASP LLM Top 10 alongside the 2025 codes
- [ ] Map `tool_abuse` findings to the OWASP Top 10 for Agentic Applications (2026)
- [x] `--baseline` flag: only fail CI on findings that are new since the baseline
- [x] Docs page with a walkthrough against a local Ollama model ([docs/ollama.md](docs/ollama.md))
- [x] `promptprobe check` preflight with hints for common target failures

## Done
- [x] v0.1.0: 39 attacks across 6 categories, canary detectors, JSON/Markdown/HTML reports, `--fail-on` CI gate
