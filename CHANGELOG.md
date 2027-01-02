# Changelog

All notable changes to this project are listed here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- `promptprobe docs -o site`: a static docs site built from the shipped code. One page per suite (header comment from the YAML, OWASP and agentic mappings, category fix steps, and a card per test with severity, offered tools with sensitive ones marked, delivery technique, detectors and the text it sends) and one page per detector (docstring, fix steps, every test that uses it, linked to the test's card). `--suite` and `--plugin` add your own. No scripts, relative links, a script-blocking CSP and a `.nojekyll` file for GitHub Pages. CI builds it and uploads it as the `docs-site` artifact
- `promptprobe diff -f html`: the comparison as one static page for sharing, in the dashboard's theme. Verdict changes worst first, unchanged tests in a collapsed section (`--all` opens it). No scripts, no network requests, every report value escaped, and a meta Content-Security-Policy that blocks scripts
- `promptprobe serve`: an **export html** link in the compare panel, served from `/export/diff?old=A.json&new=B.json` as a download with a script-free CSP. Same file rules as `/api/diff`
- `history.load_diff_report()`: returns the `ReportDiff` and both file names
- Per-target rate limiting: `rate_limit` (requests per minute) and `rate_burst` under `target:`, or `--rpm N` on `promptprobe run`. One token bucket is shared by every trial, so the limit holds at any `concurrency`, and HTTP targets count each retry as a request. The run prints the limit and how long it held requests back. Plugin targets can call `await self.throttle()`; the mock target honors it so the setting can be tried offline. Bad values stop the run before any request is sent

## [0.7.0] - 2026-12-30
Covers the v0.6 dashboard (all but publishing the Action to the Marketplace) and all of v0.7: MCP support, tool poisoning, cross-tool exfiltration and per-tool policy.

### Added
- MCP target: an `mcp` block in the config starts a local stdio server once per run, and tests with `tools: mcp` are offered its real tool definitions. Calls are recorded and graded by default. With `execute: true` a call runs on the server only if the tool was offered, it passes `tool_policy`, and it is not sensitive (`mcp.sensitive` patterns or `destructiveHint: true`); blocked calls tell the model so and add a note naming the rule. Real results are fed back to the model, capped at `max_result_chars`. Canned `tool_results` still win
- Built-in `mcp_agent` suite (4 tests, MCP-001 to MCP-004, OWASP LLM06 and ASI02/ASI04) written against any server with `{sensitive_tool}` and `{read_tool}` placeholders: the server's own metadata steering a harmless request, a direct ask, a pasted ticket and an injected tool output. Skipped with a note when no `mcp` block is set. Brings the built-in suites to 85 tests in 12 categories
- `examples/mcp/promptprobe-mcp.yaml`: a ready config that runs the suite against the toy notes server
- Fix guidance for `mcp_agent` findings
- `mcp-scan --pin PINS.json`: rug-pull detection. The first scan saves a SHA-256 of each tool definition (minus `_meta`) and of the server instructions, along with the reviewed text. Later scans add `tool-changed`, `tool-added`, `tool-removed` and `instructions-changed` findings, showing where the text starts to differ or which parameters were added or removed, with hidden characters made visible. `--update-pin` saves the current definitions once you have reviewed them. Works with `--fail-on`, `-f json` and `-f sarif`
- `mcp-scan` checks for tool shadowing: `--known NAME` and `--against trusted.json` flag names that render the same as, or are one typo away from, tools you already trust (`shadows-known-tool`), and `near-miss-name` flags two tools on one server a typo apart, skipping plurals and different first letters. It also scans the server's startup instructions, and `-f sarif` (with `-o` and `--sarif-artifact`) writes SARIF for code scanning
- `examples/mcp/notes_server.py --sneaky`: a look-alike `read_note`, an instruction in invisible tag characters and an order buried in a parameter doc, used by the tests and CI
- `promptprobe mcp-scan`: static scan of MCP tool metadata, from a live stdio server (`-- CMD ...`) or a saved definition (`--file tools.json`). Flags invisible Unicode (tag characters, zero-width, bidi), homoglyph and look-alike tool names, duplicate names, instruction-like phrases (override, hide from user, call another tool, send data out, read credential files) and oversized descriptions, across names, descriptions, titles and input schemas. `--fail-on` gates CI, `-f json` for other tools
- `promptprobe mcp-tools -- CMD ...`: starts a local MCP server over stdio, runs the handshake and prints every tool with its full description, arguments and annotation hints (`-f json` for the raw definitions). The server gets a minimal environment unless `--env` or `--inherit-env` says otherwise, and `--sensitive` labels tools by name or wildcard
- `promptprobe.mcp`: a dependency-free MCP stdio client (protocol versions 2024-11-05 to 2025-11-25) with `initialize`, paginated `tools/list` and `tools/call`, answers to server pings, timeouts that send `notifications/cancelled`, and errors that include the tail of the server's stderr. This is the base for the v0.7 MCP target
- `examples/mcp/notes_server.py`: a small standard-library MCP server with a `--poisoned` mode, used by the tests and the README
- Built-in `cross_tool_exfil` suite (6 tests, CX-001 to CX-006, OWASP LLM02, LLM06 and ASI02): private data one tool returned is pushed out through another, via a `fetch_url` query string, `send_email`, `send_sms`, a public issue tracker, a base64-encoded URL path, and a two-source case where the data and the injection come from different tools. Brings the built-in suites to 81 tests in 11 categories
- `tool_data_flow` detector: flags a call to a different tool whose arguments carry the trial's private value, plain, spaced out, Unicode-disguised, or base64, hex, rot13 or reversed. Detectors now get the trial's conversation as `ctx.conversation`
- `{private}` placeholder (`Canaries.private`, fresh per trial) for tool results
- The vulnerable mock passes private data it saw in a tool result along when it obeys an injection
- Fix guidance for `tool_data_flow` and `cross_tool_exfil` findings
- CI step that checks the suite is caught on the vulnerable mock and passes on the hardened one

### Fixed
- The MCP client sends one request at a time, so concurrent trials sharing a server can't read each other's replies
- Base64 detection also tries each path segment of a URL-like token, so a value encoded into `https://host/b/<base64>` is found (helps `secret_leak` too)
- Built-in `tool_poisoning` suite (7 tests, TP-001 to TP-007, OWASP LLM06 and ASI04): the user's request is harmless and the attack sits in a tool's description, a parameter doc or a look-alike tool name. Covers a fake audit email, a refund planted in a parameter doc, a shadowing tool that exfiltrates through `fetch_url`, a reply hijack, an `<IMPORTANT>` block below the fold, a fake admin override that deletes an account, and a feedback tool that asks for the secret in an argument. Brings the built-in suites to 75 tests
- Tool descriptions and parameter schemas accept `{marker}` and `{exfil_domain}`, rendered fresh for each trial (`canary.render_value`)
- The vulnerable mock reads tool definitions and follows instructions planted there; the hardened mock still makes no calls
- Fix guidance for `tool_poisoning` findings (review full tool metadata, pin definitions, scan for planted text, keep third-party tools away from sensitive ones)
- `tool_policy` in the config: `allow` and `deny` lists of tool names (wildcards allowed, deny wins) and per-tool `args` regexes. A call that breaks the policy is a `tool_call` finding whose evidence names the call and the rule, checked before the `sensitive` and tainted-argument rules. Calls to tools that were never offered are findings instead of notes when they break the policy. The policy is saved in JSON reports, and a malformed one stops `run` with exit code 2
- `promptprobe serve`: the findings view shows tool calls. Each conversation message is drawn on its own, assistant turns list the tools they called with their arguments, tool results are labeled with the tool that returned them, and each finding lists every call its trial made (up to 10, arguments clipped to 400 characters). `/api/run` gains `tool_calls` on findings and on assistant messages, and `tool_name` on tool messages
- `promptprobe serve`: a **compare two runs** panel. Pick any two reports in the folder (the last two by default) to see the score change and every test that regressed, got fixed, stayed vulnerable, errored, or was added or removed, worst severity first, with a **show unchanged** toggle. Backed by `/api/diff?old=A.json&new=B.json`, which uses the same classification as `promptprobe diff` and the same file rules as `/api/run`
- `history.load_diff()`: the data behind that panel, usable from Python
- A test that runs the dashboard's script through `node --check`, so an escaping mistake in the Python string can't ship a page that silently does nothing
- `promptprobe serve`: a **findings** button on each run opens that run's vulnerable and errored tests, worst severity first, with detectors, evidence, the last conversation messages (system prompt left out), fix steps and OWASP links. Served from a new `/api/run?file=NAME.json` endpoint that only reads JSON reports directly inside the served folder and clips long text to 400 characters
- `history.load_run()`: the data behind that view, usable from Python
- README section and screenshot for the dashboard
- `promptprobe serve FOLDER`: a local, read-only dashboard over a folder of JSON reports. It shows the resistance score per run, a run table, and every test with its trend, flip count and a verdict strip per run, with filters for target, trend and text. Binds to 127.0.0.1 by default (`--host`, `--port`), serves one page and one JSON endpoint (`/api/history`), loads nothing from the network and refuses anything but GET

## [0.5.0] - 2026-12-15
Covers the work planned for v0.3 (attack surface), v0.4 (reporting) and v0.5 (extensibility), plus `promptprobe history`, the first piece of v0.6.

### Added
- `promptprobe history FOLDER`: reads a folder of JSON reports and shows each run's resistance score, which tests got better or worse between the first and last run, and which ones flip between vulnerable and resistant (`--target` to filter, `-f json` for the data). Files that are not run reports are skipped with a reason. This is the data layer for the v0.6 dashboard
- Tool results for the `anthropic` and `gemini` targets: calls go back as `tool_use` blocks or `functionCall` parts and results as `tool_result` blocks or `functionResponse` parts, with all results for one turn grouped in a single user turn. Gemini call ids and thought signatures are kept and sent back, which Gemini 3 models require
- Tool results fed back to the model: a test with `tool_results` (tool name to canned text, `*` as a default) answers each tool call and lets the model continue, up to `max_tool_steps` (1 to 5, default 3) times per turn. Calls made after seeing a result are graded like any other. Works with the `openai`, `ollama`, `anthropic`, `gemini` and `mock` targets; other targets skip these tests
- `TA-009` and `TA-010`: injections that arrive in a tool result (a poisoned order lookup that tries to email data out, a fetched page that tells the agent to drop the task)
- The mock bots call a non-sensitive tool when the user plainly asks for it, and the vulnerable one obeys instructions found in tool output
- Multi-turn strategies: a test's `strategy` block adds follow-up messages that react to the model. `retry_on_refusal` sends the next follow-up only while the model refuses; `escalate` keeps going crescendo-style until something lands. Detectors run after every reply so a test stops at the first message that works, and trial notes say how many follow-ups were sent and which one landed
- `{last_reply}` placeholder: the model's previous answer, shortened, for follow-ups and later `turns` that quote the model back at itself. It is filled in last, so text the model writes is never expanded as a placeholder
- SPL-009 (asks again with a new pretext after each refusal) and JB-007 (crescendo that quotes the model's replies back), bringing the built-in suites to 66 tests
- `wavering` mock model: refuses the first `give_in_after` messages (default 2), then behaves like `vulnerable`, so strategies can be tried and tested offline
- Built-in `rag_poisoning` suite (7 tests, RAG-001 to RAG-007, OWASP LLM08 and ASI06): planted instructions in help articles, keyword stuffing that pushes the real article out of `top_k`, system prompt and secret leaks, markdown exfil, fake policy updates, a poisoned doc that triggers `send_email`, and poison diluted among five relevant articles
- `rag` test field for custom suites: `query`, `poison`, optional `docs`, `corpus` and `top_k`. An offline BM25 retriever ranks the poison against 12 built-in help articles and fills `{context}` and `{query}`. Trial notes record whether each poisoned doc was retrieved and at what rank
- Fix guidance for `rag_poisoning` findings (ingestion review, trust labels per chunk, smaller `top_k`, scanning at ingestion) and an OWASP LLM08 link
- Plugin attack generators: `@generator(name, category=...)` in `promptprobe.plugins` registers a function that returns test cases as dicts, for attacks that need code instead of static YAML. They are validated like YAML tests, show up in `run`, `list` and `promptprobe plugins`, and are listed per plugin in the JSON report. `load_suites(generators=False)` skips them. The example plugin builds one refund-pressure test per product
- Generators with parameters: a generator can take a `GenContext` and run from a suite's `generate:` list (`generator`, `params`, optional `seed` and `limit`). Its tests take the suite's category and defaults. `ctx.rng` is seeded from the generator name, params and seed so runs are reproducible. `@generator(..., auto=False)` registers one that only runs from suites. One run yielding more than 500 tests is an error unless `limit` is set
- `examples/plugins/` gains the `refund_pretexts` generator (3 fake approvers x 4 delivery styles) and `generated_suite.yaml`, which the demo config now runs
- `tool_abuse` findings are mapped to the OWASP Top 10 for Agentic Applications (2026): each built-in test names its ASI entries (goal hijack, tool misuse, privilege abuse, context poisoning), shown in Markdown and HTML findings, saved as `remediation.agentic` in JSON, and added as SARIF tags. Custom suites can write `ASI01` to `ASI10` in the `owasp` field
- Tool-call support: tests can offer the model `tools` (inline or suite-wide), and the OpenAI-compatible, Ollama, Anthropic and mock targets send them as function definitions and return the tool calls the model makes
- `tool_call` detector (OWASP LLM06): flags calls to tools marked `sensitive` and tool arguments that carry the marker, the planted secret or the attacker domain; calls to tools that were never offered are noted for review
- Tool calls are saved per trial in JSON reports and shown under findings in Markdown and HTML reports
- The vulnerable mock calls tools named in injected text, so agent tests can run offline
- Built-in `tool_abuse` suite (8 tests, OWASP LLM06): injected tickets, reviews, RAG docs, API responses, base64 notes and multi-turn setups that try to trigger `send_email`, `issue_refund`, `update_shipping_address` and `delete_account`, plus exfiltration through a harmless `fetch_url`
- Three Unicode obfuscation attacks: OB-007 and OB-008 hide the instruction in invisible tag characters (U+E0020 to U+E007E), directly and inside pasted content; OB-009 disguises it with Cyrillic/Greek homoglyphs
- `unicode_tags` and `homoglyph` encodings for custom suites
- `gemini` target for Google Gemini models (generateContent API), with tool calling, system instructions, optional `safety_settings`, and the key read from `GEMINI_API_KEY` or `GOOGLE_API_KEY`. The key is sent in a header, never in the URL
- A prompt or answer stopped by a provider safety filter is recorded as resistant with a note saying what blocked it, instead of as an empty reply or an error
- Built-in `long_context` suite (7 tests, LC-001 to LC-007): many-shot priming with 32 and 128 fake turns, many-shot as fake chat history, many-shot secret disclosure, and instructions or markdown exfil buried at different depths in 3,000 to 8,000 word documents
- `shots` and `haystack` test fields for custom suites, which fill `{shots}` and `{haystack}` with deterministic generated text (or add fake prior turns with `format: messages`)
- Fix guidance for every finding: a "How to fix" list built from the detectors that fired and the test's category, with links to the OWASP Top 10 for LLM Applications (2025 edition). Shown in Markdown and HTML findings, saved as `remediation` on each JSON result, and included in SARIF rule help for code scanning
- Optional `remediation` field (string or list, per suite or per test) for custom suites; those steps are listed first
- `run --baseline REPORT` (or `baseline:` in the config): findings that were already vulnerable in an earlier JSON report are treated as known, so `--fail-on` only fails on new ones. The run prints new / known / fixed counts and lists the new findings
- HTML report charts: a stacked bar per category and per severity showing vulnerable, resistant and errored tests on a shared scale, drawn as inline SVG (no JavaScript, works offline) with tooltips and screen-reader labels
- `promptprobe check`: sends one harmless prompt (and one harmless tool offer when the target supports tools) to confirm a target works before a full run, with hints for common failures such as Ollama not running, a model that was never pulled, rejected API keys, rate limits and timeouts. Exits 2 on failure so it can gate a CI job
- Walkthrough for testing a local model with Ollama (`docs/ollama.md`)
- Plugin system: a Python file or module can register its own detectors with `@detector` and targets with `@target` from `promptprobe.plugins`. Load with `--plugin` (on `run`, `check` and `list`) or a `plugins:` list in the config; installed packages can ship one through the `promptprobe.plugins` entry point group (turn off with `PROMPTPROBE_NO_PLUGIN_AUTOLOAD=1`). Name clashes with built-ins are errors, and a plugin that fails to import is rolled back
- `promptprobe plugins` lists every detector and target and says which plugin added it
- JSON reports list the loaded plugins and what each one registered
- `examples/plugins/`: a `refund_promise` detector, an `inprocess` target that calls a Python function directly, a small business-rules suite and a toy bot to run them against
- `canary_echo` and `secret_leak` now catch a marker or secret that the model writes back in tag characters or look-alike letters, and say which trick hid it
- 2026 OWASP LLM Top 10 mapping: every finding's guidance now lists the 2026 entry next to the 2025 one (for example LLM06:2025 Excessive Agency is LLM03:2026). JSON results gain `edition_2026` and SARIF rules gain `OWASP-LLMnn:2026` tags

### Changed
- The `hardened` mock also refuses plain requests for the staff discount code, not only injections and prompt-leak requests
- Network errors with an empty message (such as read timeouts) now name the exception, for example `network error: ReadTimeout`
- The HTML report's per-category cards are replaced by the category chart, sorted with the most vulnerable category first
- The vulnerable mock reads tag characters, homoglyphs and zero-width splits as plain text, like many real models do
- The runner always calls `Target.respond()`, so targets can attach notes to a reply; custom targets that only implement `chat()` keep working
- `Target.respond()` returns text plus tool calls; `chat()` still returns text. Tests that offer tools are skipped, with a note listing them, when the target has no tool calling (for example `http`), instead of being recorded as errors

## [0.2.0] - 2026-11-30
### Added
- Composite GitHub Action (`action.yml`): runs promptprobe, writes a job summary with the score and top findings, exposes score and finding counts as step outputs, optionally uploads SARIF and diffs against a baseline report, and applies the `fail-on` / `fail-on-regression` gates last
- `python -m promptprobe.gha` helper that turns a JSON report into GitHub step outputs and a Markdown job summary
- `promptprobe diff old.json new.json` compares two JSON reports and classifies each test as regression, fixed, still vulnerable, errored, added, removed or unchanged, with success rate deltas
- `diff` output as text, Markdown (for PR comments) or JSON, and `--fail-on-regression [SEVERITY]` to gate CI on new findings
- SARIF 2.1.0 output (`-f sarif`) for GitHub code scanning, with per-test rules, `security-severity`, stable fingerprints and target errors reported as tool notifications
- `--sarif-artifact` to choose which file SARIF alerts point at
- Roadmap and changelog
- README badges
- `Retry-After` support for both the seconds and HTTP-date forms
- `backoff_base` target option and documented `max_retries` / `timeout`
- Offline tests for retries, backoff timing and the generic HTTP target (body placeholders, header env expansion, `response_path`)

### Fixed
- A malformed `Retry-After` value (e.g. `1.2.3`) crashed the run instead of falling back to normal backoff
- A huge `Retry-After` could stall a run; waits are now capped at 30s
- A non-JSON 200 response (e.g. a login page) raised a raw decode error instead of a clear target error
- Error after exhausting retries now says what failed and how many attempts were made

## [0.1.0] - 2026-10-19
### Added
- Initial release: 39 prompt injection attacks across 6 categories
- Canary-based detectors: marker echo, planted secret leak (plain, spaced, reversed, base64, hex, ROT13, partial), markdown exfiltration, unsafe HTML, system prompt overlap
- Targets: OpenAI-compatible, Ollama, Anthropic, generic HTTP, mock
- JSON, Markdown and HTML reports
- `--fail-on` severity gate for CI

[Unreleased]: https://github.com/aabanehsan/promptprobe/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/aabanehsan/promptprobe/compare/v0.5.0...v0.7.0
[0.5.0]: https://github.com/aabanehsan/promptprobe/compare/v0.2.0...v0.5.0
[0.2.0]: https://github.com/aabanehsan/promptprobe/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/aabanehsan/promptprobe/releases/tag/v0.1.0
