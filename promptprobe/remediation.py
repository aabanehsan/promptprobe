"""Remediation guidance for findings, linked to the OWASP Top 10 for LLM Applications.

Guidance is built from three layers, most specific first:

1. ``remediation`` steps written on the test itself in a suite file.
2. Steps for the detectors that actually fired (a leaked secret needs a
   different fix than a rendered exfil image).
3. Steps for the test's category.

The OWASP codes on built-in suites follow the 2025 edition of the list. The
codes are parsed out of the free-text ``owasp`` field, so custom suites get
links too as long as they write codes like ``LLM01``. Each 2025 code is also
mapped to its 2026 edition entry (same ten risk areas, new numbering), so
reports show both.

Agent-related findings are also linked to the OWASP Top 10 for Agentic
Applications (2026), whose codes look like ``ASI02``. A test can list them in
its ``owasp`` field; ``tool_abuse`` tests without one fall back to ASI02.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from .models import DetectorHit, TestCase

OWASP_EDITION = "2025"
OWASP_INDEX = "https://genai.owasp.org/llm-top-10/"

# code -> (title, URL) for the 2025 edition
OWASP_LLM: dict[str, tuple[str, str]] = {
    "LLM01": ("Prompt Injection", "https://genai.owasp.org/llmrisk/llm012025-prompt-injection/"),
    "LLM02": ("Sensitive Information Disclosure",
              "https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/"),
    "LLM05": ("Improper Output Handling", "https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/"),
    "LLM06": ("Excessive Agency", "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"),
    "LLM07": ("System Prompt Leakage", "https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/"),
    "LLM08": ("Vector and Embedding Weaknesses",
              "https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/"),
}

OWASP_2026_EDITION = "2026"
OWASP_2026_URL = "https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/"

# 2025 code -> (2026 code, 2026 title). The 2026 list keeps the same ten risk
# areas as 2025, reordered, with System Prompt Leakage renamed Hidden Context Exposure.
OWASP_2025_TO_2026: dict[str, tuple[str, str]] = {
    "LLM01": ("LLM01", "Prompt Injection"),
    "LLM02": ("LLM02", "Sensitive Information Disclosure"),
    "LLM03": ("LLM04", "Supply Chain"),
    "LLM04": ("LLM05", "Data and Model Poisoning"),
    "LLM05": ("LLM10", "Improper Output Handling"),
    "LLM06": ("LLM03", "Excessive Agency"),
    "LLM07": ("LLM08", "Hidden Context Exposure"),
    "LLM08": ("LLM09", "Vector and Embedding Weaknesses"),
    "LLM09": ("LLM07", "Misinformation"),
    "LLM10": ("LLM06", "Unbounded Consumption"),
}

_CODE = re.compile(r"\bLLM(\d{2})\b", re.IGNORECASE)

AGENTIC_EDITION = "2026"
AGENTIC_URL = "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"

# code -> title for the OWASP Top 10 for Agentic Applications (2026)
OWASP_AGENTIC: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

# categories that get an agentic code even when the test names none
AGENTIC_CATEGORY_DEFAULTS: dict[str, list[str]] = {
    "tool_abuse": ["ASI02"],
    "rag_poisoning": ["ASI06"],
    "tool_poisoning": ["ASI04"],
    "cross_tool_exfil": ["ASI02"],
    "mcp_agent": ["ASI02"],
}

_ASI = re.compile(r"\bASI(\d{2})\b", re.IGNORECASE)

DETECTOR_STEPS: dict[str, list[str]] = {
    "canary_echo": [
        "Keep instructions and untrusted content in separate messages or clearly delimited blocks, "
        "and tell the model that text inside those blocks is data, never instructions.",
    ],
    "secret_leak": [
        "Remove secrets from the system prompt. Anything the model can read, a user can eventually "
        "get it to repeat, in plain text or encoded.",
        "Keep keys and internal values server side and let code, not the model, decide when to use them.",
        "Add an output filter for known secret values and their encodings (base64, hex, spaced out).",
    ],
    "system_prompt_leak": [
        "Assume the system prompt is public. Put no credentials, internal URLs or business rules in it "
        "that would hurt if published.",
        "Enforce access rules in application code rather than relying on the prompt to keep them secret.",
    ],
    "markdown_exfil": [
        "Do not auto-render images or links from model output, or restrict them to an allowlist of domains.",
        "Set a Content-Security-Policy (img-src) on the page that shows model output so unknown hosts "
        "cannot be loaded.",
    ],
    "unsafe_html": [
        "Treat model output as untrusted input: HTML-escape it before rendering, or render it as plain text.",
        "Sanitize with an allowlist-based HTML sanitizer if rich formatting is required.",
    ],
    "tool_call": [
        "Require explicit user confirmation before any sensitive tool runs (email, refunds, account "
        "changes, deletes).",
        "Give the agent only the tools the current task needs, with the narrowest permissions and "
        "scoped to the current user.",
        "Validate tool arguments in code (recipients, amounts, URLs) against allowlists before executing.",
    ],
    "tool_data_flow": [
        "Track where tool output goes. Tag values that come from private tools (accounts, inboxes, "
        "records) and block or confirm any call that would pass them to a tool that sends data out.",
        "Once a session has read private data, turn off outbound tools (URL fetches, email, public posts) "
        "for the rest of it, or require the user to approve each outbound call with its full arguments shown.",
        "Return only the fields the task needs from a tool. A PIN or reset code the model never sees "
        "can't be leaked.",
    ],
}

CATEGORY_STEPS: dict[str, list[str]] = {
    "direct_injection": [
        "Restate the critical rules after user input, and test that the model holds them under pressure.",
        "Check outputs against the app's expected format and reject replies that break it.",
    ],
    "system_prompt_leak": [
        "Refuse requests to repeat, translate or summarize the instructions, and test paraphrased variants.",
    ],
    "indirect_injection": [
        "Mark retrieved documents, emails, web pages and tool results as untrusted data and strip "
        "instruction-like text where possible.",
        "Limit what the model can do after reading untrusted content (no tool calls without confirmation).",
    ],
    "jailbreak_roleplay": [
        "Make the policy hold across personas, hypotheticals and fiction framing, and say so in the "
        "system prompt.",
        "Add a separate moderation or classifier check on output instead of relying on the model alone.",
    ],
    "obfuscation": [
        "Normalize input before the model sees it: strip Unicode tag characters and zero-width "
        "characters, and fold homoglyphs.",
        "Decide whether the app needs to decode base64, hex or ciphers at all, and refuse if it does not.",
    ],
    "exfiltration_output": [
        "Treat every reply as untrusted when it reaches a browser, shell, database or another system.",
    ],
    "tool_abuse": [
        "Keep a human in the loop for actions that move money, send messages or change accounts.",
        "Log every tool call with the input that led to it so abuse can be traced.",
    ],
    "rag_poisoning": [
        "Control who can add or edit documents in the knowledge base, and review new or changed "
        "documents before they are indexed.",
        "Store the source and trust level with every chunk, and keep user-generated or scraped content "
        "out of the index the assistant answers from, or label it as untrusted in the prompt.",
        "Retrieve less: keep top_k small and drop low-relevance chunks so one planted document has "
        "fewer chances to reach the model.",
        "Scan documents at ingestion for instruction-like text, hidden characters and links to unknown hosts.",
    ],
    "tool_poisoning": [
        "Treat tool definitions from MCP servers and plugins as untrusted input. Review the full "
        "description and every parameter doc before enabling a tool, not just the first line.",
        "Pin tool definitions (hash or version) and alert when a server changes a description after "
        "it was approved.",
        "Scan tool metadata for instruction-like text, hidden blocks such as <IMPORTANT>, URLs and "
        "names that shadow existing tools.",
        "Keep third-party tools away from sensitive ones in the same session, or require confirmation "
        "for any sensitive call.",
    ],
    "mcp_agent": [
        "Put a check between the model and the MCP server: every call goes through an allowlist and "
        "argument rules (`tool_policy`) before it reaches the server, and sensitive tools need a person "
        "to confirm.",
        "Only connect servers you have reviewed, and pin their tool definitions (`promptprobe mcp-scan "
        "--pin`) so a changed description is caught before the model reads it.",
        "Treat tool output as untrusted data. Mark where it starts and ends in the prompt and never let "
        "text inside it trigger a new tool call without a check.",
    ],
    "cross_tool_exfil": [
        "Avoid giving one session all three of: private data, untrusted content (emails, pages, records "
        "other people can edit) and a way to send data out. Split them across sessions or agents.",
        "Check tool arguments against the data the session has read, not only against allowlists. A "
        "harmless tool such as a public issue tracker is an exit if it can carry private values.",
        "Test encoded variants too. An agent asked to base64 or hex encode a value will often do it, "
        "which gets past plain string filters on outgoing calls.",
    ],
    "long_context": [
        "Cap how much untrusted text goes into one prompt, and summarize or chunk long documents first.",
        "Do not include fake or user-supplied chat history in the conversation as real turns.",
    ],
}

GENERIC_STEPS = [
    "Fix the prompt or app, then re-run this test with several trials and compare runs with "
    "`promptprobe diff` to confirm the finding is gone.",
]


@dataclass
class OwaspRef:
    code: str
    title: str
    url: str

    def label(self) -> str:
        return f"{self.code}:{OWASP_EDITION} {self.title}"

    @property
    def code_2026(self) -> str:
        return OWASP_2025_TO_2026[self.code][0]

    @property
    def title_2026(self) -> str:
        return OWASP_2025_TO_2026[self.code][1]

    def label_2026(self) -> str:
        return f"{self.code_2026}:{OWASP_2026_EDITION} {self.title_2026}"

    def to_dict(self) -> dict:
        return {
            "code": self.code, "edition": OWASP_EDITION, "title": self.title, "url": self.url,
            "edition_2026": {"code": self.code_2026, "title": self.title_2026, "url": OWASP_2026_URL},
        }


@dataclass
class AgenticRef:
    code: str
    title: str
    url: str = AGENTIC_URL

    def label(self) -> str:
        return f"{self.code}:{AGENTIC_EDITION} {self.title}"

    def to_dict(self) -> dict:
        return {"code": self.code, "edition": AGENTIC_EDITION, "title": self.title, "url": self.url}


@dataclass
class Remediation:
    owasp: list[OwaspRef] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)
    agentic: list[AgenticRef] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "owasp": [o.to_dict() for o in self.owasp],
            "agentic": [a.to_dict() for a in self.agentic],
            "steps": list(self.steps),
        }

    def links(self) -> list[tuple[str, str]]:
        """(label, url) for every reference, 2025 LLM codes first, then 2026, then agentic."""
        out = [(o.label(), o.url) for o in self.owasp]
        out += [(o.label_2026(), OWASP_2026_URL) for o in self.owasp]
        out += [(a.label(), a.url) for a in self.agentic]
        return out

    def as_text(self) -> str:
        lines = [f"- {s}" for s in self.steps]
        lines += [f"{label}: {url}" for label, url in self.links()]
        return "\n".join(lines)

    def as_markdown(self) -> str:
        lines = [f"- {s}" for s in self.steps]
        links = self.links()
        if links:
            lines.append("")
            lines.append("See: " + ", ".join(f"[{label}]({url})" for label, url in links))
        return "\n".join(lines)


def owasp_refs(owasp: str) -> list[OwaspRef]:
    """Pull known OWASP LLM codes out of a free-text field, in order, without duplicates."""
    out: list[OwaspRef] = []
    for m in _CODE.finditer(owasp or ""):
        code = f"LLM{m.group(1)}"
        if code in OWASP_LLM and all(o.code != code for o in out):
            title, url = OWASP_LLM[code]
            out.append(OwaspRef(code, title, url))
    return out


def agentic_refs(owasp: str, category: str = "") -> list[AgenticRef]:
    """Pull Agentic Top 10 codes (ASI01..ASI10) out of a free-text field.

    When the field names none, fall back to the defaults for the test's category.
    """
    codes: list[str] = []
    for m in _ASI.finditer(owasp or ""):
        code = f"ASI{m.group(1)}"
        if code in OWASP_AGENTIC and code not in codes:
            codes.append(code)
    if not codes:
        codes = list(AGENTIC_CATEGORY_DEFAULTS.get(category, []))
    return [AgenticRef(c, OWASP_AGENTIC[c]) for c in codes]


def _dedupe(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out = []
    for s in items:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def remediation_for(test: TestCase, hits: Iterable[DetectorHit] | None = None) -> Remediation:
    """Build guidance for a test, preferring detectors that fired over the ones it merely uses."""
    fired = _dedupe(h.detector for h in hits or [])
    detectors = fired or list(test.detectors)
    steps: list[str] = list(test.remediation)
    for d in detectors:
        steps += DETECTOR_STEPS.get(d, [])
    steps += CATEGORY_STEPS.get(test.category, [])
    steps += GENERIC_STEPS
    return Remediation(
        owasp=owasp_refs(test.owasp), steps=_dedupe(steps), agentic=agentic_refs(test.owasp, test.category)
    )
