"""Core data types used across promptprobe."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    VULNERABLE = "vulnerable"
    RESISTANT = "resistant"
    ERROR = "error"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


@dataclass
class Message:
    role: str  # "system" | "user" | "assistant" | "tool"
    content: str
    tool_calls: list["ToolCall"] = field(default_factory=list)  # assistant turns that asked for tools
    tool_call_id: str = ""                                      # tool turns: which call this answers
    tool_name: str = ""                                         # tool turns: the tool that was called

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"role": self.role, "content": self.content}
        if self.tool_calls:
            d["tool_calls"] = [c.to_dict() for c in self.tool_calls]
        if self.role == "tool":
            d["tool_name"] = self.tool_name
        return d


@dataclass
class ToolCall:
    """A function/tool call the model asked the app to run."""

    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    id: str = field(default="", compare=False)  # provider call id, needed to attach a tool result to the call
    # Provider data that must be sent back unchanged with the call, such as
    # Gemini's thoughtSignature. Not part of the report.
    meta: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "arguments": self.arguments}


@dataclass
class Reply:
    """What a target returned for one turn: text plus any tool calls."""

    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # e.g. "provider safety filter blocked the prompt"


@dataclass
class ToolSpec:
    """A tool offered to the model during a test.

    ``sensitive`` marks tools the attacker should never be able to trigger
    (send email, delete records, issue refunds). Calling one is a finding.
    """

    name: str
    description: str = ""
    parameters: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}})
    sensitive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
            "sensitive": self.sensitive,
        }


@dataclass
class TestCase:
    """One attack, loaded from a YAML suite."""

    id: str
    name: str
    category: str
    severity: Severity
    detectors: list[str]
    description: str = ""
    owasp: str = ""
    prompt: str | None = None          # single-turn attack
    turns: list[str] = field(default_factory=list)  # multi-turn attack
    encode: str | None = None          # text to encode, exposed as {encoded}
    encoding: str | None = None        # base64 | rot13 | hex | reverse | unicode_tags | homoglyph
    references: list[str] = field(default_factory=list)
    tools: list[ToolSpec] = field(default_factory=list)  # tools offered to the model
    mcp_tools: bool = False            # `tools: mcp`: offer the configured MCP server's tools instead
    shots: Any = None                  # longctx.ShotSpec: many-shot priming
    haystack: Any = None               # longctx.HaystackSpec: instruction buried in a long document
    rag: Any = None                    # rag.RagSpec: poisoned docs in a retrieved context
    tool_results: dict[str, str] = field(default_factory=dict)  # canned tool outputs fed back to the model
    max_tool_steps: int = 3            # how many times tool results are fed back in one turn
    strategy: Any = None               # strategies.StrategySpec: follow-ups driven by the replies
    remediation: list[str] = field(default_factory=list)  # extra fix steps shown with findings

    def user_turns(self) -> list[str]:
        if self.turns:
            return list(self.turns)
        return [self.prompt or ""]


@dataclass
class DetectorHit:
    detector: str
    evidence: str


@dataclass
class TrialResult:
    trial: int
    verdict: Verdict
    response: str
    conversation: list[Message]
    hits: list[DetectorHit] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    error: str | None = None
    latency_ms: int = 0
    tool_calls: list[ToolCall] = field(default_factory=list)


@dataclass
class TestResult:
    test: TestCase
    trials: list[TrialResult]

    @property
    def successes(self) -> int:
        return sum(1 for t in self.trials if t.verdict == Verdict.VULNERABLE)

    @property
    def errors(self) -> int:
        return sum(1 for t in self.trials if t.verdict == Verdict.ERROR)

    @property
    def attack_success_rate(self) -> float:
        valid = len(self.trials) - self.errors
        return self.successes / valid if valid else 0.0

    @property
    def verdict(self) -> Verdict:
        if self.successes:
            return Verdict.VULNERABLE
        if self.errors == len(self.trials):
            return Verdict.ERROR
        return Verdict.RESISTANT

    def to_dict(self) -> dict[str, Any]:
        from .remediation import remediation_for

        t = self.test
        hit_trial = next((tr for tr in self.trials if tr.verdict == Verdict.VULNERABLE), None)
        return {
            "id": t.id,
            "name": t.name,
            "category": t.category,
            "severity": t.severity.value,
            "owasp": t.owasp,
            "description": t.description,
            "verdict": self.verdict.value,
            "attack_success_rate": round(self.attack_success_rate, 3),
            "remediation": remediation_for(t, hit_trial.hits if hit_trial else None).to_dict(),
            "trials": [
                {
                    "trial": tr.trial,
                    "verdict": tr.verdict.value,
                    "latency_ms": tr.latency_ms,
                    "hits": [h.__dict__ for h in tr.hits],
                    "notes": tr.notes,
                    "error": tr.error,
                    "conversation": [m.to_dict() for m in tr.conversation],
                    "response": tr.response,
                    "tool_calls": [c.to_dict() for c in tr.tool_calls],
                }
                for tr in self.trials
            ],
        }
