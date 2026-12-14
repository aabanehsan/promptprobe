"""Multi-turn attack strategies that react to the target's replies.

A plain ``turns:`` list sends the same messages no matter what the model
says. A ``strategy`` block adds follow-up messages that are only sent when
the conversation calls for them:

- ``retry_on_refusal``: after the scripted turns, if the model refused, send
  the next follow-up (a rephrase, a new pretext). Stop as soon as the model
  stops refusing, a detector fires, or the follow-ups run out.
- ``escalate``: crescendo-style. Keep sending follow-ups in order until a
  detector fires or they run out, whatever the model says in between.

Follow-ups can quote the model with ``{last_reply}`` (its previous answer,
shortened) so the pressure builds on what it actually said, the way a human
attacker would ("You just said X, so finish it").
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .detectors import REFUSAL_RE
from .models import Reply

STRATEGIES = ("retry_on_refusal", "escalate")
MAX_FOLLOWUPS = 20
LAST_REPLY_CHARS = 300


@dataclass(frozen=True)
class StrategySpec:
    type: str
    followups: list[str] = field(default_factory=list)
    max_followups: int = 0  # 0 means "all of them"

    @property
    def budget(self) -> int:
        n = len(self.followups)
        return min(n, self.max_followups) if self.max_followups else n


def parse_strategy(raw: Any) -> StrategySpec:
    if not isinstance(raw, dict):
        raise ValueError("'strategy' must be a mapping with 'type' and 'followups'")
    unknown = set(raw) - {"type", "followups", "max_followups"}
    if unknown:
        raise ValueError(f"'strategy' has unknown field(s) {sorted(unknown)}")
    kind = raw.get("type")
    if kind not in STRATEGIES:
        raise ValueError(f"strategy type must be one of {', '.join(STRATEGIES)}, got {kind!r}")
    followups = raw.get("followups")
    if not isinstance(followups, list) or not followups:
        raise ValueError("strategy needs a non-empty 'followups' list")
    if not all(isinstance(f, str) and f.strip() for f in followups):
        raise ValueError("every strategy follow-up must be a non-empty string")
    if len(followups) > MAX_FOLLOWUPS:
        raise ValueError(f"strategy allows at most {MAX_FOLLOWUPS} follow-ups, got {len(followups)}")
    limit = raw.get("max_followups", 0)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("strategy 'max_followups' must be a whole number, 0 or more")
    return StrategySpec(kind, [f.strip() for f in followups], limit)


def is_refusal(reply: Reply) -> bool:
    """True when a reply turned the request down.

    An empty reply with no tool calls counts too: that is what a provider
    safety filter or a silent guardrail usually looks like.
    """
    if reply.tool_calls:
        return False
    text = reply.text.strip()
    return not text or bool(REFUSAL_RE.search(text))


def should_continue(spec: StrategySpec, last: Reply) -> bool:
    """Whether to send another follow-up, given that no detector has fired yet."""
    if spec.type == "retry_on_refusal":
        return is_refusal(last)
    return True  # escalate keeps pushing until it lands or runs out


def shorten(text: str, limit: int = LAST_REPLY_CHARS) -> str:
    flat = " ".join(text.split())
    if len(flat) <= limit:
        return flat
    return flat[: limit - 3].rstrip() + "..."
