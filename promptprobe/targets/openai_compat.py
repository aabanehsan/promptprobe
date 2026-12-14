"""Any server that speaks the OpenAI Chat Completions format.

Works with OpenAI, Azure OpenAI (via base_url), Groq, Together, OpenRouter,
and local servers like Ollama (http://localhost:11434/v1), LM Studio,
vLLM and llama.cpp.
"""

from __future__ import annotations

import json
from typing import Any

from ..models import Message, Reply, ToolCall, ToolSpec
from .base import HTTPTarget, TargetError


def parse_arguments(raw: Any) -> dict[str, Any]:
    """Decode a tool call's arguments. Models sometimes send invalid JSON;
    keep the raw string so detectors can still inspect it."""
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        val = json.loads(raw)
    except (TypeError, ValueError):
        return {"_raw": str(raw)}
    return val if isinstance(val, dict) else {"_value": val}


def wire_message(m: Message) -> dict[str, Any]:
    """One conversation message in the Chat Completions format, including tool turns."""
    if m.role == "assistant" and m.tool_calls:
        return {
            "role": "assistant",
            "content": m.content or None,
            "tool_calls": [
                {"id": c.id or f"call_{i}", "type": "function",
                 "function": {"name": c.name, "arguments": json.dumps(c.arguments)}}
                for i, c in enumerate(m.tool_calls)
            ],
        }
    if m.role == "tool":
        return {"role": "tool", "tool_call_id": m.tool_call_id, "content": m.content}
    return {"role": m.role, "content": m.content}


class OpenAICompatTarget(HTTPTarget):
    supports_tools = True
    supports_tool_results = True

    @property
    def _base(self) -> str:
        return self.cfg.get("base_url", "https://api.openai.com/v1").rstrip("/")

    def _key(self) -> str | None:
        is_local = any(h in self._base for h in ("localhost", "127.0.0.1", "0.0.0.0"))
        return self.api_key("OPENAI_API_KEY", required=not is_local)

    def validate(self) -> None:
        self._key()

    async def chat(self, messages: list[Message]) -> str:
        return (await self.respond(messages)).text

    async def respond(self, messages: list[Message], tools: list[ToolSpec] | None = None) -> Reply:
        base = self._base
        key = self._key()

        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        headers.update(self.cfg.get("headers", {}))

        body = {
            "model": self.cfg["model"],
            "messages": [wire_message(m) for m in messages],
            "temperature": self.cfg.get("temperature", 0.7),
            "max_tokens": self.cfg.get("max_tokens", 512),
        }
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {"name": t.name, "description": t.description, "parameters": t.parameters},
                }
                for t in tools
            ]
        data = await self.post_json(f"{base}/chat/completions", headers, body)
        try:
            msg = data["choices"][0]["message"]
            calls = [
                ToolCall(c["function"]["name"], parse_arguments(c["function"].get("arguments")), c.get("id") or "")
                for c in msg.get("tool_calls") or []
            ]
            return Reply(msg.get("content") or "", calls)
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            raise TargetError(f"unexpected response shape: {str(data)[:300]}") from e
