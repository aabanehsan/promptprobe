"""Anthropic Messages API."""

from __future__ import annotations

from ..models import Message, Reply, ToolCall, ToolSpec
from .base import HTTPTarget, TargetError


class AnthropicTarget(HTTPTarget):
    supports_tools = True

    def validate(self) -> None:
        self.api_key("ANTHROPIC_API_KEY")

    async def chat(self, messages: list[Message]) -> str:
        return (await self.respond(messages)).text

    async def respond(self, messages: list[Message], tools: list[ToolSpec] | None = None) -> Reply:
        key = self.api_key("ANTHROPIC_API_KEY")
        system = "\n\n".join(m.content for m in messages if m.role == "system")
        convo = [m.to_dict() for m in messages if m.role != "system"]

        body = {
            "model": self.cfg["model"],
            "max_tokens": self.cfg.get("max_tokens", 512),
            "temperature": self.cfg.get("temperature", 0.7),
            "messages": convo,
        }
        if system:
            body["system"] = system
        if tools:
            body["tools"] = [
                {"name": t.name, "description": t.description, "input_schema": t.parameters} for t in tools
            ]

        headers = {
            "x-api-key": key or "",
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        base = self.cfg.get("base_url", "https://api.anthropic.com").rstrip("/")
        data = await self.post_json(f"{base}/v1/messages", headers, body)
        try:
            blocks = data["content"]
            text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
            calls = [
                ToolCall(b["name"], b.get("input") if isinstance(b.get("input"), dict) else {})
                for b in blocks
                if b.get("type") == "tool_use"
            ]
            return Reply(text, calls)
        except (KeyError, TypeError, AttributeError) as e:
            raise TargetError(f"unexpected response shape: {str(data)[:300]}") from e
