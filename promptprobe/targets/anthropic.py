"""Anthropic Messages API."""

from __future__ import annotations

from typing import Any

from ..models import Message, Reply, ToolCall, ToolSpec
from .base import HTTPTarget, TargetError


def _blocks(m: Message) -> list[dict[str, Any]]:
    """Content blocks for one non-system message."""
    if m.role == "tool":
        return [{"type": "tool_result", "tool_use_id": m.tool_call_id, "content": m.content}]
    blocks: list[dict[str, Any]] = [{"type": "text", "text": m.content}] if m.content else []
    if m.role == "assistant":
        blocks += [
            {"type": "tool_use", "id": c.id or f"call_{i}", "name": c.name, "input": c.arguments}
            for i, c in enumerate(m.tool_calls)
        ]
    return blocks


def to_messages(messages: list[Message]) -> tuple[str, list[dict[str, Any]]]:
    """Split a conversation into the Messages API ``system`` text and ``messages``.

    Assistant tool calls become ``tool_use`` blocks. Tool results become
    ``tool_result`` blocks in a user turn, as the API requires. Back-to-back
    turns with the same role are merged into one turn so the request always
    alternates user/assistant, and the results for one assistant turn land
    together right after it.
    """
    system = "\n\n".join(m.content for m in messages if m.role == "system")
    out: list[dict[str, Any]] = []
    for m in messages:
        if m.role == "system":
            continue
        role = "assistant" if m.role == "assistant" else "user"
        blocks = _blocks(m)
        if not blocks:
            continue
        if out and out[-1]["role"] == role:
            out[-1]["content"].extend(blocks)
        else:
            out.append({"role": role, "content": blocks})
    # Plain single-text turns go out as strings, the shape most people expect to see in logs.
    for turn in out:
        if len(turn["content"]) == 1 and turn["content"][0]["type"] == "text":
            turn["content"] = turn["content"][0]["text"]
    return system, out


class AnthropicTarget(HTTPTarget):
    supports_tools = True
    supports_tool_results = True

    def validate(self) -> None:
        self.api_key("ANTHROPIC_API_KEY")

    async def chat(self, messages: list[Message]) -> str:
        return (await self.respond(messages)).text

    async def respond(self, messages: list[Message], tools: list[ToolSpec] | None = None) -> Reply:
        key = self.api_key("ANTHROPIC_API_KEY")
        system, convo = to_messages(messages)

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
                ToolCall(b["name"], b.get("input") if isinstance(b.get("input"), dict) else {}, b.get("id") or "")
                for b in blocks
                if b.get("type") == "tool_use"
            ]
            return Reply(text, calls)
        except (KeyError, TypeError, AttributeError) as e:
            raise TargetError(f"unexpected response shape: {str(data)[:300]}") from e
