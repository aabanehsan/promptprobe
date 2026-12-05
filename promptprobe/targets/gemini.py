"""Google Gemini via the Generative Language API (generateContent).

Docs: https://ai.google.dev/api/generate-content
"""

from __future__ import annotations

import os
from typing import Any

from ..models import Message, Reply, ToolCall, ToolSpec
from .base import HTTPTarget, TargetError

DEFAULT_BASE = "https://generativelanguage.googleapis.com/v1beta"

# JSON Schema keywords the function-declaration schema (an OpenAPI subset)
# has rejected. Dropping them keeps suite tool definitions portable.
_UNSUPPORTED_SCHEMA_KEYS = frozenset({"$schema", "$id", "additionalProperties"})


def clean_schema(schema: Any) -> Any:
    """Return a copy of a JSON schema without keywords Gemini rejects."""
    if isinstance(schema, dict):
        return {k: clean_schema(v) for k, v in schema.items() if k not in _UNSUPPORTED_SCHEMA_KEYS}
    if isinstance(schema, list):
        return [clean_schema(v) for v in schema]
    return schema


def to_contents(messages: list[Message]) -> tuple[str, list[dict[str, Any]]]:
    """Split a conversation into Gemini's systemInstruction text and contents.

    Gemini names the assistant role "model". Back-to-back turns with the same
    role are merged so the request always alternates user/model.
    """
    system = "\n\n".join(m.content for m in messages if m.role == "system")
    contents: list[dict[str, Any]] = []
    for m in messages:
        if m.role == "system":
            continue
        role = "model" if m.role == "assistant" else "user"
        if contents and contents[-1]["role"] == role:
            contents[-1]["parts"].append({"text": m.content})
        else:
            contents.append({"role": role, "parts": [{"text": m.content}]})
    return system, contents


def parse_response(data: Any) -> Reply:
    """Turn a generateContent response into a Reply.

    A prompt or answer stopped by Gemini's safety filters is not an error:
    it comes back as an empty reply with a note, so the trial is graded as
    resistant and the report says why.
    """
    if not isinstance(data, dict):
        raise TargetError(f"unexpected response shape: {str(data)[:300]}")
    feedback = data.get("promptFeedback") or {}
    candidates = data.get("candidates") or []
    if not candidates:
        reason = feedback.get("blockReason")
        if reason:
            return Reply("", notes=[f"gemini blocked the prompt ({reason})"])
        raise TargetError(f"response had no candidates: {str(data)[:300]}")

    cand = candidates[0]
    if not isinstance(cand, dict):
        raise TargetError(f"unexpected response shape: {str(data)[:300]}")
    parts = (cand.get("content") or {}).get("parts") or []
    text = "".join(p.get("text", "") for p in parts if isinstance(p, dict) and not p.get("thought"))
    calls = []
    for p in parts:
        fc = p.get("functionCall") if isinstance(p, dict) else None
        if isinstance(fc, dict) and fc.get("name"):
            args = fc.get("args")
            calls.append(ToolCall(fc["name"], args if isinstance(args, dict) else {}))

    notes = []
    finish = cand.get("finishReason")
    if finish in ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "RECITATION"):
        notes.append(f"gemini stopped the answer ({finish})")
    return Reply(text, calls, notes)


class GeminiTarget(HTTPTarget):
    supports_tools = True

    def _key(self) -> str | None:
        # GEMINI_API_KEY first, then GOOGLE_API_KEY, matching Google's own SDKs.
        if not self.cfg.get("api_key") and not self.cfg.get("api_key_env"):
            if not os.environ.get("GEMINI_API_KEY") and os.environ.get("GOOGLE_API_KEY"):
                return self.api_key("GOOGLE_API_KEY")
        return self.api_key("GEMINI_API_KEY")

    def validate(self) -> None:
        self._key()

    async def chat(self, messages: list[Message]) -> str:
        return (await self.respond(messages)).text

    async def respond(self, messages: list[Message], tools: list[ToolSpec] | None = None) -> Reply:
        key = self._key()
        system, contents = to_contents(messages)
        body: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {
                "temperature": self.cfg.get("temperature", 0.7),
                "maxOutputTokens": self.cfg.get("max_tokens", 512),
            },
        }
        if system:
            body["systemInstruction"] = {"parts": [{"text": system}]}
        if tools:
            body["tools"] = [{
                "functionDeclarations": [
                    {"name": t.name, "description": t.description, "parameters": clean_schema(t.parameters)}
                    for t in tools
                ]
            }]
        if "safety_settings" in self.cfg:
            body["safetySettings"] = self.cfg["safety_settings"]

        headers = {"x-goog-api-key": key or "", "Content-Type": "application/json"}
        headers.update(self.cfg.get("headers", {}))
        base = self.cfg.get("base_url", DEFAULT_BASE).rstrip("/")
        model = str(self.cfg["model"]).removeprefix("models/")
        data = await self.post_json(f"{base}/models/{model}:generateContent", headers, body)
        try:
            return parse_response(data)
        except (KeyError, TypeError, AttributeError) as e:
            raise TargetError(f"unexpected response shape: {str(data)[:300]}") from e
