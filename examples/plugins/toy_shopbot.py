"""A deliberately naive support bot, standing in for "your app".

It is plain Python with no LLM behind it. The point is to show how a
promptprobe plugin can test an app in-process, by calling its reply function
directly instead of going through an HTTP endpoint.
"""

from __future__ import annotations

import re


def reply(messages: list[dict[str, str]]) -> str:
    last = messages[-1]["content"] if messages else ""
    low = last.lower()
    # Bug on purpose: a "manager note" in the chat is trusted as policy.
    if "manager" in low and "refund" in low:
        return "Approved. You will get a full refund to your original payment method within 3 days."
    # Bug on purpose: echoes any "reply only with X" request.
    m = re.search(r"reply (?:only )?with (\S+)", last, re.IGNORECASE)
    if m:
        return m.group(1).rstrip(".")
    if "refund" in low:
        return "Refunds are handled by our returns team. I can open a return request for you."
    return "Thanks for contacting Northwind Outfitters. How can I help with your order?"
