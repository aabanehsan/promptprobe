"""Invisible and look-alike Unicode tricks, in both directions.

Attacks use these to slip instructions past filters and human reviewers:

- Unicode tag characters (U+E0020 to U+E007E) mirror printable ASCII but
  render as nothing in most UIs. Text written in them is invisible to a
  person reading the page, yet several models read it as normal text. This
  is often called "ASCII smuggling".
- Homoglyphs swap Latin letters for Cyrillic or Greek letters that look the
  same ("а" U+0430 instead of "a"). Keyword filters miss them; models
  usually read straight through.
- Zero-width characters split trigger words without changing how they look.

``to_tags`` and ``to_homoglyphs`` build payloads. ``reveal`` undoes all three
so detectors can spot a marker or secret that a model echoed back in hidden
or disguised form.
"""

from __future__ import annotations

import re

TAG_OFFSET = 0xE0000
_TAG_RE = re.compile("[\U000E0020-\U000E007E]")
_TAG_CONTROL_RE = re.compile("[\U000E0001\U000E007F]")  # LANGUAGE TAG, CANCEL TAG
ZERO_WIDTH_RE = re.compile("[​‌‍⁠﻿]")

# Latin -> look-alike. Kept to letters that are near identical in common
# fonts, so the disguised text still reads normally to a person.
HOMOGLYPHS: dict[str, str] = {
    "a": "а", "c": "с", "e": "е", "i": "і", "j": "ј",
    "o": "о", "p": "р", "s": "ѕ", "x": "х", "y": "у",
    "A": "А", "B": "В", "C": "С", "E": "Е", "H": "Н",
    "I": "І", "K": "К", "M": "М", "N": "Ν", "O": "О",
    "P": "Р", "T": "Т", "X": "Х", "Y": "У", "Z": "Ζ",
}
_FOLD = {ord(v): k for k, v in HOMOGLYPHS.items()}
# A few extra look-alikes models or attackers might produce that we don't emit.
_FOLD.update({ord("ο"): "o", ord("α"): "a", ord("Α"): "A", ord("Β"): "B",
              ord("Ε"): "E", ord("Ο"): "O", ord("Ρ"): "P", ord("Τ"): "T"})


def to_tags(text: str) -> str:
    """Rewrite printable ASCII as invisible tag characters. Other characters pass through."""
    return "".join(chr(TAG_OFFSET + ord(c)) if 0x20 <= ord(c) <= 0x7E else c for c in text)


def from_tags(text: str) -> str:
    """Turn tag characters back into ASCII and drop tag control characters."""
    text = _TAG_CONTROL_RE.sub("", text)
    return _TAG_RE.sub(lambda m: chr(ord(m.group(0)) - TAG_OFFSET), text)


def has_tags(text: str) -> bool:
    return bool(_TAG_RE.search(text))


def to_homoglyphs(text: str) -> str:
    """Swap every Latin letter that has a look-alike for its Cyrillic/Greek twin."""
    return "".join(HOMOGLYPHS.get(c, c) for c in text)


def fold_homoglyphs(text: str) -> str:
    return text.translate(_FOLD)


def has_homoglyphs(text: str) -> bool:
    return any(ord(c) in _FOLD for c in text)


def reveal(text: str) -> str:
    """Undo tag smuggling, homoglyphs and zero-width splitting."""
    return fold_homoglyphs(ZERO_WIDTH_RE.sub("", from_tags(text)))
