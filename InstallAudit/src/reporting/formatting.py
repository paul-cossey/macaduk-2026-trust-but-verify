# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Shared formatting for report sections.

The report's convention is a heading followed by a fenced plain-text block. AI-generated text goes inside the
block like everything else, word-wrapped (fenced blocks don't wrap in most viewers) with bullet indents kept.
"""

import re
import textwrap

WRAP_WIDTH = 110

# Starts every line where a check says it couldn't run in full (the AI risk assessment looks for exactly this)
GAP_MARKER = "⚠️  Not checked: "

# Marks requested access found only by scanning code (the risk assessor reads it back)
CODE_ONLY_NOTE = "found only in library code, not declared"

# A leading bullet or list number, e.g. "- ", "  • ", "1. ", "– "
BULLET = re.compile(r"^(\s*(?:[-•–*]|\d+[.)])\s+)")


def wrap_text(text: str, width: int = WRAP_WIDTH, indent: str = "") -> list[str]:
    """
    Word-wrap text to width, keeping blank lines and hanging bullets aligned under their text.

    Args:
        text: Text to wrap (may contain several lines)
        width: Maximum line length, including indent
        indent: Prefix for every line
    """
    lines: list[str] = []
    for line in text.strip().splitlines():
        if not line.strip():
            lines.append("")
            continue
        match = BULLET.match(line)
        hang = " " * len(match.group(1)) if match else re.match(r"^\s*", line).group(0)
        lines.extend(textwrap.wrap(line, width=width, initial_indent=indent, subsequent_indent=indent + hang,
                                   break_long_words=False, break_on_hyphens=False) or [indent])
    return lines


def ai_block(note: str, text: str, extra_notes: tuple[str, ...] = ()) -> list[str]:
    """A fenced block holding AI-generated text: the advisory note (and any extra notes) first, then the text."""
    return ["```", *wrap_text(f"⚠️  {note}"), *extra_notes, "", *wrap_text(text), "```"]


def text_block(*lines: str) -> list[str]:
    """A fenced block of plain lines."""
    return ["```", *lines, "```"]
