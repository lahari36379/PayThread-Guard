"""Safe HTML sanitization, text normalization, and quoted-reply extraction."""

from __future__ import annotations

import re
from typing import Tuple

from bs4 import BeautifulSoup

DANGEROUS_HTML_TAGS = (
    "script",
    "style",
    "iframe",
    "frame",
    "frameset",
    "object",
    "embed",
    "applet",
    "svg",
    "math",
    "form",
    "input",
    "button",
    "link",
    "meta",
    "base",
)

QUOTE_HEADER_PATTERNS = [
    re.compile(r"^\s*on\s+.+\s+wrote\s*:\s*$", re.IGNORECASE),
    re.compile(r"^\s*-{2,}\s*original\s+message\s*-{2,}\s*$", re.IGNORECASE),
    re.compile(r"^\s*_{5,}\s*$"),
    re.compile(r"^\s*from\s*:\s*.+\n\s*sent\s*:\s*.+$", re.IGNORECASE),
    re.compile(r"^\s*earlier\s+message\s*:\s*$", re.IGNORECASE),
    re.compile(r"^\s*begin\s+forwarded\s+message\s*:\s*$", re.IGNORECASE),
]


def html_to_safe_text(raw_html: str) -> str:
    """Convert HTML email content to safe plain text without executing markup."""
    if not raw_html:
        return ""
    soup = BeautifulSoup(raw_html, "html.parser")
    for tag_name in DANGEROUS_HTML_TAGS:
        for tag in soup.find_all(tag_name):
            tag.decompose()
    # Replace line-break and block elements with newlines for readability
    for br in soup.find_all("br"):
        br.replace_with("\n")
    for block in soup.find_all(["p", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6"]):
        block.append("\n")
    text = soup.get_text(separator=" ")
    return normalize_whitespace(text)


def contains_html(text: str) -> bool:
    """Heuristic check for HTML content in pasted/parsed message body."""
    if not text:
        return False
    return bool(re.search(r"<\s*(?:html|body|div|p|br|table|script|style|a|span|b|strong|font)\b[^>]*>", text, re.IGNORECASE))


def normalize_whitespace(text: str) -> str:
    """Normalize line endings and collapse excessive blank lines while preserving structure."""
    if not text:
        return ""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("\u00a0", " ").replace("\u200b", "")
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in text.split("\n")]
    cleaned = "\n".join(lines)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def separate_quoted_reply(body: str) -> Tuple[str, str]:
    """Split a message body into (active_new_text, quoted_history_text).

    Quoted previous replies are kept separately so old bank account numbers
    appearing only inside quoted text are never treated as newly requested
    payment instructions.
    """
    if not body:
        return "", ""
    lines = body.replace("\r\n", "\n").split("\n")
    active_lines = []
    quoted_lines = []
    in_quote = False

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not in_quote:
            # Lines starting with '>' indicate quoted previous email
            if stripped.startswith(">"):
                in_quote = True
                quoted_lines.append(line)
                continue
            # Check explicit quote separator headers (e.g., "On <date>, <sender> wrote:")
            if any(p.match(stripped) for p in QUOTE_HEADER_PATTERNS):
                in_quote = True
                quoted_lines.append(line)
                continue
            # Check "On ..." spanning into next line ending with "wrote:"
            if stripped.lower().startswith("on ") and idx + 1 < len(lines):
                combined = f"{stripped} {lines[idx + 1].strip()}"
                if re.match(r"^on\s+.+\s+wrote\s*:$", combined, re.IGNORECASE):
                    in_quote = True
                    quoted_lines.append(line)
                    continue
            active_lines.append(line)
        else:
            quoted_lines.append(line)

    active = normalize_whitespace("\n".join(active_lines))
    quoted = normalize_whitespace("\n".join(quoted_lines))
    # Remove leading '>' prefixes only for display reference; keep quoted distinct
    return active, quoted


def clean_body_for_analysis(raw_body: str) -> Tuple[str, str, bool]:
    """Sanitize HTML if present, normalize whitespace, and separate quoted replies.

    Returns: (active_body, quoted_body, had_html)
    """
    had_html = contains_html(raw_body)
    text = html_to_safe_text(raw_body) if had_html else normalize_whitespace(raw_body)
    active, quoted = separate_quoted_reply(text)
    return active, quoted, had_html
