"""Email thread parsing module supporting raw pasted text and RFC 5322 .eml files.

Extracts headers, separates individual messages, decodes MIME/encoded headers,
handles HTML safely, strips repeated quoted blocks from active analysis text,
and orders messages chronologically while flagging ambiguous ordering.
"""

from __future__ import annotations

import email
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy
from email.header import decode_header
from email.utils import parseaddr, parsedate_to_datetime
from typing import Dict, List, Optional, Tuple

from core.preprocessing import clean_body_for_analysis, html_to_safe_text, normalize_whitespace
from utils.validators import normalize_domain


@dataclass
class ParsedMessage:
    """Structured representation of a single email message in a thread."""

    sequence_number: int
    sender_display_name: str = ""
    sender_email: str = ""
    sender_domain: str = ""
    recipient_email: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    subject: str = ""
    sent_at: Optional[str] = None
    sent_at_dt: Optional[datetime] = None
    original_message_id: Optional[str] = None
    in_reply_to: Optional[str] = None
    references: List[str] = field(default_factory=list)
    auth_results_header: str = ""
    raw_body: str = ""
    active_body: str = ""
    quoted_body: str = ""
    had_html: bool = False
    is_quoted: bool = False
    order_uncertain: bool = False
    source_name: str = "pasted_text"


@dataclass
class ParsedThread:
    """Parsed email conversation thread with ordering metadata."""

    subject: str
    messages: List[ParsedMessage]
    order_uncertain: bool = False
    order_warning: str = ""
    duplicate_messages_removed: int = 0
    has_auth_headers: bool = False


def _decode_mime_header(value: Optional[str]) -> str:
    if not value:
        return ""
    try:
        parts = decode_header(value)
        decoded = []
        for chunk, charset in parts:
            if isinstance(chunk, bytes):
                decoded.append(chunk.decode(charset or "utf-8", errors="replace"))
            else:
                decoded.append(str(chunk))
        return "".join(decoded).strip()
    except Exception:
        return str(value).strip()


def _parse_address_field(raw: str) -> Tuple[str, str, str]:
    """Return (display_name, email_address, normalized_domain)."""
    decoded = _decode_mime_header(raw)
    name, addr = parseaddr(decoded)
    addr = addr.strip().lower()
    if not addr and "@" in decoded:
        match = re.search(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", decoded)
        if match:
            addr = match.group(0).lower()
    domain = normalize_domain(addr) if addr else ""
    return name.strip(), addr, domain


def _parse_date_safe(raw_date: str) -> Tuple[Optional[str], Optional[datetime]]:
    if not raw_date or not raw_date.strip():
        return None, None
    raw = raw_date.strip()
    # Try RFC 2822 first
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds"), dt.astimezone(timezone.utc)
    except Exception:
        pass
    # Fallback common formats
    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%d %b %Y %H:%M",
        "%d %b %Y",
        "%d/%m/%Y %H:%M",
        "%d/%m/%Y",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
            return dt.isoformat(timespec="seconds"), dt
        except ValueError:
            continue
    return raw, None


def _extract_eml_body(msg: email.message.EmailMessage) -> Tuple[str, bool]:
    """Extract preferred plain-text or sanitized HTML body from a MIME email."""
    plain_parts: List[str] = []
    html_parts: List[str] = []
    had_html = False

    if msg.is_multipart():
        for part in msg.walk():
            ctype = (part.get_content_type() or "").lower()
            disp = (part.get_content_disposition() or "").lower()
            # Never execute or unpack attachments/macros
            if disp == "attachment":
                continue
            try:
                payload = part.get_payload(decode=True)
                charset = part.get_content_charset() or "utf-8"
                text = payload.decode(charset, errors="replace") if payload else ""
            except Exception:
                text = ""
            if ctype == "text/plain" and text.strip():
                plain_parts.append(text)
            elif ctype == "text/html" and text.strip():
                html_parts.append(text)
    else:
        ctype = (msg.get_content_type() or "").lower()
        try:
            payload = msg.get_payload(decode=True)
            charset = msg.get_content_charset() or "utf-8"
            text = payload.decode(charset, errors="replace") if payload else str(msg.get_payload() or "")
        except Exception:
            text = ""
        if ctype == "text/html":
            html_parts.append(text)
        else:
            plain_parts.append(text)

    if plain_parts:
        return "\n".join(plain_parts), False
    if html_parts:
        had_html = True
        return html_to_safe_text("\n".join(html_parts)), had_html
    return "", False


def parse_eml_bytes(raw_bytes: bytes, source_name: str = "uploaded.eml") -> ParsedMessage:
    """Parse a single RFC 5322 .eml file safely."""
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    sender_name, sender_email, sender_domain = _parse_address_field(str(msg.get("From", "")))
    _, recip_email, _ = _parse_address_field(str(msg.get("To", "")))
    _, reply_to, reply_to_domain = _parse_address_field(str(msg.get("Reply-To", "")))
    subject = _decode_mime_header(str(msg.get("Subject", "")))
    sent_iso, sent_dt = _parse_date_safe(str(msg.get("Date", "")))
    orig_id = _decode_mime_header(str(msg.get("Message-ID", ""))) or None
    in_reply_to = _decode_mime_header(str(msg.get("In-Reply-To", ""))) or None
    refs_raw = _decode_mime_header(str(msg.get("References", "")))
    refs = refs_raw.split() if refs_raw else []
    auth_hdr = _decode_mime_header(str(msg.get("Authentication-Results", "")))

    body_text, body_was_html = _extract_eml_body(msg)
    active, quoted, inline_html = clean_body_for_analysis(body_text)

    return ParsedMessage(
        sequence_number=1,
        sender_display_name=sender_name,
        sender_email=sender_email,
        sender_domain=sender_domain,
        recipient_email=recip_email,
        reply_to=reply_to,
        reply_to_domain=reply_to_domain,
        subject=subject,
        sent_at=sent_iso,
        sent_at_dt=sent_dt,
        original_message_id=orig_id,
        in_reply_to=in_reply_to,
        references=refs,
        auth_results_header=auth_hdr,
        raw_body=body_text,
        active_body=active,
        quoted_body=quoted,
        had_html=body_was_html or inline_html,
        source_name=source_name,
    )


_MSG_SPLIT_DELIMITER = re.compile(
    r"(?:\n\s*-{3,}\s*\n|\n\s*={3,}\s*\n|\n(?=Message\s+\d+\s*:)|\n(?=From\s*:\s*.+))",
    re.IGNORECASE,
)
_HEADER_LINE_RE = re.compile(
    r"^(From|To|Cc|Reply-To|Date|Sent|Subject|Message-ID|In-Reply-To|References|Authentication-Results)\s*:\s*(.*)$",
    re.IGNORECASE,
)


def _split_raw_thread_blocks(raw_text: str) -> List[str]:
    """Split a pasted multi-message conversation into individual message blocks."""
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        return []

    # Remove explicit "Message 1:" labels if used as separators
    normalized = re.sub(r"^\s*Message\s+\d+\s*:\s*\n", "", text, flags=re.IGNORECASE | re.MULTILINE)

    # First split on horizontal delimiters (---, ===)
    chunks = re.split(r"\n\s*(?:-{3,}|={3,})\s*\n", normalized)
    blocks: List[str] = []

    for chunk in chunks:
        chunk = chunk.strip()
        if not chunk:
            continue
        # Check if multiple non-quoted "From:" headers exist in one chunk
        lines = chunk.split("\n")
        current: List[str] = []
        seen_header_block = False
        in_body = False

        for line in lines:
            stripped = line.strip()
            is_from = bool(re.match(r"^From\s*:\s*.+", stripped, re.IGNORECASE))
            if is_from and in_body and current:
                # Start new message block unless line is quoted
                blocks.append("\n".join(current).strip())
                current = [line]
                seen_header_block = True
                in_body = False
                continue
            if _HEADER_LINE_RE.match(stripped) and not in_body:
                seen_header_block = True
            elif seen_header_block and not stripped:
                in_body = True
            elif seen_header_block and not _HEADER_LINE_RE.match(stripped):
                in_body = True
            current.append(line)

        if current:
            blocks.append("\n".join(current).strip())

    return [b for b in blocks if b]


def _parse_text_block(block: str, seq: int, source_name: str = "pasted_text") -> ParsedMessage:
    """Parse one plain-text message block containing optional email headers."""
    lines = block.split("\n")
    headers: Dict[str, str] = {}
    body_start_idx = 0

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            if headers:
                body_start_idx = idx + 1
                break
            continue
        m = _HEADER_LINE_RE.match(stripped)
        if m:
            key = m.group(1).lower()
            headers[key] = m.group(2).strip()
            body_start_idx = idx + 1
        else:
            body_start_idx = idx
            break

    raw_body = "\n".join(lines[body_start_idx:]).strip() if body_start_idx < len(lines) else ""
    if not headers and not raw_body:
        raw_body = block

    sender_name, sender_email, sender_domain = _parse_address_field(headers.get("from", ""))
    _, recip_email, _ = _parse_address_field(headers.get("to", ""))
    _, reply_to, reply_to_domain = _parse_address_field(headers.get("reply-to", ""))
    subject = headers.get("subject", "")
    date_raw = headers.get("date") or headers.get("sent", "")
    sent_iso, sent_dt = _parse_date_safe(date_raw)
    orig_id = headers.get("message-id") or None
    in_reply_to = headers.get("in-reply-to") or None
    refs = headers.get("references", "").split() if headers.get("references") else []
    auth_hdr = headers.get("authentication-results", "")

    active, quoted, had_html = clean_body_for_analysis(raw_body)

    return ParsedMessage(
        sequence_number=seq,
        sender_display_name=sender_name,
        sender_email=sender_email,
        sender_domain=sender_domain,
        recipient_email=recip_email,
        reply_to=reply_to,
        reply_to_domain=reply_to_domain,
        subject=subject,
        sent_at=sent_iso,
        sent_at_dt=sent_dt,
        original_message_id=orig_id,
        in_reply_to=in_reply_to,
        references=refs,
        auth_results_header=auth_hdr,
        raw_body=raw_body,
        active_body=active,
        quoted_body=quoted,
        had_html=had_html,
        source_name=source_name,
    )


def _deduplicate_messages(messages: List[ParsedMessage]) -> Tuple[List[ParsedMessage], int]:
    """Remove duplicate messages (same original Message-ID or identical sender+date+body)."""
    seen_keys = set()
    unique: List[ParsedMessage] = []
    removed = 0
    for msg in messages:
        if msg.original_message_id:
            key = ("id", msg.original_message_id.strip().lower())
        else:
            norm_body = re.sub(r"\s+", " ", msg.active_body.lower()).strip()
            key = ("sig", msg.sender_email, msg.sent_at or "", norm_body[:300])
        if key in seen_keys and (msg.active_body.strip() or msg.original_message_id):
            removed += 1
            continue
        seen_keys.add(key)
        unique.append(msg)
    return unique, removed


def _order_messages(messages: List[ParsedMessage]) -> Tuple[List[ParsedMessage], bool, str]:
    """Order messages chronologically using timestamps and reply references.

    Flags `order_uncertain=True` if multiple messages lack reliable timestamps.
    """
    if len(messages) <= 1:
        for i, m in enumerate(messages, start=1):
            m.sequence_number = i
        return messages, False, ""

    dated_count = sum(1 for m in messages if m.sent_at_dt is not None)
    has_reply_refs = any(m.in_reply_to or m.references for m in messages)

    if dated_count == len(messages):
        ordered = sorted(messages, key=lambda m: (m.sent_at_dt, m.sequence_number))
        uncertain = False
        warning = ""
    elif dated_count >= 1 and not has_reply_refs:
        # Partial timestamps: keep relative order but flag uncertainty
        ordered = list(messages)
        uncertain = True
        warning = (
            "Some messages are missing reliable timestamps. Chronological order uses "
            "the input order and should be reviewed by the analyst."
        )
    elif has_reply_refs:
        # Simple topological chain by In-Reply-To
        by_id = {m.original_message_id: m for m in messages if m.original_message_id}
        children: Dict[str, List[ParsedMessage]] = {}
        roots: List[ParsedMessage] = []
        for m in messages:
            parent_id = m.in_reply_to if (m.in_reply_to and m.in_reply_to in by_id) else None
            if parent_id:
                children.setdefault(parent_id, []).append(m)
            else:
                roots.append(m)
        ordered = []
        visited = set()

        def _visit(node: ParsedMessage) -> None:
            nid = id(node)
            if nid in visited:
                return
            visited.add(nid)
            ordered.append(node)
            if node.original_message_id:
                for child in children.get(node.original_message_id, []):
                    _visit(child)

        for r in roots:
            _visit(r)
        for m in messages:
            _visit(m)
        uncertain = dated_count < len(messages)
        warning = (
            "Message timestamps are incomplete; ordering was inferred from reply references."
            if uncertain
            else ""
        )
    else:
        ordered = list(messages)
        uncertain = True
        warning = (
            "No reliable timestamps or reply references found. Chronological order follows "
            "the pasted message sequence. You may adjust message order before re-analyzing."
        )

    for i, m in enumerate(ordered, start=1):
        m.sequence_number = i
        m.order_uncertain = uncertain
    return ordered, uncertain, warning


def parse_raw_thread(raw_text: str, source_name: str = "pasted_text") -> ParsedThread:
    """Parse a pasted raw email conversation string into a structured ParsedThread."""
    blocks = _split_raw_thread_blocks(raw_text)
    if not blocks:
        return ParsedThread(subject="(Empty Thread)", messages=[])

    messages = [_parse_text_block(block, idx, source_name) for idx, block in enumerate(blocks, start=1)]
    unique, removed = _deduplicate_messages(messages)
    ordered, uncertain, warning = _order_messages(unique)

    subject = next((m.subject for m in ordered if m.subject.strip()), "(No Subject)")
    # Normalize "Re:" prefix for thread subject
    thread_subject = re.sub(r"^(?:re|fwd|fw)\s*:\s*", "", subject, flags=re.IGNORECASE).strip() or subject
    has_auth = any(bool(m.auth_results_header) for m in ordered)
    return ParsedThread(
        subject=thread_subject,
        messages=ordered,
        order_uncertain=uncertain,
        order_warning=warning,
        duplicate_messages_removed=removed,
        has_auth_headers=has_auth,
    )


def parse_uploaded_files(
    files: List[Tuple[str, bytes]],
) -> ParsedThread:
    """Parse one or more uploaded .eml / .txt files into a unified ParsedThread."""
    collected: List[ParsedMessage] = []
    seq = 1
    for filename, data in files:
        lower = filename.lower()
        if lower.endswith(".eml"):
            msg = parse_eml_bytes(data, source_name=filename)
            msg.sequence_number = seq
            seq += 1
            collected.append(msg)
        else:
            text = data.decode("utf-8", errors="replace")
            sub_thread = parse_raw_thread(text, source_name=filename)
            for msg in sub_thread.messages:
                msg.sequence_number = seq
                seq += 1
                collected.append(msg)

    unique, removed = _deduplicate_messages(collected)
    ordered, uncertain, warning = _order_messages(unique)
    subject = next((m.subject for m in ordered if m.subject.strip()), "(No Subject)")
    thread_subject = re.sub(r"^(?:re|fwd|fw)\s*:\s*", "", subject, flags=re.IGNORECASE).strip() or subject
    has_auth = any(bool(m.auth_results_header) for m in ordered)
    return ParsedThread(
        subject=thread_subject,
        messages=ordered,
        order_uncertain=uncertain,
        order_warning=warning,
        duplicate_messages_removed=removed,
        has_auth_headers=has_auth,
    )


def apply_custom_order(thread: ParsedThread, new_sequence_indices: List[int]) -> ParsedThread:
    """Reorder messages according to analyst-supplied 0-based index list."""
    if sorted(new_sequence_indices) != list(range(len(thread.messages))):
        return thread
    reordered = [thread.messages[i] for i in new_sequence_indices]
    for i, m in enumerate(reordered, start=1):
        m.sequence_number = i
        m.order_uncertain = False
    thread.messages = reordered
    thread.order_uncertain = False
    thread.order_warning = ""
    return thread
