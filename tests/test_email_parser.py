"""Tests for email parsing, quoted reply separation, HTML safety, and chronology."""

from core.email_parser import parse_raw_thread, parse_uploaded_files
from core.preprocessing import html_to_safe_text, separate_quoted_reply


def test_parse_multi_message_thread():
    raw = (
        "From: accounts@abc.example\n"
        "To: finance@buyer.example\n"
        "Date: Mon, 16 Feb 2026 09:30:00 +0530\n"
        "Subject: Invoice INV-2026-001\n\n"
        "Please pay INR 2,00,000.\n\n"
        "---\n"
        "From: finance@buyer.example\n"
        "To: accounts@abc.example\n"
        "Date: Mon, 16 Feb 2026 11:00:00 +0530\n"
        "Subject: Re: Invoice INV-2026-001\n\n"
        "Received, queued for approval."
    )
    thread = parse_raw_thread(raw)
    assert len(thread.messages) == 2
    assert thread.subject == "Invoice INV-2026-001"
    assert not thread.order_uncertain
    assert thread.messages[0].sender_domain == "abc.example"
    assert thread.messages[1].sender_domain == "buyer.example"


def test_quoted_reply_isolated():
    body = (
        "Please use our verified account 778899001122.\n\n"
        "> On 10 Jan 2026, old@vendor.example wrote:\n"
        "> Account Number: 111122223333\n"
    )
    active, quoted = separate_quoted_reply(body)
    assert "778899001122" in active
    assert "111122223333" not in active
    assert "111122223333" in quoted


def test_html_script_stripped_safely():
    raw_html = "<html><body><script>alert('xss')</script><p>Transfer <b>INR 50,000</b></p></body></html>"
    cleaned = html_to_safe_text(raw_html)
    assert "alert" not in cleaned
    assert "<script" not in cleaned.lower()
    assert "INR 50,000" in cleaned


def test_ambiguous_chronology_flagged():
    raw = (
        "From: a@abc.example\nSubject: Invoice 1\n\nFirst body.\n\n---\n"
        "From: a@abc.example\nSubject: Re: Invoice 1\n\nSecond body."
    )
    thread = parse_raw_thread(raw)
    assert thread.order_uncertain is True
    assert thread.order_warning


def test_parse_eml_file_upload():
    eml_bytes = (
        b"From: billing@abc.example\r\n"
        b"To: finance@buyer.example\r\n"
        b"Date: Wed, 18 Feb 2026 10:00:00 +0530\r\n"
        b"Subject: Test EML Invoice\r\n"
        b"Message-ID: <msg-001@abc.example>\r\n"
        b"Authentication-Results: spf=pass\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Please process INR 1,00,000. Account Number: 000000001234 IFSC: TEST0001234\r\n"
    )
    thread = parse_uploaded_files([("invoice.eml", eml_bytes)])
    assert len(thread.messages) == 1
    assert thread.has_auth_headers is True
    assert thread.messages[0].original_message_id == "<msg-001@abc.example>"
