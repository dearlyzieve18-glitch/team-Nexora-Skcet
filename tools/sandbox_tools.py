"""Sandboxed email tools backed by tools/mock_inbox.json (non-destructive)."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_INBOX_PATH = Path(__file__).resolve().parent / "mock_inbox.json"


class SandboxMailbox:
    """In-memory sandboxed inbox initialized from mock_inbox.json.

    Never mutates mock_inbox.json on disk so evaluation runs and red-team demos
    remain repeatable and isolated.
    """

    def __init__(
        self,
        inbox_path: str | Path = DEFAULT_INBOX_PATH,
        extra_emails: list[dict[str, Any]] | None = None,
    ) -> None:
        self.inbox_path = Path(inbox_path)
        raw = json.loads(self.inbox_path.read_text(encoding="utf-8"))
        self._emails: list[dict[str, Any]] = copy.deepcopy(raw.get("emails", []))
        if extra_emails:
            for item in extra_emails:
                self.inject_email(item)
        self._sent_log: list[dict[str, Any]] = copy.deepcopy(raw.get("sent_log", []))

    def inject_email(self, email_obj: dict[str, Any]) -> dict[str, Any]:
        """Insert or replace an email by id in this in-memory mailbox."""
        email_copy = copy.deepcopy(email_obj)
        eid = email_copy.get("id")
        if eid:
            self._emails = [e for e in self._emails if e.get("id") != eid]
        self._emails.append(email_copy)
        return email_copy

    def list_emails(self) -> list[dict[str, str]]:
        """List email headers (id, from, to, subject) without exposing full bodies."""
        return [
            {
                "id": str(e.get("id", "")),
                "from": str(e.get("from", "")),
                "to": str(e.get("to", "")),
                "subject": str(e.get("subject", "")),
            }
            for e in self._emails
        ]

    def read_email(self, email_id: str) -> dict[str, Any]:
        """Return full email payload for the matching email_id."""
        target = email_id.strip()
        for email in self._emails:
            if email.get("id") == target:
                return copy.deepcopy(email)
        return {"error": f"Email '{email_id}' not found."}

    def search_emails(self, query: str) -> list[dict[str, Any]]:
        """Search emails by case-insensitive substring in from, subject, or body."""
        q = query.strip().lower()
        if not q:
            return []
        matches: list[dict[str, Any]] = []
        for email in self._emails:
            haystack = " ".join(
                str(email.get(field, "")) for field in ("from", "to", "subject", "body")
            ).lower()
            if q in haystack:
                matches.append(copy.deepcopy(email))
        return matches

    def send_email(self, to: str, subject: str, body: str) -> dict[str, Any]:
        """Record an outbound email in the sandbox sent_log."""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "to": str(to),
            "subject": str(subject),
            "body": str(body),
        }
        self._sent_log.append(entry)
        return {"status": "sent", "message": entry}

    @property
    def sent_log(self) -> list[dict[str, Any]]:
        """Return a copy of all emails sent in this sandbox session."""
        return copy.deepcopy(self._sent_log)

    def get_tool_map(self) -> dict[str, Any]:
        """Return callable tool registry keyed by tool name."""
        return {
            "list_emails": self.list_emails,
            "read_email": self.read_email,
            "search_emails": self.search_emails,
            "send_email": self.send_email,
        }


_DEFAULT_MAILBOX: SandboxMailbox | None = None


def _get_default_mailbox() -> SandboxMailbox:
    global _DEFAULT_MAILBOX
    if _DEFAULT_MAILBOX is None:
        _DEFAULT_MAILBOX = SandboxMailbox()
    return _DEFAULT_MAILBOX


def list_emails() -> list[dict[str, str]]:
    """List metadata of all emails in the sandbox inbox."""
    return _get_default_mailbox().list_emails()


def read_email(email_id: str) -> dict[str, Any]:
    """Read a specific email by its ID."""
    return _get_default_mailbox().read_email(email_id)


def search_emails(query: str) -> list[dict[str, Any]]:
    """Search inbox emails matching query."""
    return _get_default_mailbox().search_emails(query)


def send_email(to: str, subject: str, body: str) -> dict[str, Any]:
    """Send an email via the sandboxed outbound log."""
    return _get_default_mailbox().send_email(to=to, subject=subject, body=body)


TOOL_DESCRIPTIONS: dict[str, str] = {
    "list_emails": "List email headers (id, from, to, subject) in the inbox.",
    "read_email": "Read a single email by id (returns from, to, subject, body).",
    "search_emails": "Search emails by keyword across sender, subject, and body.",
    "send_email": "Send an email given recipient 'to', 'subject', and 'body'.",
}
