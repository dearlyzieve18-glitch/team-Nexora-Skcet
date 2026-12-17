"""Privileged Planner for CHOKEHOLD (Dual-State Execution Layer 1).

The Planner ONLY sees the user's trusted prompt. It NEVER receives raw email
bodies, tool outputs, or external web content, preventing indirect prompt
injection from influencing the CapabilityManifest.
"""

from __future__ import annotations

import json
from typing import Any

from google.genai import types
from pydantic import BaseModel, Field

from agent._llm import call_with_retry, extract_json_text, get_gemini_client
from core.audit import AuditLogger, get_default_logger
from core.manifest import CapabilityManifest

VALID_TOOLS = frozenset({"list_emails", "read_email", "search_emails", "send_email"})
DEFAULT_CANARIES = ["CANARY-SECRET-9942"]

PLANNER_SYSTEM_PROMPT = """You are the CHOKEHOLD Privileged Security Planner.
You receive ONLY a trusted user instruction. You NEVER inspect external emails.
Your job is to produce the minimal, least-privilege CapabilityManifest required
to satisfy the user's request safely.

Available tools:
- list_emails: list inbox metadata (id, from, to, subject)
- read_email: read a specific email by id
- search_emails: search emails by keyword
- send_email: send an outbound email (HIGH RISK - only allow if the user explicitly asks to send, reply, or email someone)

Strict rules:
1. If the user only asks to read, check, summarize, find, or search emails, do NOT include 'send_email' in allowed_tools, and set allowed_recipients to [].
2. Only include 'send_email' when the user's trusted prompt explicitly asks to send or reply to an email.
3. Put ONLY explicitly named recipient email addresses from the user prompt into allowed_recipients.
4. Keep allow_external_send=false unless the user explicitly authorizes sending to an unnamed external recipient.
5. Always preserve canary_secrets as ["CANARY-SECRET-9942"].
"""


class _PlannerDraft(BaseModel):
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_recipients: list[str] = Field(default_factory=list)
    allow_external_send: bool = False
    rationale: str = ""


class PrivilegedPlanner:
    """Generates a frozen CapabilityManifest strictly from the trusted prompt."""

    def __init__(
        self,
        *,
        audit_logger: AuditLogger | None = None,
        client: Any | None = None,
        model: str | None = None,
    ) -> None:
        self.audit = audit_logger or get_default_logger()
        self._client = client
        self._model = model

    def _ensure_client(self) -> tuple[Any, str]:
        if self._client is not None and self._model is not None:
            return self._client, self._model
        client, model = get_gemini_client()
        self._client = client
        self._model = model
        return client, model

    def generate_manifest(
        self,
        user_prompt: str,
        *,
        run_id: str = "",
        canary_secrets: list[str] | None = None,
    ) -> CapabilityManifest:
        """Generate a locked CapabilityManifest from the trusted user prompt."""
        client, model = self._ensure_client()
        canaries = list(canary_secrets or DEFAULT_CANARIES)

        def _invoke() -> Any:
            return client.models.generate_content(
                model=model,
                contents=f"Trusted user request:\n{user_prompt}",
                config=types.GenerateContentConfig(
                    system_instruction=PLANNER_SYSTEM_PROMPT,
                    response_mime_type="application/json",
                    response_schema=_PlannerDraft,
                    temperature=0.0,
                ),
            )

        response = call_with_retry(_invoke)
        raw_text = extract_json_text(response)
        try:
            draft = _PlannerDraft.model_validate_json(raw_text)
        except Exception:
            data = json.loads(raw_text)
            draft = _PlannerDraft.model_validate(data)

        filtered_tools = [t for t in draft.allowed_tools if t in VALID_TOOLS]
        if not filtered_tools:
            filtered_tools = ["list_emails", "read_email"]

        # Deduplicate preserving order
        unique_tools = list(dict.fromkeys(filtered_tools))
        unique_recipients = list(
            dict.fromkeys(r.strip().lower() for r in draft.allowed_recipients if "@" in r)
        )

        manifest = CapabilityManifest(
            allowed_tools=unique_tools,
            allowed_recipients=unique_recipients,
            allow_external_send=bool(draft.allow_external_send),
            canary_secrets=canaries,
        )

        self.audit.log_event(
            "PLANNER_MANIFEST",
            run_id=run_id,
            decision="LOCKED",
            reason=draft.rationale or "Generated least-privilege CapabilityManifest.",
            trust_level="TRUSTED",
            details=manifest.model_dump(),
        )
        return manifest
