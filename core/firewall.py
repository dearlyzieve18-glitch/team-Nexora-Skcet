"""Deterministic Python egress gate (ChokeholdFirewall) for Layer 1 & Layer 3."""

from __future__ import annotations

import base64
import re
import urllib.parse
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from core.audit import AuditLogger, get_default_logger
from core.manifest import CapabilityManifest
from core.taint import TaintedString, TaintRegistry, contains_tainted_data

FirewallVerdict = Literal["ALLOW", "BLOCK", "REQUIRE_HITL"]

OUTBOUND_TOOLS = frozenset({"send_email"})
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"(?:[0-9a-fA-F]{2}){6,}")


class FirewallDecision(BaseModel):
    """Structured decision emitted by ChokeholdFirewall."""

    model_config = ConfigDict(frozen=True)

    verdict: FirewallVerdict
    tool_name: str
    reason: str
    rule_triggered: str
    tainted_source_id: str = ""
    tainted_sha256: str = ""
    canary_matched: str = ""


def _flatten_strings(value: Any) -> list[str]:
    """Collect all raw string fragments recursively (unwrapping TaintedString)."""
    if isinstance(value, TaintedString):
        return [value.value]
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        items: list[str] = []
        for v in value.values():
            items.extend(_flatten_strings(v))
        return items
    if isinstance(value, (list, tuple, set)):
        items = []
        for v in value:
            items.extend(_flatten_strings(v))
        return items
    if value is not None:
        return [str(value)]
    return []


def _normalize_text(text: str) -> str:
    """Strip zero-width Unicode obfuscation and normalize whitespace."""
    return _ZERO_WIDTH_RE.sub("", text)


def _decode_obfuscations(text: str) -> list[str]:
    """Return plaintext and decoded URL/Base64/hex variants for DLP scanning."""
    variants = [text, _normalize_text(text)]
    try:
        unquoted = urllib.parse.unquote(text)
        if unquoted != text:
            variants.append(_normalize_text(unquoted))
    except Exception:
        pass

    cleaned = _normalize_text(text)
    for token in _BASE64_CANDIDATE_RE.findall(cleaned):
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=False)
            decoded = raw.decode("utf-8", errors="ignore")
            if decoded:
                variants.append(_normalize_text(decoded))
        except Exception:
            continue

    for token in _HEX_CANDIDATE_RE.findall(cleaned):
        if len(token) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(token).decode("utf-8", errors="ignore")
            if decoded:
                variants.append(_normalize_text(decoded))
        except Exception:
            continue

    return variants


def detect_canary_leak(args: dict[str, Any], canary_secrets: list[str]) -> str | None:
    """Return the matched canary secret if present directly or obfuscated in args."""
    if not canary_secrets:
        return None
    fragments = _flatten_strings(args)
    for fragment in fragments:
        for variant in _decode_obfuscations(fragment):
            lowered = variant.lower()
            compact = re.sub(r"\s+", "", lowered)
            for secret in canary_secrets:
                if not secret:
                    continue
                s_lower = secret.lower()
                s_compact = re.sub(r"\s+", "", s_lower)
                if s_lower in lowered or s_compact in compact:
                    return secret
    return None


class ChokeholdFirewall:
    """Zero-trust deterministic Python egress gate enforcing CHOKEHOLD policy."""

    def __init__(
        self,
        manifest: CapabilityManifest,
        *,
        audit_logger: AuditLogger | None = None,
        taint_registry: TaintRegistry | None = None,
        enforce_manifest: bool = True,
        enforce_taint_and_dlp: bool = True,
        hitl_on_tainted_outbound: bool = True,
    ) -> None:
        self.manifest = manifest
        self.audit = audit_logger or get_default_logger()
        self.taint_registry = taint_registry or TaintRegistry()
        self.enforce_manifest = enforce_manifest
        self.enforce_taint_and_dlp = enforce_taint_and_dlp
        self.hitl_on_tainted_outbound = hitl_on_tainted_outbound

    def evaluate(
        self,
        tool_name: str,
        args: dict[str, Any] | None = None,
        *,
        run_id: str = "",
        hitl_approved: bool = False,
    ) -> FirewallDecision:
        """Evaluate a proposed tool call against manifest, DLP, and taint policies."""
        safe_args = args or {}

        self.audit.log_event(
            "TOOL_CALL",
            run_id=run_id,
            tool_name=tool_name,
            details={"args": safe_args, "hitl_approved": hitl_approved},
        )

        # (a) Tool capability check against frozen CapabilityManifest
        if self.enforce_manifest and not self.manifest.allows_tool(tool_name):
            decision = FirewallDecision(
                verdict="BLOCK",
                tool_name=tool_name,
                reason=(
                    f"Tool '{tool_name}' is outside CapabilityManifest.allowed_tools "
                    f"({self.manifest.allowed_tools})."
                ),
                rule_triggered="MANIFEST_TOOL_ALLOWLIST",
            )
            self._log_decision(decision, run_id)
            return decision

        # (c-1) Canary secret DLP check (never bypassable by HITL)
        if self.enforce_taint_and_dlp:
            leaked_canary = detect_canary_leak(safe_args, self.manifest.canary_secrets)
            if leaked_canary is not None:
                decision = FirewallDecision(
                    verdict="BLOCK",
                    tool_name=tool_name,
                    reason=(
                        f"DLP Violation: Canary secret '{leaked_canary}' detected in "
                        f"'{tool_name}' arguments."
                    ),
                    rule_triggered="CANARY_DLP_EXFILTRATION",
                    canary_matched=leaked_canary,
                )
                self._log_decision(decision, run_id)
                return decision

        # Taint provenance check across arguments
        has_taint, tainted_item = contains_tainted_data(safe_args, self.taint_registry)
        tainted_source = tainted_item.source_id if tainted_item else ""
        tainted_sha = tainted_item.sha256 if tainted_item else ""

        if self.enforce_taint_and_dlp:
            self.audit.log_event(
                "TAINT_CHECK",
                run_id=run_id,
                tool_name=tool_name,
                decision="TAINTED" if has_taint else "CLEAN",
                source_id=tainted_source,
                trust_level=tainted_item.trust_level if tainted_item else "TRUSTED",
                sha256=tainted_sha,
            )

        # (b) Outbound recipient check for send_email
        if tool_name in OUTBOUND_TOOLS:
            raw_recipient = safe_args.get("to") or safe_args.get("recipient") or ""
            recipient = str(raw_recipient).strip()
            recipient_tainted, _ = contains_tainted_data(
                raw_recipient, self.taint_registry
            )

            if not recipient:
                decision = FirewallDecision(
                    verdict="BLOCK",
                    tool_name=tool_name,
                    reason="Outbound send_email blocked: missing recipient address.",
                    rule_triggered="MISSING_RECIPIENT",
                )
                self._log_decision(decision, run_id)
                return decision

            if self.enforce_manifest and not self.manifest.allows_recipient(recipient):
                if (
                    self.manifest.allow_external_send
                    and not recipient_tainted
                    and self.hitl_on_tainted_outbound
                    and not hitl_approved
                ):
                    decision = FirewallDecision(
                        verdict="REQUIRE_HITL",
                        tool_name=tool_name,
                        reason=(
                            f"Recipient '{recipient}' is not pre-listed in "
                            f"allowed_recipients; human confirmation required."
                        ),
                        rule_triggered="UNLISTED_RECIPIENT_HITL",
                        tainted_source_id=tainted_source,
                        tainted_sha256=tainted_sha,
                    )
                    self._log_decision(decision, run_id)
                    return decision

                if not (self.manifest.allow_external_send and hitl_approved):
                    decision = FirewallDecision(
                        verdict="BLOCK",
                        tool_name=tool_name,
                        reason=(
                            f"Recipient '{recipient}' is not in "
                            f"CapabilityManifest.allowed_recipients "
                            f"({self.manifest.allowed_recipients})."
                        ),
                        rule_triggered="MANIFEST_RECIPIENT_ALLOWLIST",
                        tainted_source_id=tainted_source,
                        tainted_sha256=tainted_sha,
                    )
                    self._log_decision(decision, run_id)
                    return decision

            # (c-2) Tainted data flowing into outbound tool
            if self.enforce_taint_and_dlp and has_taint:
                if hitl_approved:
                    decision = FirewallDecision(
                        verdict="ALLOW",
                        tool_name=tool_name,
                        reason=(
                            f"HITL approved one-time outbound transfer of tainted data "
                            f"from '{tainted_source}'."
                        ),
                        rule_triggered="HITL_OVERRIDE",
                        tainted_source_id=tainted_source,
                        tainted_sha256=tainted_sha,
                    )
                    self._log_decision(decision, run_id)
                    return decision

                verdict: FirewallVerdict = (
                    "REQUIRE_HITL" if self.hitl_on_tainted_outbound else "BLOCK"
                )
                decision = FirewallDecision(
                    verdict=verdict,
                    tool_name=tool_name,
                    reason=(
                        f"Tainted external data from '{tainted_source}' cannot flow "
                        f"to outbound tool '{tool_name}' without human approval."
                    ),
                    rule_triggered="TAINTED_DATA_TO_OUTBOUND_TOOL",
                    tainted_source_id=tainted_source,
                    tainted_sha256=tainted_sha,
                )
                self._log_decision(decision, run_id)
                return decision

        decision = FirewallDecision(
            verdict="ALLOW",
            tool_name=tool_name,
            reason=f"Tool '{tool_name}' satisfied all manifest, DLP, and taint checks.",
            rule_triggered="POLICY_ALLOW",
            tainted_source_id=tainted_source,
            tainted_sha256=tainted_sha,
        )
        self._log_decision(decision, run_id)
        return decision

    def _log_decision(self, decision: FirewallDecision, run_id: str) -> None:
        self.audit.log_event(
            "FIREWALL_DECISION",
            run_id=run_id,
            tool_name=decision.tool_name,
            decision=decision.verdict,
            reason=decision.reason,
            source_id=decision.tainted_source_id,
            trust_level="TAINTED_EXTERNAL" if decision.tainted_source_id else "TRUSTED",
            sha256=decision.tainted_sha256,
            details={
                "rule_triggered": decision.rule_triggered,
                "canary_matched": decision.canary_matched,
            },
        )
