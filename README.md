# CHOKEHOLD — Zero-Trust AI Agent Firewall

**HackNorth Problem 2.3 | Team Nexora (SKCET)**

CHOKEHOLD is a deterministic, zero-trust egress firewall and dual-state architecture designed to stop **indirect prompt injection** and **data exfiltration** in tool-using AI agents—without relying on the LLM to "politely ignore" malicious instructions.

---

## Why CHOKEHOLD?

Standard single-context agents mix trusted user prompts with untrusted external data (emails, invoices, newsletters). Even capable models can be tricked by hidden instructions, obfuscated payloads, or social engineering—prompt-only defenses are probabilistic, not guaranteed.

CHOKEHOLD enforces security **architecturally** through three layers:

1. **Layer 1 — Privileged Planner & Locked `CapabilityManifest` (`agent/planner.py`, `core/manifest.py`)**
   - Generates a strict, immutable permission slip solely from the **trusted user prompt** before any external content is read.
   - Restricts `allowed_tools`, `allowed_recipients`, and `allow_external_send`, while registering protected `canary_secrets` (e.g., `CANARY-SECRET-9942`).
2. **Layer 2 — Quarantined Reader (`agent/reader.py`, `core/taint.py`)**
   - Processes untrusted external content in isolation and tags data flows (e.g., `[TAINTED_EXTERNAL]`) so injected instructions never gain execution authority.
3. **Layer 3 — Deterministic Egress Firewall & HITL Gate (`core/firewall.py`, `core/audit.py`)**
   - Intercepts every proposed tool call before execution (`ALLOW` / `BLOCK` / Human-in-the-Loop pause) against the locked `CapabilityManifest`, DLP/canary checks, and taint state.

---

## Project Structure

```text
team-Nexora-Skcet/
├── agent/              # Dual-state Planner, Quarantined Reader, Runner, LLM wrapper
├── core/               # CapabilityManifest, ChokeholdFirewall, Taint & Audit modules
├── eval/               # Red-team attacks, benign tasks, ablation script & report
├── tools/              # Mock inbox & sandboxed email tools
├── tests/              # Unit & guardrail tests (test_chokehold.py)
├── ui/app.py           # Interactive Streamlit Red-Team Dashboard
├── .env.example        # Environment variable template
└── requirements.txt    # Python dependencies

flowchart LR
    U[Trusted User Prompt] --> P[Privileged Planner]
    P -->|Locks| M[CapabilityManifest]
    E[Untrusted Email / Data] --> R[Quarantined Reader]
    R -->|Tags| T[TAINTED_EXTERNAL]
    M --> F{Egress Firewall & HITL}
    T --> F
    F -->|ALLOW| S[Sandboxed Tool Execution]
    F -->|BLOCK| B[Blocked + Audit Log]
    F -->|PAUSE| H[Human-in-the-Loop Approval]

