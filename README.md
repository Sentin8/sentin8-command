# Sentin8:Command - Tenant Environment Command Center

## 1. Summary

Sentin8:Command owns target-bound tenant configuration conversations, accepted blueprints, plans, approvals, apply state, and recovery. The CLI is the first client, and browser interfaces can use the same APIs through Sentin8:BFF. Command also publishes an SDUI command-center definition and standard form adapters at `/v1/admin/ui/command-center`, so any host using the platform renderer can offer the workflow. Optional AI turns produce untrusted structured proposals; Command validates and persists the accepted draft.

## 2. Motivation

Tenant administrators need one governed surface for building and changing environments across enrolled verticals. The surface must remain available without AI, keep state independent of client type, and preserve owner authorization on every operation.

## 3. Architecture & High-Level Design

```mermaid
graph TD
    CLI["Sentin8:CLI"] -->|"User session and typed API"| Command["Sentin8:Command"]
    Dash["Sentin8:Dash"] -->|"BFF session"| BFF["Sentin8:BFF"]
    BFF -->|"Authenticated proxy"| Command
    Command -->|"Optional structured proposal"| AI["Sentin8:AI"]
    Command -->|"Tenant lifecycle and registry"| Sys["Sentin8:Sys"]
    Command -->|"Owner preflight and evidence"| Owner["Registered owner API"]
```

## 4. Key Traits and Data Structures

The service owns holder-scoped conversations and drafts, immutable plans and decisions, apply runs and steps, and authenticated owner evidence. Blueprints are versioned and validated before any owner request.

## 5. Rationale, Trade-offs, and Alternatives

Command is separate from AI so model availability and provider changes cannot control tenant change infrastructure. A hand-authored blueprint follows the same validation, planning, approval, and verification path as an AI-assisted draft.

## 6. Internal Implementation & Invariants

- A client cannot mutate a plan digest or target binding.
- Chat never approves or applies a change.
- Every owner mutation reuses a stable replay key and retains owner evidence.
- A model response is untrusted input and is never a policy decision.
- Captain health probes receive Command's stamped version, build hash, and active-connection gauge through `/v1/health`.
- Every state-changing write lands an audit row in `command.audit_journal` in the same transaction; the shell drains it to Sys `POST /v1/audit`, and `command.outbox` rows to Bus `POST /v1/produce`. Both tables mirror the canonical SDK DDL and both pushing workloads (`command-audit`, `sentin8:command`) are self-declared at enroll.

## 7. Open Questions

Owner services must publish the preflight, replay, and verification contracts described in [DESIGN.md](DESIGN.md) before their operations become plannable.
