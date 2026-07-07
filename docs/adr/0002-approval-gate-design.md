# ADR 0002 — Two-Phase Approval Gate Design

**Status:** Accepted  
**Date:** 2024-01  
**Author:** Wejden Haj Mefteh  
**Context:** Human approval mechanism for high-severity remediation actions

---

## Context and Problem Statement

AutoSOC must never execute mutating cluster actions (apply Cilium policy, delete a pod) without
explicit human confirmation for HIGH and CRITICAL severity alerts. The design must satisfy:

1. **Hard separation** — the investigation and execution phases must be architecturally distinct.
   A bug or prompt injection in the investigation phase must not be able to trigger execution.
2. **Statelessness** — the approval mechanism must not require persistent shared state (database,
   Redis) between the two phases.
3. **Tamper resistance** — an approval token must not be reusable for a different action than
   the one the human reviewed.
4. **Time-bounded** — an approval token must expire to prevent stale approvals.
5. **Simplicity** — the mechanism must be understandable and reviewable by a security engineer
   in under 30 minutes.

---

## Decision

**Two-phase design:**

1. **Phase 1 (Investigation):** The LangGraph state machine runs to completion and terminates at
   the `request_approval` node. It emits an `ApprovalToken` (HMAC-SHA256 signed JSON payload)
   and POSTs a notification to the configured webhook URL. The graph run ends.

2. **Phase 2 (Execution):** A human reviews the proposed action via the notification channel and
   calls `POST /api/v1/approve` with the `ApprovalToken`. The FastAPI endpoint validates the
   token, re-derives the intended action, and calls `execute_action()`.

---

## Why Not LangGraph Interrupt/Checkpoint?

LangGraph v0.2 provides a native interrupt/checkpoint mechanism that allows a graph to pause
mid-execution, persist state to a backend (Postgres or Redis), and resume when an external event
(the approval) arrives.

**Rejected for the following reasons:**

### 1. Adds Persistence Complexity

The checkpoint backend requires a running Postgres or Redis instance, schema migrations, and
connection management. This adds:

- Infrastructure dependencies not otherwise needed by the prototype.
- A new attack surface — the persisted graph state contains partially-processed alert data and
  would need to be encrypted at rest.
- Operational burden — the checkpoint store must be backed up and have disaster recovery plans.

The two-phase approach with HMAC tokens achieves the same user experience with zero additional
infrastructure: the token is self-contained.

### 2. Violates the Simplicity Constraint

A graph that pauses mid-execution and resumes later is significantly harder to reason about than
a graph that runs to completion. Questions arise: What happens if the graph process restarts while
paused? Is the checkpoint still valid? Can the graph be resumed multiple times?

The two-phase approach answers all these questions trivially: the first graph run is complete and
cannot be resumed; the second call is a new, independent HTTP request that reconstructs intent
from the token.

### 3. Security: Stored State Can Be Tampered With

A checkpoint stored in Postgres or Redis is mutable. A sufficiently privileged attacker could
modify the stored `ProposedAction` in the checkpoint to change the intended target before the
human approves. The approval would then execute a different action than the one reviewed.

With HMAC tokens, the intended action is cryptographically bound to the token. Tampering with the
action payload invalidates the HMAC signature.

---

## HMAC-SHA256 Token Design

### Payload Structure

```json
{
  "alert_id": "hubble-2024-001",
  "action_type": "apply_policy",
  "target_namespace": "database",
  "target_resource": "ingress-deny-from-frontend",
  "severity": "HIGH",
  "issued_at": "2024-01-15T10:23:45Z",
  "expires_at": "2024-01-15T10:33:45Z"
}
```

The payload is JSON-serialised (deterministic key order), then signed with:

```
signature = HMAC-SHA256(key=AUTOSOC_APPROVAL_TOKEN_SECRET, msg=payload_bytes)
token = base64url(payload_bytes) + "." + base64url(signature_bytes)
```

### Substitution Attack Prevention

The payload includes both `action_type` and `target_namespace` + `target_resource`. A token for:

> "apply policy `ingress-deny-from-frontend` in namespace `database`"

cannot be used to:

> "delete pod `postgres-primary-0` in namespace `database`"

because `action_type` and `target_resource` are embedded in the signed payload. Changing either
field invalidates the HMAC.

### Expiry Rationale (10 Minutes)

The default TTL of 600 seconds (10 minutes) balances two concerns:

- **Too short:** If the notification channel is slow (e.g. email), the approver may receive the
  notification after the token has expired, requiring a new investigation run.
- **Too long:** A long TTL increases the replay window. If the notification channel is compromised,
  an attacker has more time to use the token.

10 minutes is consistent with common TOTP/OTP validity windows and is configurable via
`AUTOSOC_APPROVAL_TOKEN_TTL_SECONDS` for environments with slower notification delivery.

---

## Validation Algorithm (Phase 2)

`POST /api/v1/approve` performs the following checks in order:

1. **Parse token** — split on `.`, base64url-decode both halves.
2. **Verify HMAC** — recompute `HMAC-SHA256(secret, payload_bytes)` and compare with the decoded
   signature using `hmac.compare_digest` (constant-time comparison).
3. **Check expiry** — parse `expires_at` from the payload; reject if `now > expires_at`.
4. **Reconstruct action** — parse `action_type`, `target_namespace`, `target_resource` from payload.
5. **Execute** — call the appropriate write client method.
6. **Audit** — append an `executed` record to `audit.jsonl`.

If any check fails, the endpoint returns `403 Forbidden` with no information about which check
failed (to prevent oracle attacks).

---

## Consequences

- **Positive:** Zero additional infrastructure; cryptographically tamper-resistant; stateless;
  easy to reason about; natural fit with the LangGraph terminal-node model.
- **Positive:** Tokens are self-describing — a human examining a token can decode the payload
  and verify the intended action without querying a database.
- **Negative:** Tokens are not single-use in v1. A valid token can be used multiple times within
  the TTL. This is an accepted limitation; a server-side nonce store would eliminate it.
- **Negative:** Token delivery security depends on the notification channel. If the webhook
  notification is intercepted, an attacker has a 10-minute window to use the token. Mitigated
  by the HMAC binding the token to a specific action.
