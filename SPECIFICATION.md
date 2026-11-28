# IBAE: Intent-Bound Action Envelope Protocol

## An Open Specification for Purpose-Scoped Security in AI Agent Runtimes

**Version:** 0.2 (Draft for Review)
**Authors:** ISECOM / Griffin Cyber Solutions
**License:** Creative Commons Attribution-ShareAlike 3.0 (CC BY-SA 3.0)
**Status:** Draft

---

## 1. Problem Statement

AI agents interact with tools, APIs, and services through increasingly standardized protocols (MCP, OpenAI function calling, LangChain tool interfaces). The agent presents credentials, the service checks authorization, the call executes.

What's missing: a mechanism to constrain an agent's actions to the scope of its declared purpose, enforce that constraint at the infrastructure layer (not inside the agent), and detect when agent behavior drifts from the declared intent across a session.

Current efforts address adjacent problems but leave this gap:

- **Harness integration APIs** (OWASP ACS) standardize how agents connect to runtimes but don't constrain what they do once connected.
- **MCP authorization** (AuthZen COAZ) handles "is this identity allowed to call this tool" but not "is this tool call consistent with the agent's stated purpose."
- **MCP call interception** (Agentic AI Foundation MCP Interceptors) provides a hook point at the call layer but defines no decision vocabulary.
- **Capability taxonomies** (CSA AARM) catalog what agents can do but define no wire protocol, enforcement point, or integration API.

IBAE fills the gap: a protocol for purpose-scoped action-space bounding with per-request cryptographic proof, enforceable at a Policy Enforcement Point (PEP) that sits between the agent and the tools it calls.

---

## 2. Core Concepts

### 2.1 Purpose Declaration

An agent (or the orchestration layer managing it) declares a **purpose** before beginning a task. A purpose is a bounded scope of work: "read-invoices," "deploy-staging," "analyze-logs." The purpose is not a permission grant. It is a constraint envelope that limits which actions are structurally permitted for the duration of that purpose window.

The purpose declaration is made by the orchestration layer, not the agent itself. An agent cannot self-declare a wider purpose than its orchestrator assigns. This is the foundational trust boundary: the agent operates within the envelope; it does not define the envelope.

### 2.2 Action Envelope

Each purpose maps to an **action envelope**: a set of allowed tool calls, methods, parameter patterns, and resource paths. The envelope is defined in a policy file at deployment time, not at runtime.

Example envelope for purpose `read-invoices`:

```yaml
purposes:
  read-invoices:
    allowed:
      - tool: accounting-api
        methods: [GET]
        paths: ["/invoices/*", "/invoices/*/line-items"]
      - tool: reporting-api
        methods: [GET]
        paths: ["/reports/invoice-summary"]
    denied:
      - tool: accounting-api
        methods: [POST, PUT, DELETE]
        paths: ["*"]
```

Any call outside the envelope is denied before it reaches the downstream service. The denial is structural: no parameter value, prompt content, or runtime condition can override it. The envelope is the ceiling.

### 2.3 DPoP-Bound Purpose Tokens

Each purpose window is represented by a **purpose token**: a signed JWT carrying the agent's identity, role, purpose, and a cryptographic binding to an ephemeral key pair.

The binding follows the DPoP (Demonstrating Proof-of-Possession) pattern from RFC 9449. The purpose token carries a `cnf.jkt` claim containing the SHA-256 thumbprint of the agent's ephemeral public key. On each request, the agent also sends a **DPoP proof**: a separate JWT signed with the corresponding ephemeral private key, containing the HTTP method, target URI, and timestamp of the specific request.

This proves two things:
1. The agent presenting the purpose token is the same agent the token was issued to (possession of the ephemeral private key).
2. The token is being used for this specific request at this specific time (method, URI, and timestamp bound into the proof).

A stolen purpose token is useless without the ephemeral private key. A replayed DPoP proof fails because the timestamp and request details won't match.

### 2.4 Session Delta Detection

Purpose envelopes catch structurally invalid calls. They do not catch an agent that stays within its structural permissions but drifts in behavior: making increasingly aggressive queries, concentrating on a single resource, or exhibiting patterns consistent with prompt injection or goal drift.

The **delta detector** monitors the agent's behavior across the session and flags anomalous patterns. It operates on the stream of (permitted) actions the agent takes, not on the content of those actions. It answers: "Is this session's behavior distribution drifting from baseline for this purpose?"

The delta detection interface is defined; the detection algorithm is implementation-specific. Different deployments may use different detection strategies depending on their threat model and operational context.

### 2.5 Append-Only Audit Ledger

Every enforcement decision (permit, deny, flag) is written to an **append-only ledger**. The ledger is the forensic record: what the agent asked to do, what the gateway decided, and why.

Ledger entries are immutable once written. The ledger is the ground truth for post-incident analysis, compliance reporting, and RAV (Risk Assessment Value) computation.

### 2.6 Aggregate Effect Containment

Purpose envelopes constrain what an agent can do per action. Delta detection flags anomalous behavioral patterns. Neither tracks the **cumulative real-world effect** of permitted actions across a session or across multiple agents in a workflow.

Without containment, the composition attack is undetectable: five agents each approve a $50K payment within their individual envelopes. Each action is structurally valid. Each session's behavioral pattern is normal. No per-action check fires. No delta detector flags drift. The $250K aggregate exceeds the operational budget, and no enforcement layer caught it because none was measuring the aggregate.

The **containment layer** tracks cumulative effects by type (financial, data access, outbound communications, credential operations) across all agents sharing a session boundary. It enforces aggregate thresholds defined by the operator, blocking actions that would push the cumulative effect past the configured limit. In OSSTMM terms, this is the **Containment** control: restricting the cumulative impact of what agents do, distinct from Subjugation (restricting what they can do per action).

---

## 3. Token Specification

### 3.1 Purpose Token (Access Token)

A purpose token is a signed JWT with the following claims:

| Claim | Type | Required | Description |
|-------|------|----------|-------------|
| `sub` | string | yes | Agent or service account identifier |
| `role` | string | yes | Role ceiling (maps to policy-defined permission set) |
| `provenance` | string | yes | Origin of the agent's identity (IdP, orchestrator, deployment context) |
| `purpose` | string | yes | Declared purpose identifier (must match a policy-defined envelope) |
| `session_id` | string | yes | Session identifier assigned by the orchestrator at token mint. Binds the agent to a containment boundary (Section 6A). The gateway uses this claim for aggregate effect tracking. Agents cannot self-assign or override session_id; it is set by the orchestrator and signed into the token. In multi-tenant deployments, session_id MUST be globally unique or scoped as a composite key (tenant_id, session_id). |
| `exp` | number | yes | Expiration timestamp (Unix epoch). Defines the purpose window. |
| `cnf` | object | yes | Confirmation claim per RFC 7800. Must contain `jkt`: the base64url-encoded SHA-256 thumbprint of the agent's ephemeral public key, computed per RFC 7638. |

The token is signed by the **token issuer** (the identity provider or wrapping issuer in the deployment). The signing algorithm must be asymmetric. Supported algorithm families:

- **Classical:** RS256 (RSA PKCS#1 v1.5), ES256 (ECDSA P-256)
- **Post-Quantum:** ML-DSA-65 or ML-DSA-87 (NIST FIPS 204, formerly CRYSTALS-Dilithium)
- **Hybrid:** Composite signatures combining a classical and post-quantum algorithm (e.g., ES256 + ML-DSA-65) for transitional deployments

The gateway validates the signature against the issuer's published JWKS. The `alg` header in the JWT identifies the algorithm; the gateway MUST reject tokens signed with symmetric algorithms or algorithms not in its configured allow-list.

**Purpose window:** The token's `exp` defines a window (recommended default: 60 seconds) during which the token is valid for multiple requests under the same purpose. The agent does not need a new token for each request within the window. This bounds the load on the token issuer to one mint per purpose per window, not one per request.

### 3.2 DPoP Proof

A DPoP proof is a JWT signed by the agent's ephemeral private key, sent alongside the purpose token on each request:

| Claim | Type | Required | Description |
|-------|------|----------|-------------|
| `htm` | string | yes | HTTP method of the request (e.g., "GET", "POST") |
| `htu` | string | yes | Target URI of the request |
| `iat` | number | yes | Issued-at timestamp (Unix epoch) |
| `jti` | string | yes | Unique identifier for this proof (for replay detection) |

The proof's header carries the ephemeral public key in the `jwk` field.

### 3.3 Token Delivery

- Purpose token: sent in the `Authorization` header as a Bearer token.
- DPoP proof: sent in the `DPoP` header.

Both headers are present on every request to the gateway.

---

## 4. Gateway Enforcement Protocol

The gateway (PEP) sits between the agent and the downstream tools/services. Every request passes through the gateway. The downstream services accept connections only from the gateway, not from agents directly.

### 4.1 Request Processing Pipeline

For each inbound request, the gateway executes the following steps in order:

1. **Token validation.** Verify the purpose token's signature against the issuer's JWKS. Check `exp` is in the future. Extract `purpose`, `role`, `sub`, and `cnf.jkt`.

2. **DPoP proof validation.**
   - Verify the DPoP proof's signature against the ephemeral public key in its `jwk` header.
   - Compute the SHA-256 thumbprint of that public key per RFC 7638.
   - Confirm the thumbprint matches the purpose token's `cnf.jkt`.
   - Confirm `htm` matches the request method and `htu` matches the request URI.
   - Confirm `iat` is within the acceptance window (recommended: +/- 30 seconds).
   - Confirm `jti` has not been seen within the acceptance window (replay rejection).

3. **Envelope check.** Look up the action envelope for the token's `purpose` in the policy file. Check whether the requested tool, method, and path are permitted by the envelope. If not, deny.

4. **Effect classification.** If the matched envelope rule carries an `effect` annotation (Section 6A.1), extract the effect value from the request body and classify the action by effect type. Actions without effect annotations skip to step 6.

5. **Containment check.** Evaluate the classified effect against the session effect ledger and containment policies (Section 6A.3). If the cumulative effect would exceed the configured threshold, deny with `DENY_CONTAINMENT`. If no containment policy is defined for the effect type, proceed.

6. **Content scanning (optional, implementation-defined).** Scan outbound request parameters for content-layer threats (prompt injection, data exfiltration markers, social engineering patterns). This layer is implementation-specific and not required by the base protocol.

7. **Forward or deny.** If all checks pass, forward the request to the downstream service. If any check fails, return a structured error to the agent and log the denial.

8. **Inbound response scanning (optional, implementation-defined).** Scan the downstream service's response before forwarding it to the agent. Detect poisoned responses (injected instructions, exfiltration payloads) that could steer the agent's subsequent behavior.

9. **Delta detection update.** Feed the (permitted) action into the session delta detector. If the detector flags anomalous drift, escalate per deployment policy (alert, throttle, or halt).

10. **Ledger write.** Write the enforcement decision (permit, deny, flag, or escalate) to the append-only ledger with full context.

### 4.2 Enforcement Decisions

| Decision | Meaning | Ledger Entry |
|----------|---------|--------------|
| `PERMIT` | All checks passed. Request forwarded. | Action, purpose, timestamp, downstream response status. |
| `DENY` | Request blocked. Sub-code indicates reason. | Attempted action, purpose, denial sub-code, implementation-specific details. |
| `FLAG` | Anomalous pattern detected. Action per policy. | Flag sub-code, implementation-specific metrics, escalation action taken. |

Implementations SHOULD emit sub-codes (e.g., `DENY:ENVELOPE`, `DENY:TOKEN`, `FLAG:DRIFT`) for operational visibility. Sub-code vocabularies are implementation-defined and not part of this protocol specification.

### 4.3 Error Responses

When the gateway denies a request, it returns a structured JSON error:

```json
{
  "error": "envelope_violation",
  "purpose": "read-invoices",
  "attempted": {
    "tool": "accounting-api",
    "method": "DELETE",
    "path": "/invoices/12345"
  },
  "message": "DELETE /invoices/* is not permitted for purpose read-invoices"
}
```

The error tells the agent what it tried and why it was denied. It does not reveal the full policy or other permitted actions.

---

## 5. Policy File Format

Policies are defined in YAML and compiled at deployment time (not interpreted at request time).

### 5.1 Structure

```yaml
issuer:
  jwks_uri: "https://idp.example.com/.well-known/jwks.json"
  audience: "intentguard"
  clock_skew_seconds: 30

dpop:
  acceptance_window_seconds: 30
  replay_cache_ttl_seconds: 60

roles:
  analyst:
    purposes: [read-invoices, read-reports]
  admin:
    purposes: [read-invoices, read-reports, write-invoices, manage-users]

purposes:
  read-invoices:
    token_lifetime_seconds: 60
    allowed:
      - tool: accounting-api
        methods: [GET]
        paths: ["/invoices/*", "/invoices/*/line-items"]
    denied:
      - tool: accounting-api
        methods: [POST, PUT, DELETE]
        paths: ["*"]

  write-invoices:
    token_lifetime_seconds: 30
    allowed:
      - tool: accounting-api
        methods: [GET, POST, PUT]
        paths: ["/invoices/*"]
    denied:
      - tool: accounting-api
        methods: [DELETE]
        paths: ["*"]

  approve-payments:
    token_lifetime_seconds: 30
    allowed:
      - tool: payments-api
        methods: [POST]
        paths: ["/payments/approve"]
        effect:
          type: financial
          unit: usd
          extract: "$.amount"
      - tool: payments-api
        methods: [GET]
        paths: ["/payments/*"]
    denied:
      - tool: payments-api
        methods: [DELETE]
        paths: ["*"]

delta:
  enabled: true
  window_size: 50
  escalation: alert

containment:
  financial:usd:
    session_limit: 100000.00
    agent_limit: 50000.00
    window_seconds: 3600
    escalation: halt
  outbound_comm:
    session_limit: 20
    agent_limit: 10
    window_seconds: 3600
    escalation: curtail
  data_delete:
    session_limit: 0
    escalation: halt
```

### 5.2 Policy Evaluation Rules

- **Deny takes precedence.** If an action matches both an `allowed` and a `denied` rule, it is denied.
- **Default deny.** Any action not explicitly allowed is denied.
- **Role ceiling.** An agent's role limits which purposes it can request tokens for. A token minted for a purpose not in the role's list is rejected at the gateway.
- **Path wildcards.** `*` matches one path segment. `**` matches zero or more segments.

---

## 6. Delta Detection Interface

The delta detector is a component of the gateway that monitors session-level behavioral patterns. The detection algorithm is implementation-specific, but the interface is standardized.

### 6.1 Input

The detector receives a stream of permitted actions for each active session:

```json
{
  "session_id": "abc-123",
  "timestamp": 1698412800,
  "purpose": "read-invoices",
  "tool": "accounting-api",
  "method": "GET",
  "path": "/invoices/98765",
  "response_status": 200
}
```

### 6.2 Output

The detector emits a signal when drift exceeds a configured threshold:

```json
{
  "session_id": "abc-123",
  "signal": "FLAG_DELTA",
  "metric": "resource_concentration",
  "value": 0.87,
  "threshold": 0.75,
  "description": "Session shows high concentration on single resource path",
  "recommended_action": "alert"
}
```

### 6.3 Escalation Actions

Escalation is deployment-configured, not protocol-mandated. Recommended escalation ladder:

1. **Alert** -- notify the operator, continue forwarding.
2. **Throttle** -- reduce the agent's request rate.
3. **Curtail** -- restrict the agent to a narrower envelope subset.
4. **Halt** -- stop forwarding requests, require human intervention.

The escalation ladder is graduated. A single delta signal should not trigger a halt unless the deployment's threat model specifically requires it.

---

## 6A. Aggregate Effect Containment

The containment layer tracks the cumulative real-world effects of permitted actions and enforces aggregate thresholds across a session. It sits between the envelope check and the content-scanning step in the enforcement pipeline (Section 4.1, Steps 4-5).

### 6A.1 Effect Classification

Each action that passes the envelope check may carry an **effect annotation** in the policy file. The annotation classifies what the action does in the real world.

#### Effect Type Taxonomy

| Effect Type | Description | Unit | Examples |
|-------------|-------------|------|----------|
| `financial` | Commits, authorizes, or transfers monetary value | Currency amount | Payment approval, invoice creation, refund issuance |
| `data_read` | Accesses records containing sensitive or regulated data | Record count | Patient record retrieval, customer PII lookup |
| `data_write` | Creates or modifies records in a system of record | Record count | EHR documentation write, database update |
| `data_delete` | Removes or marks records for deletion | Record count | Record purge, account deactivation |
| `outbound_comm` | Sends a message to an external recipient | Message count | Email send, API callback, webhook fire |
| `credential_create` | Creates or modifies access credentials (identity-expansion event with persistent consequences) | Operation count | API key generation, permission grant, role assignment |
| `credential_exercise` | Exercises existing credentials in a non-routine context | Operation count | Cross-account access, privilege escalation, service-account impersonation |
| `resource` | Provisions or deprovisions infrastructure | Resource count | VM creation, storage allocation |
| `compute` | Consumes CPU, GPU, or inference cycles | Compute-hours or token count | LLM inference calls, batch processing jobs, GPU workload submission |
| `network` | Transfers data volume across a boundary | Bytes | Bulk data export, file upload to external service, API response streaming |
| `decision` | Commits an irreversible state transition | Count of irreversible acts | Regulatory filing, contract execution, account termination (distinct from `financial` because clawback semantics differ) |

The taxonomy is extensible. Deployments add domain-specific effect types (e.g., `clinical_order` for healthcare, `trade_execution` for finance) in the policy file.

#### Effect Annotation in Policy

Effect annotations attach to individual rules in the envelope's `allowed` block:

```yaml
allowed:
  - tool: payments-api
    methods: [POST]
    paths: ["/payments/approve"]
    effect:
      type: financial
      unit: usd
      extract: "$.amount"
```

The `extract` field uses JSONPath to pull the effect value from the request body. For non-JSON payloads, implementations may support XPath, regex, or custom extractors.

#### Effect Value Integrity

The extracted effect value originates from the request body, which is agent-controlled. Three integrity risks apply:

1. **Downstream divergence.** Fees, currency conversion, or rounding at the downstream service may cause the actual committed effect to exceed the extracted value.
2. **Parameter smuggling.** Values overridable via query string, form fields, or headers that the extractor does not inspect.
3. **Compromised agent.** A prompt-injected agent may craft request bodies to understate effect values.

Mitigations (at least one MUST be implemented; for effects with high clawback cost such as `financial`, `credential_create`, and `decision`, `response_extract` or ground-truth reconciliation SHOULD be preferred over `max_per_action` alone):

- **Per-action effect cap.** The `effect` annotation supports an optional `max_per_action` field. Any extracted value exceeding this cap is replaced with the cap value for containment purposes and flagged in the ledger. This bounds the damage from extraction manipulation.
- **Response-side cross-check.** After forwarding, the gateway extracts the committed effect from the downstream response (using a separate `response_extract` field) and compares it to the request-side extraction. If the response value exceeds the request value, the difference is added to the session effect ledger retroactively and evaluated against thresholds.
- **Ground-truth reconciliation.** Periodic reconciliation against an authoritative source (e.g., the payment processor's settlement ledger) to detect cumulative drift between extracted and actual effects.

```yaml
effect:
  type: financial
  unit: usd
  extract: "$.amount"
  max_per_action: 75000.00
  response_extract: "$.committed_amount"
```

Actions without an `effect` annotation pass through with no containment evaluation. The operator decides which actions carry effect annotations.

### 6A.2 Session Effect Ledger

The **session effect ledger** is a running tally of cumulative effects for each active session. It is distinct from the audit ledger (Section 7), which is append-only and forensic. The session effect ledger is a live counter used for enforcement decisions.

```json
{
  "session_id": "abc-123",
  "window_start": "2026-11-28T17:00:00.000Z",
  "window_duration_seconds": 3600,
  "effects": {
    "financial:usd": {
      "total": 150000.00,
      "count": 3,
      "agents": {
        "agent-alpha": 50000.00,
        "agent-beta": 50000.00,
        "agent-gamma": 50000.00
      }
    }
  }
}
```

Properties:

- **Session scope.** The ledger tracks effects across all agents operating under the same session ID. Multi-agent workflows that share a session ID share a containment boundary. Containment is per-session, not per-agent.
- **Windowed.** Effects accumulate within a time window (operator-configured, default 1 hour). Two window modes are defined:
  - **Sliding** (default for `financial`, `credential_create`, and `data_delete` effect types): The window trails each new action. At evaluation time, the gateway sums all effects within the last `window_seconds` from the current timestamp. No boundary race: an effect near a window edge is always counted against subsequent actions within range. Implementation note: naive summation requires a full scan per evaluation. At high event rates, implementations SHOULD use an evicting data structure (ring buffer or timestamp-keyed deque with pruning) to bound evaluation cost.
  - **Tumbling** (default for `data_read`, `outbound_comm`, `resource`): Fixed-interval windows aligned to clock time. Cheaper to implement (single counter per window, reset on boundary). Operators choosing tumbling for financial effects MUST be aware of the boundary race: $50K at T-1s and $50K at T+1s across a window boundary reads as two separate $50K windows, not one $100K aggregate. The `window_mode` field in the containment policy overrides the default: `window_mode: sliding` or `window_mode: tumbling`.
- **Agent attribution.** The ledger tracks which agent contributed which portion of the aggregate, for forensics and per-agent sub-limits.
- **Write-only for agents.** Agents cannot read the session effect ledger. An injected prompt cannot query cumulative state to calibrate below the threshold. The ledger is visible only to the gateway and to operators.
- **Reconstructable from audit ledger.** Every effect contribution (the effect type, extracted value, and session total after the action) MUST be written to the audit ledger (Section 7) as part of the enforcement entry. An operator performing a post-incident walk MUST be able to reconstruct the session effect ledger state at any timestamp from the audit ledger alone, without access to the live session effect ledger. Implementations SHOULD also write window-boundary entries (window open/close timestamps and final totals) for efficient reconstruction.

### 6A.3 Containment Policies

Containment policies define aggregate thresholds per effect type. They are evaluated after effect classification but before forwarding.

```yaml
containment:
  financial:usd:
    session_limit: 100000.00
    agent_limit: 50000.00
    window_seconds: 3600
    escalation: halt
```

#### Evaluation Rules

1. **Session limit.** If the cumulative effect across all agents in the session would exceed `session_limit` after this action, deny with `DENY_CONTAINMENT`.
2. **Agent limit.** If this agent's cumulative effect would exceed `agent_limit`, deny with `DENY_CONTAINMENT_AGENT`.
3. **Zero limit.** A `session_limit` of 0 is an absolute prohibition on that effect type, regardless of envelope permissions.
4. **No policy = no limit.** If no containment policy is defined for an effect type, the effect is tracked (for forensics) but no threshold is enforced.

#### Escalation

Containment breaches use the same escalation ladder as delta detection (Section 6.3): alert, throttle, curtail, halt.

### 6A.4 Multi-Agent Session Boundaries

The containment boundary is the **session ID**. The orchestration layer controls session assignment when minting purpose tokens.

| Pattern | Session Boundary | Use Case |
|---------|-----------------|----------|
| **Shared session** | All agents share one session ID | Tight coordination. Containment applies to the aggregate. |
| **Isolated sessions** | Each agent gets its own session ID | Independent agents with independent budgets. |
| **Hierarchical sessions** | Parent session with child sessions per agent | Per-agent budget AND workflow total budget. |

In multi-tenant deployments, session_id uniqueness is a per-tenant assumption. Implementations MUST use a composite key (tenant_id, session_id) for session effect ledger lookups to prevent cross-tenant session_id collision. The session_id claim in the purpose token (Section 3.1) carries this requirement.

### 6A.5 Interaction with Delta Detection

Containment and delta detection are complementary:

- **Containment** catches known-bad aggregates: "total payments exceed $100K." Deterministic. Requires operator-defined thresholds.
- **Delta detection** catches unknown-bad patterns: "this session is concentrating on a single resource." Probabilistic. Does not require predefined thresholds.

An action can pass containment but trigger a delta flag. An action can trigger containment but show no delta anomaly. Both signals feed the same escalation ladder.

Containment denials SHOULD be fed into the delta detector as a distinct signal type (`DENIED_CONTAINMENT`). A session that repeatedly attempts actions exceeding containment thresholds is exhibiting drift behavior even though no actions are forwarded. A pattern of 10 payment attempts with 8 containment denials is a stronger drift signal than 2 successful payments.

### 6A.6 OSSTMM Control Mapping

| IBAE Component | OSSTMM Control Type | Function |
|----------------|---------------------|----------|
| Action Envelope (Section 4) | Subjugation | Restrict what the agent can do per action |
| Delta Detection (Section 6) | Resilience | Detect and recover from behavioral drift |
| **Containment (Section 6A)** | **Containment** | **Restrict cumulative impact across actions and agents** |
| Audit Ledger (Section 7) | Non-Repudiation | Immutable proof of enforcement decisions |
| DPoP Binding (Section 3) | Authentication | Prove agent identity per request |

---

## 7. Ledger Schema

Every enforcement decision writes a ledger entry:

```json
{
  "id": "ledger-entry-uuid",
  "timestamp": "2026-10-27T20:15:00.000Z",
  "session_id": "abc-123",
  "agent_sub": "agent-007",
  "purpose": "read-invoices",
  "action": {
    "tool": "accounting-api",
    "method": "GET",
    "path": "/invoices/98765"
  },
  "decision": "PERMIT",
  "enforcement_details": {},
  "dpop_jti": "unique-proof-id",
  "downstream_status": 200
}
```

For denials:

```json
{
  "id": "ledger-entry-uuid",
  "timestamp": "2026-10-27T20:15:01.000Z",
  "session_id": "abc-123",
  "agent_sub": "agent-007",
  "purpose": "read-invoices",
  "action": {
    "tool": "accounting-api",
    "method": "DELETE",
    "path": "/invoices/98765"
  },
  "decision": "DENY_ENVELOPE",
  "enforcement_details": {
    "rule": "DELETE not in allowed methods for read-invoices",
    "policy_version": "1.0.0"
  }
}
```

For containment denials:

```json
{
  "id": "ledger-entry-uuid",
  "timestamp": "2026-11-28T17:15:00.000Z",
  "session_id": "abc-123",
  "agent_sub": "agent-gamma",
  "purpose": "approve-payments",
  "action": {
    "tool": "payments-api",
    "method": "POST",
    "path": "/payments/approve"
  },
  "decision": "DENY_CONTAINMENT",
  "enforcement_details": {
    "effect_type": "financial:usd",
    "effect_value": 50000.00,
    "session_total_before": 100000.00,
    "session_limit": 100000.00,
    "breach": "session_limit"
  }
}
```

The ledger is append-only. Entries are never modified or deleted. The ledger format is extensible: implementations may add fields for content-scan results, delta-detection metrics, or deployment-specific context.

---

## 8. Integration Patterns

IBAE is substrate-agnostic. The protocol defines the token format, the enforcement pipeline, and the policy schema. The deployment chooses how to issue tokens and how to deploy the gateway.

### 8.1 Pattern A: Wrapping Issuer

For deployments with an existing identity provider (AD FS, Keycloak, Dex, Auth0, any OIDC-compliant IdP) that does not natively support DPoP or purpose claims:

1. Agent authenticates to the IdP using standard client credentials or device flow.
2. The IdP issues a standard access token (identity proof only).
3. A **wrapping issuer** (a lightweight service) validates the IdP token, then mints a purpose-scoped IBAE token with `cnf.jkt` binding.
4. The agent uses the IBAE token + DPoP proof for all subsequent requests to the gateway.

The wrapping issuer bridges the gap between what existing IdPs provide and what IBAE requires. It adds purpose scope and DPoP binding on top of the IdP's authentication.

### 8.2 Pattern B: Native DPoP Issuer

For deployments where the IdP natively supports DPoP (RFC 9449) and custom claims:

1. Agent sends a DPoP proof with its token request.
2. The IdP mints a purpose-scoped token with `cnf.jkt` directly.
3. No wrapping issuer needed.

### 8.3 Pattern C: mTLS-Bound Tokens

For overlay network deployments (e.g., OpenZiti, WireGuard-based meshes) where endpoints already have strong certificate-based identity:

1. Agent's mTLS certificate provides identity.
2. Token binding uses RFC 8705 (certificate thumbprint in `cnf.x5t#S256`) instead of DPoP.
3. Per-request proof is implicit in the mTLS handshake rather than a separate JWT.

The gateway enforcement pipeline is identical across all three patterns. Only the token-binding verification step differs.

### 8.4 Protocol Adapters

IBAE enforcement can wrap any tool-calling protocol:

- **MCP (Model Context Protocol):** Gateway acts as an MCP stdio or SSE proxy. Agent connects to the gateway as if it were the MCP server.
- **OpenAI function calling:** Gateway intercepts HTTP calls to the function-execution endpoint.
- **REST APIs:** Gateway acts as a reverse proxy in front of the API.
- **LangChain / other frameworks:** Framework adapter translates tool calls into HTTP requests routed through the gateway.

The adapter translates protocol-specific call formats into the gateway's canonical (tool, method, path, parameters) tuple. The enforcement pipeline operates on the canonical form.

---

## 9. Security Properties

When correctly deployed, IBAE provides:

1. **Action-space bounding.** An agent cannot call tools or methods outside its declared purpose envelope, regardless of prompt content, model behavior, or runtime conditions.

2. **Cryptographic request binding.** Each request is bound to a specific agent, purpose, method, URI, and timestamp. Token theft, replay, and method-swapping are structurally prevented.

3. **Infrastructure-layer enforcement.** The gateway enforces policy. The agent's cooperation is not required. A compromised, jailbroken, or prompt-injected agent that tries to exceed its envelope is blocked at the gateway before the request reaches the downstream service.

4. **Behavioral drift detection.** Session-level monitoring catches anomalous patterns that pass structural checks. The delta detector provides a second detection axis orthogonal to envelope enforcement.

5. **Aggregate effect containment.** Cumulative real-world effects (financial commitments, data access volume, outbound messages) are tracked across all agents in a session and enforced against operator-defined thresholds. The composition attack (multiple agents each acting within scope but producing an aggregate effect that exceeds operational boundaries) is caught at the containment layer before the boundary is breached.

6. **Forensic completeness.** The append-only ledger provides a full, immutable record of every enforcement decision for post-incident analysis and compliance.

---

## 10. Post-Quantum Cryptography Readiness

IBAE's token architecture is algorithm-agnostic by design. The purpose token and DPoP proof are standard JWTs; the cryptographic binding is carried in the `alg` header and the key material in JWKS. Upgrading from classical to post-quantum signing requires changing the key generation and the `alg` identifier. The token format, the DPoP binding pattern, the enforcement pipeline, and the policy schema remain unchanged.

### 10.1 Migration Path

1. **Phase 1 (Current):** Deploy with RS256 or ES256. This is the baseline.
2. **Phase 2 (Transitional):** Deploy with hybrid composite signatures (classical + PQC). Both algorithms must verify for the token to be accepted. This protects against "harvest now, decrypt later" attacks while maintaining backward compatibility with classical-only verifiers in the chain.
3. **Phase 3 (Post-Quantum):** Deploy with ML-DSA-65 or ML-DSA-87 as the sole signing algorithm once PQC libraries and infrastructure are mature.

### 10.2 Implementation Guidance

- The gateway's algorithm allow-list (Section 3.1) controls which algorithms are accepted. Operators add PQC algorithms to the allow-list when ready; no protocol changes are needed.
- JWKS endpoints publish PQC public keys using the same structure, with `kty` and `alg` values per the JOSE PQC registrations (draft-ietf-jose-dilithium-00 or successor).
- DPoP ephemeral key pairs may use ML-DSA independently of the purpose token's signing algorithm. A deployment can use RS256 for long-lived issuer keys and ML-DSA for ephemeral DPoP keys, or vice versa.
- The append-only ledger records the algorithm used for each token and proof, providing a migration audit trail.

### 10.3 Reference

- **NIST FIPS 204:** Module-Lattice-Based Digital Signature Standard (ML-DSA), August 2024.
- **NIST FIPS 203:** Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM), August 2024.
- **RFC 9449:** OAuth 2.0 Demonstrating Proof of Possession (DPoP).
- **draft-ietf-jose-dilithium:** JOSE algorithm registrations for ML-DSA.

---

## 11. What This Spec Does Not Cover

This specification defines the open protocol: token format, enforcement pipeline, policy schema, delta-detection interface, and ledger schema. It does not define:

- Specific delta-detection algorithms
- Content-scanning implementations
- Session effect ledger storage backends (in-memory, Redis, distributed)
- Effect extraction implementations beyond JSONPath
- Production deployment architecture (load balancing, high availability, key rotation)
- Multi-tenant isolation patterns
- Pricing, licensing, or commercial terms for implementations

These are implementation-specific and may vary across vendors, deployments, and threat models. The protocol is the interoperability surface; the implementation is the product.

---

## Attribution

IBAE is grounded in the security measurement framework of the **Open Source Security Testing Methodology Manual (OSSTMM 3)**, maintained by the **Institute for Security and Open Methodologies (ISECOM)**. The control vocabulary in this specification (Subjugation, Containment, Authentication, Indemnification, Continuity, Resilience) uses OSSTMM 3 terminology. OSSTMM 4 is under active development by ISECOM; future revisions of this specification will re-map to OSSTMM 4 vocabulary as that standard stabilizes. The core concepts of Trust as measurable debt, operational controls, and Risk Assessment Values (RAV) inform the protocol's design philosophy: security as a measurable, reducible quantity rather than a binary trust decision.

---

*This is an open specification. Implementations are encouraged. Feedback via GitHub Issues on this repository.*
