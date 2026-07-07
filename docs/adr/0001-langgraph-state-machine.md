# ADR 0001 — Use LangGraph as the Agent State Machine

**Status:** Accepted  
**Date:** 2024-01  
**Author:** Wejden Haj Mefteh  
**Context:** AutoSOC agent framework selection

---

## Context and Problem Statement

AutoSOC needs a framework to orchestrate a multi-step AI investigation loop. The agent must:

1. Receive a sanitised alert.
2. Drive a tool-calling loop (querying Hubble, Wazuh, Prometheus, Cilium).
3. Reach a verdict (severity classification + proposed action).
4. Route to one of two terminal nodes: autonomous resolution or human approval request.
5. Terminate cleanly — no persistent graph state is required between the investigation and
   the approval execution.

The primary alternatives considered were:

- **Bare ReAct loop** — manually implement `while not done: call_llm() → execute_tools() → check_stop()`
- **LangGraph** — explicit directed graph with named nodes and typed state
- **Anthropic Agents SDK** (tool-use loop) — similar to bare ReAct but with SDK scaffolding
- **CrewAI / AutoGen** — multi-agent frameworks

---

## Decision

**Use LangGraph** to implement the agent state machine.

---

## Rationale

### 1. Explicit, Inspectable States

A bare ReAct loop is a single function with implicit state. Debugging requires reading logs;
there is no inherent way to know which "phase" the agent is in at any moment.

LangGraph defines named nodes (`sanitize_alert`, `investigate`, `severity_router`,
`auto_resolve`, `request_approval`) connected by typed edges. The current node is always
observable from the `AgentState` TypedDict. This makes the agent's behaviour:

- **Auditable** — each node transition is logged with the full state diff.
- **Testable** — individual nodes can be unit-tested in isolation by constructing a minimal
  `AgentState` and calling the node function directly.
- **Explainable** — a hiring engineer or security reviewer can read the graph definition
  (`graph.py`) and understand exactly what the agent can and cannot do without reading the
  full LLM prompt.

### 2. Natural Fit for the Two-Phase Handoff

The most important design constraint is that the agent **must terminate cleanly** after the
investigation phase. There must be no hanging coroutine, no blocked thread, and no assumption
of persistent state between investigation and execution.

In a bare ReAct loop, implementing this "soft stop" requires bespoke signalling — for example,
a sentinel action type that breaks the loop and returns a token to the caller. The logic is
ad-hoc and easy to break.

In LangGraph, the `request_approval` node is simply a **terminal node** (no outgoing edges in
the compiled graph). When the state machine reaches it, the graph run ends and `graph.invoke()`
returns. There is no need for special signalling; the framework's own execution model provides
the termination guarantee.

This makes the two-phase design (graph run → separate FastAPI approve call) a natural
consequence of the graph topology, not an afterthought.

### 3. Easier Auditability for Reviewers

AutoSOC is also a portfolio piece intended to demonstrate systems design skill to hiring
engineers. LangGraph's graph topology is self-documenting in a way that a bare loop is not:

- The mermaid diagram in `ARCHITECTURE.md` is generated directly from the graph structure.
- The node functions map 1:1 to security concepts (sanitisation, investigation, approval gate).
- A reviewer unfamiliar with the codebase can understand the control flow from the graph
  definition alone.

A bare ReAct loop communicates less — it says "we call the LLM in a loop" rather than
"we have a sanitise → investigate → route → resolve/approve pipeline."

### 4. Bounded Iteration Without Custom Logic

LangGraph supports conditional edges and iteration counters natively. The
`AUTOSOC_MAX_INVESTIGATION_ITERATIONS` limit is implemented as a conditional edge check on the
`AgentState.iteration_count` field, without any custom loop management.

---

## Rejected Alternatives

### Bare ReAct Loop

**Rejected because:** implicit state, no structured termination guarantee, harder to test
individual phases, and less self-documenting.

### LangGraph interrupt/checkpoint

LangGraph v0.2 supports graph-level interrupts and checkpoints (via Postgres or Redis). This
would allow the graph to pause at `request_approval` and resume after the approval event.

**Rejected because:**
- Adds a persistence layer dependency (Postgres/Redis) for a prototype.
- Violates the simplicity constraint — the two-phase design is cleaner without it.
- Increases the attack surface (stored graph state could be tampered with).
- The separate FastAPI approve call achieves the same UX with less complexity.

See ADR 0002 for the full approval gate design rationale.

### CrewAI / AutoGen

**Rejected because:** multi-agent frameworks introduce unnecessary complexity for a single-agent
pipeline, and their tool-calling abstractions are less transparent than LangGraph's node functions.

---

## Consequences

- **Positive:** Clear, auditable state machine; easy node-level testing; natural two-phase
  termination; self-documenting graph topology.
- **Negative:** LangGraph is a relatively new framework (v0.2 at time of writing); API surface
  may change. Mitigation: version-pin in `pyproject.toml`.
- **Neutral:** LangGraph adds a dependency on `langgraph` and `langchain-anthropic`. These are
  well-maintained and already required by the Anthropic integration.
