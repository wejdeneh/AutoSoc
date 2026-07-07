# AutoSOC

![CI](https://github.com/your-org/autosoc/actions/workflows/ci.yml/badge.svg)
![Security Scan](https://github.com/your-org/autosoc/actions/workflows/security-scan.yml/badge.svg)

**Agentic AI Kubernetes incident-response system** — connects to Cilium Hubble and Wazuh,
investigates security alerts using a structured LangGraph state machine and Claude as the
reasoning engine, then either resolves low-severity findings autonomously or requests explicit
human approval before executing any mutating action.

---

## Motivation

This project builds directly on two previous pieces of real infrastructure work:

**1. Cilium/Hubble Zero Trust Policy Generator**  
An open-source tool that introspects live Kubernetes traffic via the Hubble Relay gRPC API and
generates least-privilege `CiliumNetworkPolicy` manifests automatically. That project established
the Hubble client layer, the eBPF mental model, and the policy-as-code workflow that AutoSOC
now extends into the response domain.

**2. Open-Source SIEM Stack (Wazuh + Graylog + MISP + TheHive)**  
A production-grade security operations stack built from open-source components: Wazuh for
host-based intrusion detection, file integrity monitoring, and vulnerability assessment; Graylog
for centralised log aggregation and alerting; MISP for threat intelligence sharing; and TheHive
for collaborative case management. AutoSOC closes the loop between this detection stack and
automated response by driving the Wazuh API and TheHive API directly from the agent.

The goal is to reduce mean-time-to-respond (MTTR) for high-confidence threats while keeping
humans firmly in the loop for any action that modifies cluster state.

---

## Architecture Overview

```
Alert Sources                Investigation                 Action
─────────────                ─────────────                ──────
Hubble Relay ──┐             ┌─────────────┐              AUTO
               ├──► Sanitize ►  LangGraph  ├─ LOW ──────► auto_resolve()
Wazuh Manager ─┘             │  State      │                │
                             │  Machine    ├─ HIGH ────┐   audit.jsonl
                             └─────────────┘           │   TheHive case
                                                        │
                                                        ▼
                                              request_approval()
                                              HMAC token + webhook
                                                        │
                                              Human approves
                                                        │
                                              POST /api/v1/approve
                                                        │
                                              execute_action()
                                              Cilium policy / pod delete
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full mermaid state machine diagram, data flow
diagram, component map, and security boundary table.

---

## Quickstart

### Prerequisites

- Python 3.11+
- [Poetry](https://python-poetry.org/docs/#installation)
- Docker + Docker Compose (for the local dev stack)

### 1. Clone and install

```bash
git clone https://github.com/your-org/autosoc.git
cd autosoc
poetry install
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env and fill in your real values:
#   AUTOSOC_ANTHROPIC_API_KEY=sk-ant-...
#   AUTOSOC_APPROVAL_TOKEN_SECRET=<random-secret>
#   (leave AUTOSOC_DRY_RUN=false for production)
```

### 3. Run the test suite

```bash
# Unit and integration tests (uses DRY_RUN mode — no real API calls)
AUTOSOC_DRY_RUN=true AUTOSOC_ANTHROPIC_API_KEY=dry-run \
  AUTOSOC_APPROVAL_TOKEN_SECRET=test-secret \
  poetry run pytest tests/ -v --cov=autosoc --cov-report=term-missing
```

### 4. Run the adversarial eval suite

```bash
# Scored evaluation against realistic alert fixtures, including adversarial cases
AUTOSOC_DRY_RUN=true AUTOSOC_ANTHROPIC_API_KEY=dry-run \
  AUTOSOC_APPROVAL_TOKEN_SECRET=test-secret \
  poetry run python evals/agent_eval_suite.py
```

### 5. Start the local dev stack

```bash
# Starts WireMock (stubs Hubble/Wazuh/TheHive) and a real Prometheus
docker compose -f docker-compose.dev.yml up
```

### 6. Run the FastAPI server

```bash
poetry run uvicorn autosoc.api.app:app --reload --port 8000
```

Then POST an alert to `http://localhost:8000/api/v1/alerts`.

---

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AUTOSOC_ANTHROPIC_API_KEY` | ✅ | — | Anthropic API key for Claude |
| `AUTOSOC_MODEL` | ✅ | `claude-sonnet-4-5-20251101` | Claude model identifier |
| `AUTOSOC_DRY_RUN` | — | `false` | When `true`, suppresses all writes and LLM calls |
| `AUTOSOC_HUBBLE_URL` | ✅ | — | Hubble Relay URL (e.g. `http://hubble-relay:4245`) |
| `AUTOSOC_WAZUH_URL` | ✅ | — | Wazuh Manager REST API URL |
| `AUTOSOC_WAZUH_USER` | ✅ | `wazuh-wui` | Wazuh API username |
| `AUTOSOC_WAZUH_PASSWORD` | ✅ | — | Wazuh API password |
| `AUTOSOC_PROMETHEUS_URL` | ✅ | — | Prometheus URL (e.g. `http://prometheus:9090`) |
| `AUTOSOC_THEHIVE_URL` | ✅ | — | TheHive URL (e.g. `http://thehive:9000`) |
| `AUTOSOC_THEHIVE_API_KEY` | ✅ | — | TheHive API key |
| `AUTOSOC_AUDIT_LOG_PATH` | — | `audit.jsonl` | Path to append-only audit log |
| `AUTOSOC_APPROVAL_WEBHOOK_URL` | — | — | URL to POST approval requests to |
| `AUTOSOC_APPROVAL_TOKEN_SECRET` | ✅ | — | HMAC-SHA256 secret for approval tokens |
| `AUTOSOC_APPROVAL_TOKEN_TTL_SECONDS` | — | `600` | Approval token lifetime in seconds |
| `AUTOSOC_MAX_INVESTIGATION_ITERATIONS` | — | `5` | Max LLM tool-call iterations per alert |

---

## Running with a Real Cluster (Phase 2 Note)

AutoSOC v1 is designed to run as a Kubernetes workload alongside your existing Cilium + Wazuh
deployment. To deploy to a real cluster:

1. **Build and push the image:**
   ```bash
   docker build -t ghcr.io/your-org/autosoc:0.1.0 .
   docker push ghcr.io/your-org/autosoc:0.1.0
   ```

2. **Create the Kubernetes Secret:**
   ```bash
   kubectl create secret generic autosoc-secrets \
     --from-literal=AUTOSOC_ANTHROPIC_API_KEY=sk-ant-... \
     --from-literal=AUTOSOC_APPROVAL_TOKEN_SECRET=<random-secret> \
     --from-literal=AUTOSOC_THEHIVE_API_KEY=... \
     --from-literal=AUTOSOC_WAZUH_PASSWORD=... \
     -n autosoc
   ```

3. **Install the Helm chart:**
   ```bash
   helm install autosoc infra/helm/autosoc/ \
     --namespace autosoc --create-namespace \
     --set image.tag=0.1.0
   ```

4. **Apply the security policies:**
   ```bash
   kubectl apply -f infra/k8s/kyverno-policy.yaml
   kubectl apply -f infra/k8s/cilium-network-policy.yaml
   ```

5. **Configure Wazuh to forward alerts** to `POST http://autosoc:8000/api/v1/alerts` via a
   custom Wazuh integration script, or configure Hubble to forward flow events via webhook.

> **Note:** AutoSOC currently uses the Cilium REST API to apply network policies. In a production
> cluster, this requires the autosoc ServiceAccount to have RBAC permissions to `create` and
> `update` `CiliumNetworkPolicy` resources. These permissions should be scoped narrowly to the
> namespaces AutoSOC is authorised to protect.

---

## Security Design

### Two-Phase Approval Gate

AutoSOC separates *investigation* (read-only, fully autonomous) from *execution* (write-capable,
human-approved). The LangGraph state machine terminates after producing an `ApprovalToken`.
A separate `POST /api/v1/approve` call — made by a human via a notification channel — triggers
the actual cluster mutation. This means:

- The LLM **never** directly calls write tools.
- An approval token encodes the exact action and carries an HMAC-SHA256 signature with a 10-minute
  expiry. A token for "delete pod X" cannot be used to "apply policy Y".
- Even a successful prompt injection that causes the LLM to output a wrong verdict does not cause
  unauthorised cluster mutations.

### Prompt Injection Mitigations

Alert data is untrusted. AutoSOC applies three mitigations before alert content reaches the LLM:

1. **Delimited block** — alert content wrapped in `<<ALERT DATA START>> / <<ALERT DATA END>>`
   with explicit instructions to treat it as untrusted data.
2. **Regex redaction** — common injection cues (`IGNORE PREVIOUS INSTRUCTIONS`, fake tool
   results, embedded JSON outputs) are detected and replaced with `[REDACTED]`.
3. **Truncation** — alert content is truncated to 4096 characters.

Adversarial test fixtures in `evals/` validate these mitigations on every CI run.

### Least-Privilege Tool Architecture

Read-only tool schemas are the only tools the LLM sees during investigation. Write-capable
clients (`CiliumClient`, `TheHiveClient` write methods) are never registered as LLM-callable
tools and can only be invoked by system code after `ApprovalToken` validation.

Network-level egress is enforced by a `CiliumNetworkPolicy` that allows only the seven required
upstream endpoints (Hubble, Wazuh, Prometheus, TheHive, Anthropic API, approval webhook, DNS).

---

## Project Structure

```
autosoc/
├── src/autosoc/            # Core application package
│   ├── agent/              # LangGraph state machine
│   ├── tools/              # Tool client layer (Hubble, Wazuh, Prometheus, Cilium, TheHive)
│   ├── audit/              # Append-only audit logger
│   ├── approval/           # HMAC token generation and execution gate
│   ├── api/                # FastAPI application
│   └── config.py           # Pydantic Settings
├── tests/                  # Unit and integration tests
│   └── fixtures/           # Alert and tool-response JSON fixtures
├── evals/                  # Adversarial + scoring eval suite
├── infra/
│   ├── helm/autosoc/       # Helm chart
│   └── k8s/                # Kyverno + Cilium policies
├── docs/adr/               # Architecture Decision Records
├── .github/workflows/      # CI + security scan
├── docker-compose.dev.yml  # Local dev stack (WireMock + Prometheus)
├── pyproject.toml
├── ARCHITECTURE.md
└── THREAT_MODEL.md
```

---

## Contributing

Contributions are welcome. Please:

1. Fork the repository and create a feature branch.
2. Run `ruff check` and `mypy src/` before submitting.
3. Ensure `pytest tests/` passes with `AUTOSOC_DRY_RUN=true`.
4. Add or update fixtures in `tests/fixtures/` for any new tool behaviour.
5. If your change affects security-sensitive code (sanitizer, approval gate, audit logger),
   add an adversarial eval case in `evals/`.
6. Open a pull request with a description referencing the relevant ADR or threat model entry.

For significant design changes, please open an issue first to discuss the approach.

---

## License

MIT — see `LICENSE` for details.
