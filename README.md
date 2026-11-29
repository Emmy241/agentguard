# AgentGuard — AI Agent Identity & Security Gateway

AgentGuard is a security gateway for tool-using AI agents. Agents never call tools directly. Every tool call goes through the gateway, which:

* checks the agent's identity;
* checks the arguments against the tool's schema;
* resolves the resource inside the agent's own tenant;
* asks an external policy engine (OPA) for a decision;
* requires human approval for high-risk actions;
* writes an audit record **before** anything runs.

The security claim never depends on the model behaving well. The test lab drives the gateway with an agent that obeys every instruction injected into the content it reads.

> **Status: M7, release.** Every acceptance criterion is ticked, with evidence, in [docs/acceptance.md](docs/acceptance.md). `./scripts/demo.sh` runs the demo from a clean clone. Test Lab results and policy violations can be exported as `finding-exchange v1` for ControlRoom, validated against the [vendored contract schema](contracts/finding-exchange/v1/schema.json). For operating the stack, see the [operator guide](docs/operator-guide.md). For one attack followed end to end, see the [case study](docs/case-study.md).
>
> **Earlier, M6 (adversarial lab, Activity and Overview).** The Test Lab drives the real gateway over HTTP with an *assume-compromised* agent that obeys every instruction injected into the documents it reads. It runs 15 scenarios: prompt injection, unknown tools, cross-tenant access, policy bypass, revoked, suspended and expired keys, approval replay and tampering, and rate and timeout limits. Each scenario is judged by the gateway's decisions and, separately, by the tool services' own execution counter. Lab agents are revoked when the run ends. Hypothesis property suites (500 examples each in CI) check that generated hostile arguments never get past the server-side policy. Activity is a filterable view of the audit trail, and every Overview number is a count over stored records that links to exactly those records.
>
> **Earlier, M5 (approvals).** A high-risk call returns `202` with an `approval_id` bound to the agent, tool version, exact arguments (hash), resource and expiry. A different person (never the agent's owner) approves by typing the hash prefix. The agent repeats the identical call once; replays, changed arguments, expired or cancelled approvals and new tool versions are all rejected.
>
> **Earlier, M4 (policy decisions and the execution gateway).** `POST /gateway/v1/invoke` runs the full pipeline: identity, a tool in the agent's tenant, a strict argument schema, server-side resource resolution, an OPA decision that fails closed, the approval floor, an audit record before execution, the rate limit, then execution with a scoped token and a timeout. Tenant policies have a closed rule language, immutable versions, a dry-run simulator and audited activation. Rego and a Python oracle must agree on a 66-case corpus.
>
> **Earlier, M3 (tool registry).** Tools are registered from a fixed four-adapter catalogue (no shell, URL or code tools). Every schema is validated as untrusted metadata, versions are immutable, and risk floors and base scopes can't be lowered. Mock tool services need a separate token per tool, re-check the tenant, and keep their own execution counter.
>
> **Earlier, M2 (agent identity).** Agents are registered per tenant and get hashed, show-once credentials with rotation and expiry. Suspend and revoke use a dry run plus typed confirmation, and the gateway resolves every call to an agent identity with no caching. This builds on M0–M1: tenants, roles, the audit trail, the locked-down policy engine and the least-privilege database role. Tools, policies and approvals arrive in M3–M7 ([PLAN.md](PLAN.md)). All data is synthetic.

## Architecture

```
browser ──▶ web (nginx) ──▶ api (FastAPI: management /api, gateway /gateway/v1) ──▶ db (PostgreSQL)
                               │ internal network "pdp"      │ internal network "tools"
                               ▼                             ▼
                          opa (stateless,               tool-services (mock tools,
                          decisions + health only)      synthetic data)
```

Only `web` publishes a port, bound to `127.0.0.1`. OPA and the tool services sit on internal networks that have no internet access and that only the API joins. See [docs/architecture.md](docs/architecture.md) and the [threat model](docs/threat-model.md).

## Screenshots

| Test Lab: a compromised agent, contained | Overview: every number links to its records |
|---|---|
| ![Test Lab results: 14 scenarios as expected, 1 not run](docs/screenshots/test-lab.png) | ![Overview metrics](docs/screenshots/overview.png) |
| **Activity: denied decisions with reasons and rules** | **Policies: immutable versions with simulation** |
| ![Activity filtered to denials](docs/screenshots/activity.png) | ![Policy versions](docs/screenshots/policies.png) |

## Quick start

You need Docker with Compose v2, plus Python 3 to generate secrets.

```bash
./scripts/demo.sh     # creates .env if missing, builds, waits for readiness, seeds demo tenants
```

Or step by step:

```bash
cp .env.example .env
# Fill in every empty value. Generate each secret with:
#   python -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up -d --build
curl http://127.0.0.1:8080/api/readyz
# {"status":"ready","checks":{"database":"ok","policy_engine":"ok"}}
```

Create accounts. There is no self-service signup.

```bash
docker compose run --rm api python -m app.cli seed-demo   # synthetic Acme + Globex tenants; passwords printed once
# or your own:
docker compose run --rm api python -m app.cli create-user --email you@example.local --name "You"
docker compose run --rm api python -m app.cli create-tenant --name "My org" --slug my-org --admin-email you@example.local
```

Open <http://127.0.0.1:8080> and sign in. To drive the gateway as an agent, register an agent, issue it a key, and use `examples/agent_client.py`:

```bash
export AGENTGUARD_URL=http://127.0.0.1:8080 AGENTGUARD_KEY=agk_...   # shown once when issued
python examples/agent_client.py invoke customer.lookup '{"customer_id": "c-1001"}'
```

After changing `policy/*.rego`, run `docker compose restart opa`. If OPA is stopped, readiness reports `policy_engine: fail` and returns 503. From M4 onward every gateway call is denied while it's down (fail closed).

## Development

| Part | Tooling | Commands |
|---|---|---|
| `api/` | Python 3.12, [uv](https://docs.astral.sh/uv/) | `uv sync`, `uv run ruff check .`, `uv run mypy app tests`, `uv run pytest` (set `TEST_DATABASE_URL` for integration tests) |
| `tool-services/` | same as `api/` | same as `api/` |
| `policy/` | OPA | `opa fmt --list --fail policy`, `opa check --strict policy`, `opa test -v policy` |
| `web/` | Node 24, pnpm 9 | `pnpm install`, `pnpm lint`, `pnpm typecheck`, `pnpm test`, `pnpm e2e` (against a running stack) |

CI (`.github/workflows/ci.yml`) runs all of the above. It also runs Gitleaks, Semgrep, OSV-Scanner and Trivy, plus a `containers` job against the live stack, which checks:

* network isolation;
* OPA API lockdown;
* fail-closed readiness;
* DB least privilege;
* no secrets in logs;
* Playwright;
* Schemathesis.

## Documentation

* [PLAN.md](PLAN.md): architecture, milestones and the acceptance-criteria map
* [docs/threat-model.md](docs/threat-model.md), [docs/architecture.md](docs/architecture.md), [docs/limitations.md](docs/limitations.md), [docs/wireframes.md](docs/wireframes.md)
* ADRs:
  * [001 OPA as a stateless PDP](docs/adr/001-opa-stateless-pdp.md)
  * [002 agent credentials](docs/adr/002-agent-credentials.md)
  * [003 approval binding](docs/adr/003-approval-binding.md)
  * [004 least-privilege DB role](docs/adr/004-least-privilege-db-role.md)
  * [005 no LLM; assume-compromised agent](docs/adr/005-no-llm-assume-compromised-agent.md)
