# AgentGuard — AI Agent Identity & Security Gateway

AgentGuard is a security gateway for tool-using AI agents. Agents never call tools directly. Every tool call goes through the gateway, which:

* checks the agent's identity;
* checks the arguments against the tool's schema;
* resolves the resource inside the agent's own tenant;
* asks an external policy engine (OPA) for a decision;
* requires human approval for high-risk actions;
* writes an audit record **before** anything runs.

The security claim never depends on the model behaving well. The test lab drives the gateway with an agent that obeys every instruction injected into the content it reads.

## What it proves

The test lab has 15 attack scenarios, including prompt injection, cross-tenant access, policy bypass, revoked and expired keys, and approval replay and tampering. Fourteen run live through the real gateway. The last, an expired approval, is covered by a test with a controlled clock. Each live scenario is judged twice: by the gateway's decisions, and by the tool services' own execution counter.

* **Approvals can't be reused or altered.** Each is bound to the agent, tool version, exact arguments, resource and expiry, and someone other than the agent's owner has to approve it.
* **It fails closed.** If the policy engine is down, every call is denied.
* **Two policy implementations must agree.** The Rego policy and a Python oracle are compared on a 66-case corpus.

Start with the [case study](docs/case-study.md), which follows one attack end to end. The evidence for each acceptance criterion is in [docs/acceptance.md](docs/acceptance.md), and what it doesn't do is in [docs/limitations.md](docs/limitations.md). All data is synthetic.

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

After changing `policy/*.rego`, run `docker compose restart opa`. If OPA is stopped, readiness reports `policy_engine: fail` and returns 503. Every gateway call is denied while it's down (fail closed).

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

* [CHANGELOG.md](CHANGELOG.md): what each milestone added
* [Operator guide](docs/operator-guide.md)
* [PLAN.md](PLAN.md): architecture, milestones and the acceptance-criteria map
* [docs/threat-model.md](docs/threat-model.md), [docs/architecture.md](docs/architecture.md), [docs/limitations.md](docs/limitations.md), [docs/wireframes.md](docs/wireframes.md)
* ADRs:
  * [001 OPA as a stateless PDP](docs/adr/001-opa-stateless-pdp.md)
  * [002 agent credentials](docs/adr/002-agent-credentials.md)
  * [003 approval binding](docs/adr/003-approval-binding.md)
  * [004 least-privilege DB role](docs/adr/004-least-privilege-db-role.md)
  * [005 no LLM; assume-compromised agent](docs/adr/005-no-llm-assume-compromised-agent.md)
