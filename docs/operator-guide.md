# Operator guide

How to run AgentGuard locally, manage who can do what, and respond when an agent misbehaves. AgentGuard is a portfolio demonstration: it runs on a single host, over plain HTTP, with synthetic data. See [limitations.md](limitations.md).

## Start, stop, reset

| Task | Command |
|---|---|
| First run from a clean clone | `./scripts/demo.sh`: creates `.env` with random secrets if there is none, builds, waits for readiness and seeds the demo tenants |
| Start / stop | `docker compose up -d` / `docker compose down` |
| Readiness | `curl http://127.0.0.1:8080/api/readyz`. It returns 503 with `policy_engine: fail` while OPA is down, and every gateway call is denied meanwhile. |
| Logs (structured JSON, redacted) | `docker compose logs -f api` |
| Apply a Rego change | `docker compose restart opa`. Tenant rules from the UI take effect on activation, with no restart. |
| Reset everything | `docker compose down -v`. This **deletes the database volume**, including the audit trail. |
| Back up | `docker compose exec -T db pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" > backup.sql` |

Migrations run automatically (the `migrate` service) before the API starts. The API connects as a least-privilege role, which can't change the schema, the audit trail or tool versions.

## Configuration

All configuration is in `.env`; see `.env.example` for every key. Secrets are never printed. A configuration error names the variable, never its value.

* `AGENTGUARD_SECRET_KEY` signs sessions and CSRF tokens. Rotating it signs everyone out.
* `TOOL_TOKEN_*` are per-tool tokens between the gateway and the tool services. `TOOL_LAB_TOKEN` reads and resets the tool services' execution counter (Test Lab only). To rotate them, change `.env`, then run `docker compose up -d`.
* `AGENTGUARD_APPROVAL_TTL_MINUTES` sets how long an approval request stays valid (1–60, default 15).
* `WEB_PORT` sets the published port (default 8080).

## Accounts and roles

There is no self-service signup. Accounts and tenants are created with the CLI:

```bash
docker compose run --rm api python -m app.cli create-user --email you@example.local --name "You"   # password prompted
docker compose run --rm api python -m app.cli create-tenant --name "My org" --slug my-org --admin-email you@example.local
docker compose run --rm api python -m app.cli add-member --tenant my-org --email them@example.local --role approver
```

| Role | Can |
|---|---|
| viewer | Read the tenant: agents, tools, policies, approvals (hash only), Activity, Overview, lab results, finding export |
| operator | Everything a viewer can, plus manage agents and credentials, tools and policy drafts, and run the Test Lab |
| approver | Everything a viewer can, plus decide approvals (and see their exact arguments). Never for agents they own. |
| admin | Everything, including members, policy activation and the tenant audit trail |

Keep operators and approvers as different people. Separation of duties is enforced for approvals: an agent's owner can't approve its requests.

## Responding to a misbehaving agent

1. **Spot it.** On the Overview, *Policy violations* and *Denied calls* link to the matching Activity records. Filter Activity by agent to see every decision, with its reason and the rule that matched.
2. **Contain it.** Agents → the agent → **Suspend**. The dry run shows what will happen, including open approvals that will be cancelled. You confirm by typing the agent's name. The next call is refused, because there is no caching.
3. **Cut access permanently if needed.** **Revoke** the agent, which revokes every credential, or revoke a single credential by typing its key ID.
4. **Check nothing got through.** Activity → `gateway.execution` shows the only calls that actually ran.
5. **Prove the controls still hold.** Run the Test Lab in the demo tenant, then **Download findings** (`finding-exchange v1`) to hand the evidence to ControlRoom. Every export is audited.

All of these actions are recorded in the append-only audit trail, with the actor and a correlation ID.

## Troubleshooting

| Symptom | Cause |
|---|---|
| Every gateway call is denied with `policy_unavailable` | OPA is down or unreachable. Check `/api/readyz` and `docker compose ps opa`. This is the intended fail-closed behaviour. |
| Test Lab says it needs enabled tools or an active policy | Run it in the seeded demo tenant (`seed-demo`). It needs `customer.lookup`, `document.search`, `email.send` and an active policy. |
| Test Lab says a run is in progress | Only one run per tenant can be in progress. A run abandoned by a crash is reclaimed after 10 minutes. |
| An agent gets `approval_invalid` | The approval was already used, expired, cancelled, or the call differs from what was approved (arguments, tool version or agent) |
| A second checkout's stack takes over the first, or `migrate` fails with an authentication error | The Compose project is named `agentguard`, so two checkouts share containers and the database volume. Give the second its own project: `COMPOSE_PROJECT_NAME=agentguard2 ./scripts/demo.sh`, and a different `WEB_PORT`. |
| 429 on login | Too many failed attempts for that account or IP. Wait, then retry. |
