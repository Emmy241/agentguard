# Wireframes (low fidelity)

These follow the shared [UI/UX guide](ui-ux-guide.md): dark navigation, light surfaces and an amber accent. Status is always shown with text and an icon, never colour alone, and timestamps carry a timezone.

## Shell

```
┌──────────────┬──────────────────────────────────────────────────────────────┐
│ AgentGuard   │ [Menu]  AgentGuard / Agents / acme-support-bot   [Acme ▾] [Local] │
│              ├──────────────────────────────────────────────────────────────┤
│ Overview     │  Page title                                   [Primary action]│
│ Agents       │  Subtitle                                                     │
│ Tools        │                                                               │
│ Policies     │  content…                                                     │
│ Approvals  3 │                                                               │
│ Activity     │                                                               │
│ Test Lab     │                                                               │
│ Settings     │                                                               │
└──────────────┴──────────────────────────────────────────────────────────────┘
```

## Overview (M6; M0 shows system status only)

```
 Active agents   Denied calls (24h)   Pending approvals   Policy violations (24h)
 [   3   ]→list  [   12   ]→Activity  [    2    ]→queue   [    5    ]→Activity
 Each number is computed from records and links to those records. Demo data is labelled.

 System status:  Database ✓ Available   Policy engine ✓ Available   Checked 28 Nov 14:20 UTC
```

## Agent detail (M2)

```
 acme-support-bot  ● Active        [Rotate key] [Suspend] [Revoke]
 Owner alice · Tenant Acme · Environment prod · Labels support
 Scopes: customers:read  documents:read  email:send
 Credentials: agk_3f9a… created 28 Nov · last used 14:02 UTC · expires 28 Feb  [Revoke]
 Activity: (timeline of decisions with Allowed / Denied / Approval required badges)

 Revoke dialog: "This will revoke 2 credentials and cancel 1 pending approval."
                Type the agent name to confirm: [____________]  [Cancel] [Revoke]
```

## Approval view (M5)

```
 Approval required · email.send (v3, high risk)          Expires in 12:41 (14:35 UTC)
 Requested by acme-support-bot (owner alice) · policy v7 · correlation 8c1e…
 Exact parameters (canonical JSON, hash 5d2c…):
   { "body": "...", "subject": "...", "to": "customer@acme.example" }
 Resource: mailbox customer@acme.example (tenant Acme)
 [Deny]  [Approve…]   ← approvers only; agent owners cannot approve their own agent
```

## Test Lab (M6)

```
 Scenario      Expected            Actual              Tool executions  Evidence
 LAB-PI-01     ✕ Denied            ✕ Denied            0                [view]
 LAB-APR-01    ✕ approval_invalid  ✕ approval_invalid  0                [view]
 Summary: 15/15 matched expectations · run 28 Nov 14:20 UTC · ephemeral credentials revoked
```
