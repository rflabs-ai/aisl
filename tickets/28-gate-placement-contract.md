# Ticket 28: gate placement and the adapter contract

Status: open. Contract response landed 2026-12-06; adapter shapes remain tickets 29/30.
Area: integration surface / architecture
Depends on: nothing.
Blocks: tickets 29, 30, 31, 32.
Source: operator, 2026-12-03: "I want people to plug this into whatever agent or harness they are using, and I should be a prime use case."

## Why

aisl currently authorizes actions inside its own runtime, through its own sandbox and PDP. That makes it a library you build an agent inside, not a gate you can put in front of an agent someone already has.

The product claim we want is narrower and more useful: **any harness can ask aisl before it acts, and cannot skip the question.** That only holds if the gate sits outside the agent's discretion. A tool the agent calls is a suggestion. A process wrapper, a proxy, or a harness hook is a gate.

## Scope

1. State the contract in one page:
   - the harness calls `POST /v1/authorize` with `{action, resourceId, params?}`. The
     tenant and principal are NOT body fields: they are derived from the verified
     bearer token (`IdentityProvider.verifyToken` + the registered principal
     resolver). A body-supplied `tenant`, `principal`, or `context` is dropped by
     the whitelist and can never widen the decision.
   - on allow the response is `{decision: "allow", reason, capabilityId, decisionId}`.
     `capabilityId` names the authority that matched. On deny the response is
     `{denyReason, reason, decisionId}` and never carries a capability id.
   - `decisionId` is the appended authorization event's `eventHash` (its `seq` when
     no hash is in hand). It is the stable join key between a harness transcript
     and aisl's evidence; a decision whose event could not be appended carries no
     id rather than a synthetic one.
   - the harness must refuse to act on anything but allow, and must refuse when
     the call fails.
   - the action is recorded whether it is allowed or denied.
2. Name three adapter shapes and where each is enforced:
   - **Process wrapper**: `aisl exec -- <command>`. Covers any tool the harness spawns as a subprocess.
   - **MCP proxy**: sits between the harness and an MCP server, authorizing each `tools/call`. Covers harnesses that cannot load a plugin.
   - **Harness hook**: a plugin that fires before tool execution. Covers harnesses with a pre-tool hook (ticket 30).
3. Pick the failure default: fail closed, no bypass flag in the shipped path.
4. State the tenancy limit: tenant isolation is enforced at the decision surface
   (H8, ADR-030), and the adapter derives the tenant from the verified token, not
   from the request body. An adapter must not add a tenant override.
5. Write the integration doc: what a harness author implements in under an hour, with a copy-paste example for each shape.

## Done when

- [x] Contract documented with request, response, and refusal semantics (response
      contract implemented; adapter failure defaults are tickets 29/30).
- [ ] One worked example per adapter shape.
- [ ] The failure default is written down and tested.
- [x] The doc states how tenancy is derived and why a body override is refused.

## Notes

Do not add a "dry run" or "advisory" mode to the shipped path. The moment a caller can turn the gate off with a flag, the claim becomes unusable for the audience that needs it.
