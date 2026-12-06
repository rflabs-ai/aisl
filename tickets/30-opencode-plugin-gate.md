# Ticket 30: OpenCode plugin gate

Status: open.
Area: integration surface / OpenCode
Depends on: ticket 28 (contract; `decisionId` is the join key and now exists on allow and deny responses).
Blocks: ticket 31 in practice, because the builder needs a gate that fires per tool call.
Source: ticket 28; operator's daily driver is OpenCode.

## Why

OpenCode is the harness the operator actually uses, and it is also what `raven` runs headless for the self-build lane. It has a pre-tool hook surface, which makes it the one harness where a real per-call gate is possible without wrapping a process.

This is the enforcement point that makes the trust ladder checkable. "Propose only" stops being a promise when the harness cannot execute a tool without an allow decision.

## Scope

1. A plugin that authorizes before each tool execution:
   - maps the tool call to `{action, resourceId, context}` in the ticket 28 contract
   - blocks execution on deny, and on an unreachable or timed-out decision
   - surfaces the denial to the model as a failed tool result, with the reason, rather than silently dropping the call
2. A resource naming scheme an operator can write policy against: one pattern per tool family (write, edit, bash, fetch), stable across releases.
3. A config file section: `aisl` base URL, tenant, and the capability request it uses for unattended runs.
4. Evidence: every decision lands in aisl, and the harness records the decision id next to the tool call in its own transcript, so the two records can be joined after the fact.

## Done when

- [ ] A denied tool call does not execute, proven by a test that checks for the side effect, not the return value.
- [ ] Unreachable aisl blocks execution and the model sees a `refused: unavailable` result.
- [ ] One afternoon of real use produces a joinable pair: a tool call in the transcript and a decision in aisl.
- [ ] Installing it is one documented step.

## Notes

Do not make the plugin optional per call. If the model can choose whether to be authorized, the coverage number in ticket 32 is meaningless.
