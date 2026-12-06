# aiSL: AI Security Layer

A high-assurance execution environment for AI agents.

The project is **aiSL**; the artifact and CLI are `aisl`. Older documents
(ADRs, the roadmap, the claims log) say "ASL" or "AISL", same thing, historical
name.

The premise is one sentence:

> **The model is not the authority. The infrastructure is.**

![aiSL: a hostile document tries to export the PHI database, the capability check denies it, and the signed chain records it](https://raw.githubusercontent.com/rflabs-ai/aisl/main/docs/demo/aisl-use-case.png)

aiSL lets a capable model act on sensitive code, documents, and data while an
infrastructure layer — not the model's good behavior — decides what it may
actually do, executes it in a controlled environment, and records evidence of
every decision.

## What this is — and what it is not

**This is** a single-process enforcement plane: capability-based authority,
policy evaluation, a signed hash-chained audit log with external anchoring, taint
tracking across a session, content-level egress DLP, artifact admission, and an
adversarial harness that runs in CI or by hand; no scheduler is included. It is
the reference implementation
of the aiSL idea; the specification is `DECISIONS.md` plus `SECURITY_CLAIMS.md`.

**This is not** production-ready, and the gaps are named rather than implied:

- **No containment.** `LocalSandbox` is in-process with no isolation. The
  container backend is opt-in and unverified on your host. Real isolation is
  Stage 3 (microVM) and is not built.
- **Not distributed.** One process, one event store. Federation is a REST seam,
  not a cluster.
- **Keys are environment variables.** No HSM, no attestation. An attacker who
  owns the process owns the keys.
- **The adversarial evidence is self-authored.** The corpus, the goldens and the
  mutation lane were written by the same author as the code. A green run proves
  the enumerated attacks still behave as specified — not that the system is safe.
- **Pre-1.0.** Only the tip of `main` is supported. No backports.

If you need any of those guarantees today, aiSL is not the right choice. If you
want a defensible enforcement path you can read, test and audit, it is.

## The one boundary that matters

Two types, never convertible:

| Type | Meaning | May be produced by |
| --- | --- | --- |
| `ActionRequest` | intent — "I want to do X" | a model, a document, a tool |
| `Capability` | authority — "I may do X" | exactly one function, `issueCapability` |

A capability is minted in one place (`src/capability.ts`) and that function's
first act is to reject any issuer whose kind is `model`, `tool`, or `agent`.
Hostile text therefore has no parser from text to authority to attack. Nothing
executes without **capability AND policy** both passing, through a single
enforcement path (`AgentSession.attempt`).

See `ARCHITECTURE.md` §2 for the full boundary and `docs` links below for the
rest of the story.

## What it does

- **Identity (M2):** OIDC/OAuth2 verification via `jose`, MFA enforced for
  approvals and session creation, sessions bound to an authenticated human.
- **Authorization:** policy-as-data evaluator (default deny, deny-overrides,
  hierarchical resource matching), capability minting / signing / attenuation /
  revocation, RBAC roles as first-class data, signed delegation chains.
- **Enforcement:** one path for every agent action; container sandbox with
  non-root, read-only rootfs, no network namespace, seccomp, resource limits.
- **Gates:** network egress proxy and encrypted secret broker, both PDP-gated.
- **Model gateway:** provider-agnostic port; untrusted output through a
  whitelist parser; a classification egress gate on every provider call.
- **Verification + evidence:** post-execution checks; a hash-chained,
  Ed25519-signed per event, append-only event log with per-classification
  sealed content, v2 bundles, v3 checkpoints, and incident bundles signed by
  Ed25519 + ML-DSA-87, per-event Merkle inclusion proofs at one post-quantum
  signature per batch, head-hash anchor, offline bundle verification, and
  authorized audit query.
- **Reliability:** output guard (evidence-bound claims, fallback ladder,
  sealed originals) so the text channel is constrained too.
- **Platform:** REST API (`node:http` whitelist router), Postgres control plane
  with RLS-enforced tenant isolation + per-tenant evidence keys, backup/restore,
  document ingestion, read-only Git integration, and a zero-dependency UI.

## Install

```bash
npm install -g @kcpatt27/aisl
```

The CLI is `aisl`. The `demo` command expects a git checkout because sections
20-21 digest the tracked tree; the other commands run from the installed
package.

## Quick start

Requires **Node.js >= 24.18.0** (native TypeScript execution, `node:test`,
`node:sqlite`, and native ML-DSA-87 via OpenSSL 3.5, no build step).

```bash
npm install                 # runtime + dev deps: jose, postgres, typescript, @types/node
npm run typecheck           # tsc --noEmit
npm test                    # unit + integration + security suites
npm run demo                # MVP acceptance walkthrough
npm run attack              # adversarial harness
npm run benchmark           # writes benchmarks/results.json; exits nonzero on a hard SLO miss
```

Optional environment:

- `CAPABILITY_SIGNING_KEY` — without it an ephemeral key is generated and a
  warning is emitted (fail-closed still holds; capabilities just don't survive
  restarts).
- `EVENT_SIGNING_PRIVATE_KEY_PEM` + `EVENT_SIGNING_PUBLIC_KEY_PEM`,
  `EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM` + `EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM`,
  `EVIDENCE_SEALING_KEY`, `SECRET_MASTER_KEY` - the durable keys. Demo,
  benchmark, and the attack harness run with ephemeral keys on purpose and warn
  about it. A missing ML-DSA event private key refuses a production bundle or
  checkpoint write unless `AISL_ALLOW_EPHEMERAL_KEYS=1` is set explicitly.
  Set these to silence the warnings and keep evidence readable after a
  restart. See `DEPLOYMENT.md`.
- `EVENT_STORE=postgres` + `DATABASE_URL` — opt into the Postgres event backend.
  Ambient `DATABASE_URL` alone flips nothing. `EVENT_STORE=postgres` without
  `DATABASE_URL` refuses to start rather than fall back to memory.

Convenience setup: `scripts/setup.ps1` (Windows) or `scripts/setup.sh`; pass
`-WithPostgres` / `--with-postgres` to bootstrap a Postgres 16 container.

## Running aiSL

ASL is a **library + proof suite**, not a running service. There is no
start/daemon command today — the commands above are the whole surface. The
`aisl` bin in the npm package runs the same commands. The M14 REST API
(`createRestApi`) exists and is fully exercised by the test suite, but it is
wired to an HTTP server **only in tests**; there is no `serve` command yet.
Cross-repo federation (control-plane as an ASL client,
ADR-022) is **opt-in and currently off**; turning it on is what would require a
`serve` command, which is not built. For how to run every project in this stack
(start/stop/status/ports, on-demand vs always-on), see
`../shared-docs/RUNBOOK.md`.

## Status

Stage 0, 1 and 2 are **[DONE]** (M2–M17, H1–H15), and two Stage 3
rows have landed (ADR-042, ADR-043). The system is a **foundation, not a
product**: the seam exists everywhere, but several implementations are
deliberately trivial and labelled as such. Where a component is a stub, the
docs say so.

Honest current gaps are listed in `CURRENT_STATE.md` under *Known
vulnerabilities and gaps* and mirrored as limitations in
`SECURITY_CLAIMS.md`. Do not mistake the attack corpus (12 cases, written by
the same author as the code) for evidence of security against a competent
adversary.

## Documentation

| Document | What it is |
| --- | --- |
| `ARCHITECTURE.md` | Planes, trust boundaries, request lifecycle, extension seams |
| `SECURITY_CLAIMS.md` | Every claim, its mechanism, test, and known limitation |
| `THREAT_MODEL.md` | Assets, actors, boundaries, per-boundary threat models |
| `SECURITY_PRINCIPLES.md` | The bar: zero trust, least privilege, fail closed, … |
| `CURRENT_STATE.md` | Live snapshot: what exists, what works, what failed, what's missing |
| `ROADMAP.md` | EASY → IMPOSSIBLE+ plan with status markers |
| `DECISIONS.md` | Architecture decision records (ADRs) |
| `COMPLIANCE.md` | Mappings to NIST CSF/800-53/800-207, OWASP, SOC 2, ISO 27001, HIPAA |
| `RELIABILITY.md` | Output guardrails and the fallback ladder |
| `DEPLOYMENT.md` | Deployment shapes, hardware tiers, operating model |
| `PROJECT_CONTEXT.md` | Stable repository map (the live snapshot lives in CURRENT_STATE) |
| `AGENTS.md` | Build discipline for contributors and agents |
| `initial-idea-CONTEXT.md` | The original product brief this repository distills |
| `docs/business-and-ip.md` | Business model, the legal stack, and the open-core seam |
| `docs/naming-method.md` | Legal-first naming method, and which USPTO surface has the key |
| `docs/portfolio-wedge.md` | Which project leads, by measured evidence rather than description |
| `docs/naming-batch-2026-11-12.md` | Three naming batches, their results, and the domain-first correction |

## Contributing

`AGENTS.md` is the contract. Short version: grep every caller before editing,
write the failing test first, one seam at a time, one structural invariant test
per new trust boundary, and land only after `npm run typecheck && npm test`
passes. No runtime dependency without an ADR. No secrets in logs, events, or
error messages.

## Runtime dependencies

Two, both exact-pinned and admitted by ADR: `jose` (JWT/JWK verification,
ADR-015) and `postgres` 3.4.9 (Postgres event backend, ADR-018). Everything else
is a Node built-in. For a system whose trust story depends on what it does *not*
include, that is a property worth buying.

## License

Apache-2.0 — see `LICENSE`. The patent grant is why it is not MIT.

## Security

Do not open a public issue for a vulnerability. See `SECURITY.md`: it lists what
is in scope and, just as importantly, what is a stated limitation rather than a
bug.
