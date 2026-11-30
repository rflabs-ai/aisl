# Ticket 23: serialized Postgres suites and a fresh chain per benchmark

Status: open
Area: test infrastructure
Source: mining D0158, cont-1.md.

## Why

The Postgres-backed suites share one disposable database. When two suites run at
once, or a second run starts against a database that already holds a chain, the
results are misleading in both directions:

- Two writers against one schema interleave and produce failures that look like
  application bugs.
- A benchmark run against a pre-existing chain measures a chain that is already
  long, so append and verify costs inflate and the number is not comparable to a
  fresh run.

Neither shows up as a test failure with a clear cause.

## What to do

1. **Serialize Postgres suites.** One database, one suite at a time. Either a
   single Node test invocation that runs PG suites sequentially, or a file lock
   around the PG section.
2. **Fresh schema per run.** Drop and recreate the schema, or use a new database
   name per run, so a previous run cannot leak state.
3. **Fresh chain per benchmark.** The benchmark creates its own chain from
   genesis and records the chain length in the result. A result that does not
   name its chain length is not reproducible.
4. Document the rule in `DEPLOYMENT.md` beside the Postgres setup, not only in
   the test file.

## Done when

- [ ] PG suites cannot run concurrently against one database.
- [ ] Each run starts from a fresh schema.
- [ ] The benchmark records its chain length with the result.
- [ ] `DEPLOYMENT.md` states the rule and the command that enforces it.
- [ ] Two consecutive gate runs produce the same benchmark shape.

## Notes

The repo already pins one disposable Postgres 16 container in `DEPLOYMENT.md`.
Reuse it; the change is the sequencing and the reset, not a new container.
