# Security

sidewinder is experimental. It has not been audited, and nobody should run it where a fault costs money.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: on the repository page open **Security**, then **Report a vulnerability** (https://github.com/BrianBland/sidewinder/security/advisories/new). The report is visible only to the maintainers.

Please do not open a public issue or pull request for a vulnerability.

Useful in a report:
- the commit you looked at;
- what an attacker sends or does, and what happens: a crash, a wrong block accepted, a block wrongly refused, memory or disk exhausted, a wrong answer over RPC;
- an input that shows it, if you have one. `tools/fuzz` takes raw inputs for every parser of bytes from a peer or a client (docs/FUZZING.md).

There is no bounty and no promised response time. This is a small project.

## Scope

Everything in `crates/` and `tools/node`. A memory-safety bug in the portable code of a proved crate would also be a bug in the Rattle verifier or in our use of it, and is especially welcome. docs/PROOFS.md says what the proofs do and do not cover.
