# Unified Kernel candidate — 2026-10-04

This branch preserves both parents: production candidate #41
`533c029d63b5ce070a1eb8d8513e8e57a75ec703` and capability-provenance #43
`f40253eb4efd1a4a6e32cd4cdc587e3c236a1a09`.

The older candidate already contained cryptographic boundary verification,
E1–E5 edge binding, signed extensions and revocation. Those implementations
remain, including durable replay and explicit development intent, independent
edge parameter/resource declarations, signature-first validation, strict parsing,
public disclosure controls, clean-wheel checks, PostgreSQL cold-start locking,
standalone SDK checks and the preserved release evidence.

The newer Airlock contract tests and local-dev constructor arguments are added.
The minter now uses Protocol 1.5's exact-capability validation; empty and wildcard
issuance scopes refuse rather than substituting the attempted capability. Verification
uses the same capability membership and authority-reference parsing contract.

The Rust edit in #43 targeted an embedded SDK removed by #41. The standalone
Actenon/sdk-rust candidate is the canonical SDK; no embedded Rust tree is restored.

## Candidate checks and registry release

Package minimum is Protocol 1.6.0. Coordinated candidate source constraints are
removed after the Protocol 1.6.0 tag and PyPI artifact are published and verified.
Every existing required check remains required, and the release gate refuses
publication while source constraints or `tool.uv.sources` remain.

SDK vector pins are frozen after the Kernel core is committed, then the Kernel
pins those tested SDK commits. This avoids a circular commit-pin dependency.

PR #44 merged after parity and its complete required CI matrix passed. Both original
PR heads are preserved as ancestors; GitHub has marked those incorporated PRs merged. The historical North Star evidence is preserved;
its old candidate/artifact hashes are not claims about this new candidate.

## Final verifier pins

Kernel core `c6564b90be8bdb7a871c176df5673d5b3a4ab5fc` freezes the unified proof/vector implementation. The coordinated Go candidate is `bf9fbc15a32cdb49fbd6f308cb5d4b154d94591a`; Rust is `e7984d4df5534b4a7f0cb40c554b94ba3480c8fa`. They vendor that core lock. Kernel then pins those SDK commits without changing the vector/core bytes, avoiding a circular commit-hash dependency. This is one ancestor-descendant candidate line, not alternative Kernel implementations.

Protocol contract documentation and its canonical source pin are finalized at `4cbd8f04e0db331b2ffd490d50c0a7aede2d35ff` ([Protocol #22](https://github.com/Actenon/actenon-protocol/pull/22)); source integration still does not imply registry publication.

## Locked environment repair

The previous `uv.lock` still identified Kernel 0.1.0 and Protocol 1.1.0, although the source and pip-based CI use the unified 1.3/1.5 contract. It also pinned vulnerable cryptography 49.0.0, PyJWT 2.13.0 and urllib3 2.7.0. The coordinated lock now resolves Kernel 1.3.0, Protocol 1.5.0 at the canonical source freeze, cryptography 50.0.0, PyJWT 2.15.1 and urllib3 2.8.0. The base and compatibility-extra cryptography floors are >=50, preserving Python 3.10 support.

The locked environment is audited and tested independently of fresh pip resolution in the existing supply-chain gate. The public lock resolves Protocol 1.6.0 from PyPI; publication refuses either remaining pip constraints or `tool.uv.sources`.
