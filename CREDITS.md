# Credits & Acknowledgments

**tobi-verify** (`github.com/Tobi-hq/tobi-verify`) draws on software verification, mutation testing, and cryptography literature as well as foundational open-source tooling. We are grateful to the researchers, projects, and maintainers below.

> **Legal Notices:** Formal Apache License 2.0 terms and third-party dependency attributions live in [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

---

## Research & Design Inspirations

- **Automated Compliance Hardening (ACH, Meta)** — Mutation-guided test adequacy testing, equivalent-mutant filtering, and RubFake suppression principles powering `tobi-verify`'s L2 ACH mutation hardening layer.
- **Proof-Carrying Code (George Necula)** — Separating untrusted producers from independent, cryptographically verifiable proof artifacts that inspired `tobi-verify`'s signed Evidence Bundles.
- **Falsification-First Adversarial Auditing** — Requiring LLM critics to produce executable reproduction scripts (`PROVEN` vs. unverified claims) so reviewers cannot spam false alarms.
- **Probability Calibration (Platt Scaling & Isotonic Regression)** — Empirical Expected Calibration Error (ECE) gating and Anti-Honk / Fast-Escape safety guards for human-in-the-loop routing.

---

## Open Standards & Cryptographic Foundations

- **Ed25519 (RFC 8032)** — Host-side asymmetric signing and verification of Evidence Bundles via Node.js `node:crypto`.
- **JSON Canonicalization Scheme (JCS, RFC 8785)** — Deterministic canonical serialization for tamper-evident bundle digests and signatures.

---

## Core Open-Source Tooling

- **[TypeScript Compiler API](https://github.com/microsoft/TypeScript)** *(Apache-2.0)* — AST parsing for Tamper Radar rules and targeted AST mutant generation.
- **[Node.js](https://nodejs.org/)** — Native ESM runtime, `node:crypto`, `node:test`, and process isolation primitives.
- **[Bubblewrap (`bwrap`)](https://github.com/containers/bubblewrap)** & **macOS Seatbelt (`sandbox-exec`)** — Optional external OS-level cleanroom sandboxing backends.
