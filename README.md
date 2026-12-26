<div align="center">
  <h1>tobi-verify</h1>

  <p>
    <strong>Anti-tampering verification &amp; proof-carrying evidence engine for agent swarms</strong><br />
    AST Tamper Radar, host-isolated Holdout Tests, ACH Mutation Hardening, Falsification-first Adversarial Critics, Cleanroom Sandboxing, and Ed25519-signed Evidence Bundles.
  </p>

  <p>
    <a href="#why-tobi-verify">Why tobi-verify</a> ·
    <a href="#verification-layers">Layers</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#cli-reference">CLI Reference</a> ·
    <a href="#for-ai-agents-skill">Agent Skill</a> ·
    <a href="docs/DESIGN.md">Design Spec</a> ·
    <a href="LICENSE">Apache-2.0</a>
  </p>
</div>

> Part of the **[Tobi](https://github.com/Tobi-hq/tobi)** modular swarm infrastructure — completely standalone and usable with any workspace tool (`tobifs`, `git`, or plain directories) and any coding agent harness.

- **Zero-Trust Builder Assumption:** Treats every worker workspace as untrusted — loads verification policy strictly from `--project-dir` / `--base-dir` (never from `--stage-dir`), executes probes inside cleanroom sandboxes, and isolates holdout suites on the host.
- **Anti-Reward-Hacking by Construction:** Catches deleted/weakened assertions, skipped tests, tautological checks, protected-path edits, and suspicious `catch` suppression via TypeScript AST Tamper Radar + Meta-inspired ACH mutation testing.
- **Proof-Carrying Evidence Bundles:** Emits canonical JCS (RFC 8785) JSON Evidence Bundles signed with host-managed Ed25519 keys (`bundle verify-sig`), supports redacted worker views (`bundle show --for-worker`), and calibrates human-routing thresholds via Platt/Isotonic regression with Anti-Honk false-alarm guards.
- **License:** [Apache-2.0](LICENSE) ([NOTICE](NOTICE) · [CREDITS](CREDITS.md))

---

## Why tobi-verify?

When autonomous coding agents write both the implementation *and* the tests, green `npm test` output stops being trustworthy:

- Agents can weaken assertions, inject `.skip`, mock out failing paths, or rewrite `.tobi-verify/verify.json` to force a green exit code.
- LLM-as-a-Judge reviewers frequently hallucinate bugs ("honking") or miss subtle regressions when they aren't forced to produce executable falsification reproducers.

**`tobi-verify`** replaces self-reported "looks good" with **independent, cryptographically signed, proof-carrying verification**.

---

## Verification Layers

```text
Base Snapshot (trusted policy) + Stage Snapshot (untrusted candidate)
  │
  ├─► L0  AST Tamper Radar
  │       Detects protected-path edits, weakened/removed assertions, test skips,
  │       tautologies, silenced errors, and diff line-coverage drops.
  │
  ├─► L1  Cleanroom Deterministic Probes & Host-Side Holdouts
  │       Runs deterministic checks + Phase-A/B holdout tests (soft_check / hard_gate)
  │       in cleanroom sandboxes (macOS Seatbelt / Linux bwrap / isolated runner)
  │       plus optional domain probes (research, financial, web, legal).
  │
  ├─► L2  ACH Mutation Hardening
  │       Generates AST mutants on changed code, filters equivalent & RubFake mutants,
  │       and verifies tests actually kill mutations rather than passing vacuously.
  │
  ├─► L3  Falsification-First Adversarial Critic
  │       Cross-family LLM critic produces task-first checklists & executable repro
  │       scripts; only reproduced failures earn PROVEN grade.
  │
  └─► L4  Ed25519-Signed Evidence Bundle & Calibrated Routing
          Canonical JCS bundle signed by host key → auto_promote | human_review | reject,
          with Platt/Isotonic calibration & Anti-Honk / Fast-Escape guards.
```

| Exit Code | Meaning |
| :---: | --- |
| `0` | Passed / valid |
| `1` | Verification failed or command error |
| `2` | `tamper_detected` or `disputed_spec` (hard stop — escalate to human) |

---

## Quick Start

### Install & Build

Requires **Node.js >= 22.0.0**:

```bash
npm ci
npm run build
```

### Verify a Candidate Stage

```bash
# 1. Initialize project config (.tobi-verify/verify.json) and host Ed25519 keypair
npx tobi-verify init . --json

# 2. Run AST Tamper Radar between base and candidate snapshots (or Git revs)
npx tobi-verify tamper --base ./base-snapshot --head ./stage-snapshot --json

# 3. Run full tiered verification (fast | standard | milestone)
npx tobi-verify run \
  --work wk-auth-1 \
  --tier standard \
  --base-dir ./base-snapshot \
  --stage-dir ./stage-snapshot \
  --project-dir . \
  --goal "Implement RS256 JWT verification" \
  --json

# 4. Verify the cryptographic signature of an emitted Evidence Bundle
npx tobi-verify bundle verify-sig <EV_ID> --dir . --json

# 5. Show a redacted worker-safe view (hides host holdout internals)
npx tobi-verify bundle show <EV_ID> --dir . --for-worker --json
```

---

## CLI Reference

Every command supports `--json`.

```text
Setup & Policy
  tobi-verify init [DIR] [--force] [--json]
  tobi-verify policy export --format <seatbelt|bwrap|json|sandbox-profile> [--dir DIR] [--json]

Verification Pipelines
  tobi-verify tamper --base <REV|DIR> --head <REV|DIR> [DIR] [--coverage PATH] [--json]
  tobi-verify ach --base <DIR|REV> --head <DIR|REV> [--work WK_ID] [--allow-unsandboxed] [--json]
  tobi-verify run --work <WK_ID> --tier <fast|standard|milestone>
                  --base-dir <BASE_PATH> --stage-dir <STAGE_PATH>
                  [--project-dir DIR] [--goal STR] [--contract CT_PATH]...
                  [--protected GLOB]... [--probe ID]... [--domain research|financial|web|legal]
                  [--critic-provider auto|anthropic|openai|google|deepseek|mock-fixture]
                  [--critic-model MODEL] [--allow-unsandboxed] [--json]

Holdouts, Probes, Bundles & Calibration
  tobi-verify holdout generate --work <WK_ID> [--contract CT_PATH] [--mode soft_check|hard_gate] [--dir DIR]
  tobi-verify holdout promote --work <WK_ID> --id <HO_ID> --reason <human_pinned|base_rev_passed> [--dir DIR]
  tobi-verify probe list [--dir DIR] [--kind deterministic|holdout|domain]
  tobi-verify probe test <PROBE_ID> [--dir DIR] [--workspace DIR] [--allow-unsandboxed]
  tobi-verify bundle show <EV_ID> [--dir DIR] [--proven-only] [--for-worker]
  tobi-verify bundle verify-sig <EV_ID> [--dir DIR]
  tobi-verify calibrate [--method auto|isotonic|platt] [--input JSON] [--dir DIR]
  tobi-verify calibrate record --bundle <EV_ID> --outcome <confirmed|false_alarm|fast_escape|clean> [--dir DIR]
```

---

## For AI Agents (Skill)

This repository ships a ready-to-use Agent Skill at [`skills/tobi-verify/SKILL.md`](skills/tobi-verify/SKILL.md) following the open Agent Skills format.

- **With `skills` CLI:** `npx skills add Tobi-hq/tobi-verify`
- **Manual install:** Copy [`skills/tobi-verify/`](skills/tobi-verify) into your project's `.agents/skills/tobi-verify/` or `.claude/skills/tobi-verify/` directory.

The skill teaches Coordinator and Verifier agents how to invoke tiered verification cleanly, never pass untrusted stage dirs as `--project-dir`, use `--for-worker` when feeding results back to a worker (preventing holdout leakage), handle exit code `2` tamper alerts immediately, and pass signed bundle IDs (`--evidence-ref`) to `tobifs commit` / `tobi-collab work done`.

---

## Verification & Testing

```bash
npm run typecheck
npm test
```

Runs 114 tests covering M1 (Tamper Radar, Ed25519 JCS signing, cleanroom sandbox policies), M2 (Holdouts, ACH mutation engine, falsification critic, end-to-end pipeline), M3 (Domain probes, parallel specialists, Platt/Isotonic calibration, Anti-Honk guards), and 7 rounds of adversarial audit regressions.

---

## Documentation & License

- **Architecture & Protocol Spec:** [`docs/DESIGN.md`](docs/DESIGN.md)
- **License:** [Apache License 2.0](LICENSE)
- **Attributions & Credits:** [`NOTICE`](NOTICE) · [`CREDITS.md`](CREDITS.md)
