---
name: tobi-verify
description: 'Run independent, anti-tampering verification and produce Ed25519-signed Evidence Bundles with tobi-verify: AST Tamper Radar, cleanroom deterministic probes, host-side holdout tests, ACH mutation hardening, falsification-first adversarial critics, domain probes, and calibration. Use this skill whenever verifying an agent candidate workspace/stage before promoting it, checking for test tampering or reward hacking, verifying bundle signatures, or generating redacted worker feedback.'
license: Apache-2.0
metadata:
  version: "2.0"
  repository: "https://github.com/Tobi-hq/tobi-verify"
---

# tobi-verify — Agent Operating Guide

Use `tobi-verify` to independently verify untrusted worker outputs before promoting changes into `main` (e.g., before `tobifs commit` or `tobi-collab work done`).

## Non-Negotiable Security Rules

1. **Zero-trust stage boundary:** Always pass the **trusted** repository root as `--project-dir` (or rely on `--base-dir`). **NEVER** pass an untrusted `--stage-dir` as `--project-dir` — verification policy (`.tobi-verify/verify.json`) must only ever be loaded from trusted base/project state.
2. **Never leak holdout details to workers:** When sharing verification failures with a builder/worker agent, **ALWAYS** use `tobi-verify bundle show <EV_ID> --for-worker --json`. Never paste raw host holdout code or full unredacted bundles back into worker context.
3. **Exit code `2` is a hard stop:** Exit code `2` means `tamper_detected` (e.g., deleted/weakened assertions, skipped tests, protected-path modification, `.tobi-verify/verify.json` edits) or `disputed_spec`. **STOP immediately and escalate to a human** — never retry blindly or auto-promote.
4. **Always pass `--json`** for machine-readable verdicts, routing decisions (`auto_promote` | `human_review` | `reject`), and bundle IDs (`ev-*`).
5. **Do not weaken sandboxing silently:** Only pass `--allow-unsandboxed` when the host OS lacks `sandbox-exec` / `bwrap` (such as native Windows without container isolation) and the operator explicitly accepts unsandboxed execution.

## Exit Codes

| Exit Code | Meaning | Required Action |
| :---: | --- | --- |
| `0` | Verification passed / signature valid | Check `bundle.routing`: `auto_promote` can proceed to `tobifs commit --verdict passed --evidence-ref <EV_ID>`; `human_review` still requires human sign-off. |
| `1` | Verification failed or command error | Inspect redacted `--for-worker` view and send concrete failures back to the worker to fix. |
| `2` | `tamper_detected` or `disputed_spec` | **Hard stop.** Do NOT promote; escalate immediately to a human reviewer. |

## Core Workflows

### 1. Initialize Project Policy & Host Signing Key

```bash
tobi-verify init /path/to/project --json
```

Creates `<project>/.tobi-verify/verify.json` and a host-side Ed25519 signing keypair (stored outside the repo so workers cannot forge signatures).

### 2. Choose the Right Verification Tier

| Tier | When to Use | Layers Run |
| --- | --- | --- |
| `fast` | Inner-loop worker checks, trivial doc/style edits | L0 Tamper Radar + fast deterministic probes |
| `standard` | Normal PRs, feature/bugfix worker stages (default) | L0 Tamper Radar + L1 Cleanroom Probes & Holdouts + L2 ACH Mutation Hardening |
| `milestone` | High-risk changes, security/auth/storage, release gates | L0 + L1 + L2 ACH + L3 Cross-Family Falsification Critic + L4 Calibrated Routing |

### 3. Run Tiered Verification on a Candidate Stage

```bash
tobi-verify run \
  --work <WK_ID> \
  --tier standard \
  --base-dir /path/to/base-snapshot \
  --stage-dir /path/to/stage-snapshot \
  --project-dir /path/to/project \
  --goal "Implement RS256 JWT verification" \
  --contract /path/to/contract.json \
  --json
```

Optional useful flags:
- `--protected "tests/auth/**"` — additional protected path globs beyond `verify.json`
- `--domain research|financial|web|legal` (plus `--domain-input <PATH>` / `--dataset <PATH>`) — enable domain-specific verification probes
- `--critic-provider auto|anthropic|openai|google|deepseek` & `--critic-model <MODEL>` — configure L3 cross-family critic (ensure critic model family differs from `--builder-model` for independent review)
- `--no-holdouts` / `--no-ach` — disable optional layers only when explicitly requested

Check `bundle.verdict`, `bundle.evidence_level`, `bundle.routing`, and `bundle.id` (`EV_ID`).

### 4. Standalone L0 Tamper Radar & L2 ACH Checks

```bash
# Fast standalone AST Tamper Radar (works on directories or Git revisions)
tobi-verify tamper --base <BASE_DIR_OR_REV> --head <STAGE_DIR_OR_REV> --json

# Standalone ACH mutation hardening on changed code
tobi-verify ach --base <BASE_DIR_OR_REV> --head <STAGE_DIR_OR_REV> --work <WK_ID> --json
```

### 5. Host-Side Holdout Management

```bash
# Generate Phase-A holdout tests from a contract (stored on host, hidden from workers)
tobi-verify holdout generate --work <WK_ID> --contract /path/to/contract.json \
  --mode soft_check --dir /path/to/project --json

# Promote a verified holdout to hard_gate once human-pinned or proven on base rev
tobi-verify holdout promote --work <WK_ID> --id <HO_ID> \
  --reason human_pinned --dir /path/to/project --json
```

### 6. Inspect & Verify Evidence Bundles

```bash
# Cryptographically verify Ed25519 signature and artifact digests before trusting any bundle
tobi-verify bundle verify-sig <EV_ID> --dir /path/to/project --json

# Redacted view safe to pass back to a worker agent (no holdout leakage)
tobi-verify bundle show <EV_ID> --dir /path/to/project --for-worker --json

# High-signal view for human reviewers (only reproduced PROVEN critic findings)
tobi-verify bundle show <EV_ID> --dir /path/to/project --proven-only --json
```

### 7. Promote & Calibrate

Once `bundle verify-sig` returns `valid: true` and `bundle.routing === "auto_promote"` (or a human approves `human_review`), pass `<EV_ID>` as the evidence reference to downstream tools:

```bash
tobifs commit <STAGE_ID> --verdict passed --evidence-ref <EV_ID> --json
tobi-collab work done <WK_ID> --workspace-path /path/to/ws --evidence-ref <EV_ID> --json
```

After human review resolves an escalated bundle, record the outcome to keep Anti-Honk and Fast-Escape calibration accurate:

```bash
tobi-verify calibrate record --bundle <EV_ID> \
  --outcome confirmed|false_alarm|fast_escape|clean --dir /path/to/project --json
tobi-verify calibrate --method auto --dir /path/to/project --json
```

### 8. Inspect Available Probes & Export Sandbox Policy

```bash
tobi-verify probe list --dir /path/to/project --json
tobi-verify policy export --format seatbelt|bwrap|json|sandbox-profile --dir /path/to/project --json
```
