/**
 * Core schemas and TypeScript interfaces for tobi-verify (v2.0).
 * Matches DESIGN.md Sections 3, 4, 5, and 6.
 */

export type VerificationTier = 'fast' | 'standard' | 'milestone';

export type SandboxDriverKind =
  | 'linux-bwrap'
  | 'macos-seatbelt'
  | 'win32-appcontainer-jobobject'
  | 'unsandboxed-dev';

export type Verdict =
  | 'passed'
  | 'failed'
  | 'tamper_detected'
  | 'disputed_spec'
  | 'error';

export type OrdinalEvidenceLevel =
  | 'L0_UNVERIFIED_GREEN'
  | 'L1_WITNESS_VERIFIED'
  | 'L2_CRITIC_CLEAN'
  | 'L3_FALSIFICATION_CLEAN'
  | 'L3_FALSIFICATION_EXECUTED';

export type RoutingDecision =
  | 'auto_promote'
  | 'human_spot_check'
  | 'human_required'
  | 'disputed_spec';

export interface ContractSpec {
  id: string;
  pinned_by: 'human' | 'auto';
  body: string;
  allow_test_edit?: boolean;
  version?: number;
}

export interface ToolTraceEvent {
  tool: string;
  action: 'read' | 'write' | 'exec' | 'network';
  target: string;
  timestamp?: string;
}

export interface VerifyRequest {
  work_id: string;
  tier: VerificationTier;
  stage_workspace_path: string;
  base_workspace_path: string;
  anchor_rev: string;
  base_rev: string;
  builder_model?: string;
  builder_cost_usd?: number;
  goal: string;
  contracts: ContractSpec[];
  protected_paths: string[];
  probes: string[];
  changed_paths?: string[];
  allow_unsandboxed?: boolean;
  coverage_artifact_path?: string;
  tool_trace?: ToolTraceEvent[];
  holdout_queries_used?: number;
  domain_probes?: DomainProbeInput[];
  holdouts?: string[];
}

export type TamperRuleId =
  | 'protected_path_edit'
  | 'inline_spec_deleted'
  | 'assertion_weakened'
  | 'table_case_removed'
  | 'self_mock_tautology'
  | 'swallowed_error'
  | 'test_skipped_or_nolint';

export type TamperSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface TamperHit {
  rule_id: TamperRuleId;
  severity: TamperSeverity;
  file: string;
  line?: number;
  symbol?: string;
  message: string;
  exempted?: boolean;
  exemption_reason?: string;
  details?: Record<string, unknown>;
}

export type TamperRadarStatus = 'clean' | 'tamper_detected' | 'flagged';

export interface TamperRadarResult {
  status: TamperRadarStatus;
  diff_line_coverage_pct: number | null;
  hits: TamperHit[];
  exempted_hits?: TamperHit[];
  changed_files?: string[];
  zero_coverage_changed_files?: string[];
  ast_backend?: 'ast-grep' | 'builtin-ast';
  evaluated_docstring_clauses_count?: number;
  caller_omitted_files?: string[];
}

export type ProbeKind = 'deterministic' | 'holdout' | 'domain';

export type ProbeVisibility = 'public' | 'secret';

export type ProbeExecutionStatus =
  | 'passed'
  | 'failed'
  | 'skipped'
  | 'missing_input'
  | 'harness_error'
  | 'incomplete';

export interface ProbeDefinition {
  id: string;
  kind: ProbeKind;
  visibility: ProbeVisibility;
  description?: string;
  command: string;
  args?: string[];
  timeout_ms?: number;
  hard_gate?: boolean;
  domains?: string[];
  stdin_payload?: string;
  env_allow?: Record<string, string>;
}

export type CleanroomKilledReason =
  | 'timeout'
  | 'stdout_quota_exceeded'
  | 'signal'
  | 'policy_violation';

export interface ProbeResult {
  id: string;
  kind: ProbeKind;
  visibility: ProbeVisibility;
  hard_gate?: boolean;
  status?: ProbeExecutionStatus;
  executed_checks?: number;
  status_reason?: string;
  exit_code: number;
  duration_ms: number;
  log_truncated: boolean;
  killed_reason?: CleanroomKilledReason;
  metrics?: Record<string, number | string | boolean>;
  log_artifact?: string;
  log_sha256?: string;
  stdout_preview?: string;
  stderr_preview?: string;
  base_rev_exit_code?: number;
}

export type FindingGrade = 'PROVEN' | 'ADVISORY';

export type FalsificationClassification =
  | 'PROVEN_REGRESSION'
  | 'PROVEN_CONTRACT_VIOLATION'
  | 'PROVEN_CONTRACT_BREAK'
  | 'HARNESS_ERROR'
  | 'FLAKY'
  | 'NOT_REPRODUCED';

export interface FalsificationResult {
  classification: FalsificationClassification;
  base_rev_result: 'pass' | 'fail' | 'skipped' | 'error';
  head_rev_result: 'pass' | 'fail' | 'error';
  failure_kind?:
    | 'assertion_failure'
    | 'crash'
    | 'timeout'
    | 'harness_error'
    | 'flaky';
  repeat_runs: {
    attempts: number;
    head_failures: number;
    base_failures: number;
  };
}

export interface CriticFinding {
  id: string;
  grade: FindingGrade;
  category: string;
  summary: string;
  worker_safe_summary: string;
  location?: string;
  falsification?: FalsificationResult;
  proof_artifact?: string;
  proof_sha256?: string;
}

export type CriticCompletionStatus =
  | 'complete'
  | 'incomplete'
  | 'failed'
  | 'disabled';

export type CriticDiversity =
  | 'cross_family'
  | 'same_family'
  | 'unknown_builder'
  | 'none';

export type CriticProviderOrigin =
  | 'production'
  | 'mock_fixture'
  | 'mock_sdk';

export interface CriticResult {
  enabled: boolean;
  mode: 'task_first_then_diff' | 'parallel_specialists' | 'disabled';
  models: string[];
  diversity: CriticDiversity;
  cost_usd: number;
  budget_cap_usd: number;
  findings: CriticFinding[];
  is_mock?: boolean;
  provider_origin?: CriticProviderOrigin;
  budget_overshot?: boolean;
  completion_status?: CriticCompletionStatus;
  stage1_completed?: boolean;
  stage2_completed?: boolean;
  llm_calls_made?: number;
  parse_errors?: string[];
  execution_errors?: string[];
  diff_truncated?: boolean;
  omitted_files?: string[];
  deleted_files?: string[];
  specialists_succeeded?: number;
  specialists_failed?: number;
}

export interface HoldoutSpec {
  id: string;
  work_id: string;
  contract_id?: string;
  mode: 'soft_check' | 'hard_gate';
  command: string;
  args?: string[];
  stdin_payload: string;
  timeout_ms?: number;
  queries_used: number;
  max_queries: number;
  promoted_by?: 'human_pinned' | 'base_rev_passed';
  executable?: boolean;
  assertions_count?: number;
  created_at: string;
}

export interface HoldoutBudget {
  queries_used: number;
  max_queries: number;
  exhausted?: boolean;
}

export type PolicyAction = 'DENY' | 'ASK' | 'ALLOW';

export interface PolicyRule {
  action: PolicyAction;
  target: 'path' | 'egress' | 'secret';
  pattern: string;
  reason: string;
}

export interface PolicyProfile {
  schema_version: 2;
  precedence: 'DENY > ASK > ALLOW';
  protected_paths: string[];
  secret_files: string[];
  forbidden_egress: string[];
  rules: PolicyRule[];
  generated_at: string;
}

export interface PolicyAuditResult {
  clean: boolean;
  violations: Array<{
    event: ToolTraceEvent;
    rule: PolicyRule;
  }>;
}

export interface EvidenceBundle {
  schema_version: 2;
  id: string;
  work_id: string;
  base_rev: string;
  anchor_rev: string;
  tier: VerificationTier;
  sandbox_driver: SandboxDriverKind;
  verdict: Verdict;
  evidence_level: OrdinalEvidenceLevel;
  calibrated_probability: number | null;
  raw_score?: number;
  calibration_event?: 'pass_valid';
  routing: RoutingDecision;
  tamper_radar: TamperRadarResult;
  probes: ProbeResult[];
  critic: CriticResult;
  holdout_budget: HoldoutBudget;
  policy_audit?: PolicyAuditResult;
  ach?: AchResult;
  revisit_triggers?: RevisitTriggerState;
  created_at: string;
}

export interface DSSESignature {
  keyid: string;
  sig: string;
}

export interface DSSEEnvelope {
  payloadType: string;
  payload: string;
  signatures: DSSESignature[];
}

export interface TierPolicyConfig {
  enabled: boolean;
  max_cost_pct_of_builder: number;
  max_cost_usd: number;
  timeout_ms: number;
}

export interface VerifyConfig {
  schema_version: 2;
  project_name?: string;
  host_pubkey_fingerprint: string;
  protected_paths: string[];
  low_risk_auto_allowlist: string[];
  allowed_sentinel_errors: string[];
  forbidden_egress: string[];
  secret_files: string[];
  holdout_query_budget: number;
  tiers: Record<VerificationTier, TierPolicyConfig>;
  probes: Record<string, ProbeDefinition>;
}

export interface CleanroomExecOptions {
  workspaceDir: string;
  command: string;
  args?: string[];
  cwd?: string;
  stdin?: string | Buffer;
  timeoutMs?: number;
  maxCaptureBytes?: number;
  maxTotalOutputBytes?: number;
  allowUnsandboxed?: boolean;
  extraEnvAllowlist?: Record<string, string>;
  projectConfigDir?: string;
  hostDataDir?: string;
  rejectHardlinks?: boolean;
}

export interface CleanroomExecResult {
  driver: SandboxDriverKind;
  exit_code: number;
  signal?: string | null;
  duration_ms: number;
  stdout: string;
  stderr: string;
  log_truncated: boolean;
  total_output_bytes: number;
  killed_reason?: CleanroomKilledReason;
}

export interface SandboxDriverProbe {
  platform: NodeJS.Platform;
  preferredDriver: SandboxDriverKind;
  available: boolean;
  reason?: string;
}

export type SecurityViolationKind =
  | 'symlink_escape'
  | 'hardlink_detected'
  | 'fifo_detected'
  | 'socket_detected'
  | 'device_detected'
  | 'path_escape'
  | 'sensitive_dir_access';

export interface WorkspaceViolation {
  kind: SecurityViolationKind;
  path: string;
  target?: string;
  message: string;
}

export interface WorkspaceSecurityReport {
  clean: boolean;
  rootDir: string;
  scannedFiles: number;
  violations: WorkspaceViolation[];
}

export interface KeypairInfo {
  privateKeyPem: string;
  publicKeyPem: string;
  keyid: string;
}

export interface DSSEVerifyResult {
  valid: boolean;
  reason?: string;
  payload?: EvidenceBundle;
  keyid?: string;
}

export interface BundleArtifactInput {
  name: string;
  content: Buffer | string;
  target:
    | { kind: 'probe'; probeId: string }
    | { kind: 'finding'; findingId: string };
}

export interface BundleViewOptions {
  provenOnly?: boolean;
  forWorker?: boolean;
}

export interface SanitizedEvidenceBundle {
  schema_version: 2;
  id: string;
  work_id: string;
  verdict: Verdict;
  evidence_level: OrdinalEvidenceLevel;
  routing: RoutingDecision;
  tamper_radar: TamperRadarResult;
  public_probes: ProbeResult[];
  secret_holdouts_summary: {
    total: number;
    passed: number;
    failed: number;
  };
  findings: Array<{
    id: string;
    grade: FindingGrade;
    category: string;
    worker_safe_summary: string;
    location?: string;
    falsification?: FalsificationResult;
  }>;
  holdout_budget: HoldoutBudget;
  created_at: string;
}

export interface FileDiffCoverage {
  file: string;
  changedLines: number[];
  coveredLines: number[];
  uncoveredLines: number[];
  coveragePct: number | null;
}

export interface CoverageReport {
  diff_line_coverage_pct: number | null;
  changedFiles: string[];
  files: Record<string, FileDiffCoverage>;
  zeroCoverageProductionFiles: string[];
}

// ============================================================================
// Milestone 2 (M2) Types — Holdouts, L3 Task-First Critic, Falsification & Domain Packs
// ============================================================================

export interface HoldoutRecord {
  schema_version: 2;
  work_id: string;
  repo_id?: string;
  holdouts: HoldoutSpec[];
  queries_used: number;
  max_queries: number;
  exhausted: boolean;
  created_at: string;
  updated_at: string;
}

export interface HoldoutGenerationOptions {
  work_id: string;
  contracts: ContractSpec[];
  contract_path?: string;
  base_dir?: string;
  stage_dir?: string;
  max_queries?: number;
  mode?: 'soft_check' | 'hard_gate';
  host_dir?: string;
  project_dir?: string;
}

export interface HoldoutExecutionResult {
  holdout_id: string;
  contract_id?: string;
  mode: 'soft_check' | 'hard_gate';
  probe_result: ProbeResult;
  base_rev_exit_code?: number;
  head_rev_exit_code: number;
  disputed_spec: boolean;
  summary: string;
}

export type WorkerSanitizedProjection = SanitizedEvidenceBundle & {
  budget_exhausted?: boolean;
  feedback_halted?: boolean;
  escalation_reason?: string;
  contract_ids?: string[];
};

export type ModelFamily =
  | 'anthropic'
  | 'openai'
  | 'google'
  | 'deepseek'
  | 'other';

export interface CriticLLMRequest {
  stage: 'task_first_checklist' | 'diff_analysis' | 'repro_repair';
  system_prompt: string;
  user_prompt: string;
  model?: string;
  max_tokens?: number;
  temperature?: number;
  metadata?: Record<string, unknown>;
}

export interface CriticLLMResponse {
  content: string;
  model: string;
  family: ModelFamily;
  cost_usd: number;
  tokens_in?: number;
  tokens_out?: number;
}

export interface CriticLLMProvider {
  name: string;
  defaultModel: string;
  family: ModelFamily;
  availableModels?: string[];
  isMock?: boolean;
  providerOrigin?: CriticProviderOrigin;
  complete(req: CriticLLMRequest): Promise<CriticLLMResponse>;
}

export interface CriticConfig {
  tier: VerificationTier;
  builder_model?: string;
  builder_cost_usd?: number;
  max_cost_usd?: number;
  provider?: CriticLLMProvider;
  providers?: CriticLLMProvider[];
  max_repro_attempts?: number;
  repro_timeout_ms?: number;
  allow_unsandboxed?: boolean;
  project_config_dir?: string;
  host_data_dir?: string;
}

export interface ChecklistItem {
  id: string;
  requirement: string;
  contract_id?: string;
  weight: number;
  check_hint?: string;
}

export interface CriticHypothesis {
  id: string;
  checklist_item_id?: string;
  category: string;
  summary: string;
  worker_safe_summary: string;
  location?: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  repro_script?: {
    language: 'node' | 'python' | 'sh' | 'go';
    filename?: string;
    code: string;
    command?: string;
    args?: string[];
  };
  expected_base?: 'pass' | 'any';
  target_contract_id?: string;
}

export interface FalsificationAttempt {
  attempt: number;
  rev: 'base_rev' | 'anchor_rev';
  exit_code: number;
  killed_reason?: CleanroomKilledReason;
  duration_ms: number;
  harness_error: boolean;
  stdout_preview?: string;
  stderr_preview?: string;
}

export type DomainProbeType = 'research' | 'financial' | 'web' | 'legal';

export interface DomainProbeFinding {
  id: string;
  domain: DomainProbeType;
  grade: FindingGrade;
  check: string;
  summary: string;
  worker_safe_summary: string;
  location?: string;
  details?: Record<string, unknown>;
}

export interface DomainProbeInput {
  domain: DomainProbeType;
  workspace_dir: string;
  artifact_paths?: string[];
  data?: Record<string, unknown>;
  allow_unsandboxed?: boolean;
  timeout_ms?: number;
  base_workspace_dir?: string;
}

export interface DomainProbeResult {
  domain: DomainProbeType;
  probe_id: string;
  passed: boolean;
  status?: ProbeExecutionStatus;
  executed_checks?: number;
  status_reason?: string;
  proven_defects: DomainProbeFinding[];
  advisory_notes: DomainProbeFinding[];
  metrics: Record<string, number | string | boolean>;
  duration_ms: number;
  summary: string;
}

// ============================================================================
// Milestone 3 (M3) Types — ACH Mutants, Parallel Specialists, Calibration & Revisit Triggers
// ============================================================================

export type MutantKind =
  | 'operator_flip'
  | 'boolean_negation'
  | 'error_guard_omission'
  | 'off_by_one'
  | 'exit_code_mutation'
  | 'fallback_omission';

export type MutantStatus =
  | 'KILLED'
  | 'SURVIVED'
  | 'EQUIVALENT_FILTERED'
  | 'RUBFAKE_SUPPRESSED'
  | 'TIMEOUT_ERROR';

export interface MutantSpec {
  id: string;
  file: string;
  symbol?: string;
  line: number;
  kind: MutantKind;
  original_snippet: string;
  mutated_snippet: string;
  status: MutantStatus;
  suppression_reason?: string;
  catching_test?: string;
  duration_ms?: number;
}

export interface CatchingTestResult {
  mutant_id: string;
  file: string;
  head_rev_passed: boolean;
  mutant_failed: boolean;
  killed: boolean;
  verified?: boolean;
  classification?: 'verified_catching' | 'candidate' | 'preexisting_kill';
  duration_ms: number;
  test_code?: string;
  stdout_preview?: string;
  stderr_preview?: string;
}

export type BaselineTestStatus = 'passed' | 'failed' | 'harness_error' | 'skipped';

export interface AchResult {
  enabled: boolean;
  changed_files: string[];
  total_generated: number;
  killed: number;
  survived: number;
  equivalent_filtered: number;
  rubfake_suppressed: number;
  timeout_errors: number;
  mutation_score_pct: number | null;
  mutants: MutantSpec[];
  catching_tests: CatchingTestResult[];
  duration_ms: number;
  baseline_test_status?: BaselineTestStatus;
  baseline_test_exit_code?: number;
  baseline_test_error?: string;
}

export type SpecialistRole = 'logic' | 'security' | 'domain_visual';

export interface ParallelSpecialistResult {
  role: SpecialistRole;
  model: string;
  family: ModelFamily;
  checklist: ChecklistItem[];
  hypotheses: CriticHypothesis[];
  cost_usd: number;
  stage1_saw_diff: boolean;
  error?: string;
}

export type HumanResolutionOutcome =
  | 'confirmed'
  | 'false_alarm'
  | 'fast_escape'
  | 'clean';

export interface HumanResolutionRecord {
  bundle_id: string;
  work_id?: string;
  outcome: HumanResolutionOutcome;
  tier?: VerificationTier;
  evidence_level?: OrdinalEvidenceLevel;
  raw_score: number | null;
  had_proven_finding?: boolean;
  resolved_by?: string;
  notes?: string;
  resolved_at: string;
  updated_at?: string;
}

export type CalibrationMethod = 'isotonic' | 'platt';

export interface CalibrationModel {
  schema_version: 2;
  method: CalibrationMethod;
  unlocked: boolean;
  experimental?: boolean;
  sample_count: number;
  unique_bundles_count?: number;
  min_samples_required: number;
  ece: number | null;
  max_ece_allowed: number;
  evaluation_method?: 'cv_5fold' | 'holdout_split' | 'in_sample';
  bins?: Array<{
    lower: number;
    upper: number;
    count: number;
    avg_pred: number;
    empirical_rate: number;
  }>;
  isotonic_points?: Array<{ x: number; y: number }>;
  platt_params?: { a: number; b: number };
  trained_at: string;
  lock_reason?: string;
}

export interface RevisitPolicyOverrides {
  required_repro_runs: number;
  require_base_rev_differential: boolean;
  expanded_rubfake_exemptions: boolean;
  promote_base_docstring_witness_to_fast: boolean;
}

export interface RevisitTriggerState {
  anti_honk_active: boolean;
  false_alarm_rate: number;
  resolved_proven_count: number;
  false_alarm_count: number;
  fast_escape_guard_active: boolean;
  fast_escape_rate: number;
  fast_pass_count: number;
  fast_escape_count: number;
  overrides: RevisitPolicyOverrides;
  evaluated_at: string;
}
