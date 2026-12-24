import type {
  CriticDiversity,
  CriticLLMProvider,
  CriticLLMRequest,
  CriticLLMResponse,
  CriticProviderOrigin,
  ModelFamily,
  RoutingDecision,
  VerificationTier,
} from '../types/index.js';

/**
 * Detects the underlying vendor/model family from a model identifier string.
 */
export function detectModelFamily(modelName?: string): ModelFamily {
  if (!modelName) return 'other';
  const lower = modelName.toLowerCase();
  if (lower.includes('claude') || lower.includes('anthropic')) {
    return 'anthropic';
  }
  if (
    lower.includes('gpt-') ||
    lower.includes('gpt4') ||
    lower.includes('openai') ||
    lower.includes('codex') ||
    /\bo[134](-|$)/.test(lower)
  ) {
    return 'openai';
  }
  if (lower.includes('gemini') || lower.includes('google') || lower.includes('palm')) {
    return 'google';
  }
  if (lower.includes('deepseek')) {
    return 'deepseek';
  }
  return 'other';
}

/**
 * Computes the maximum critic spend budget per DESIGN.md Section 5:
 * - fast: $0
 * - standard: <= 15% of builder_cost_usd (project max_cost_pct_of_builder cannot exceed 15%), capped at $0.15
 * - milestone: <= 25% of builder_cost_usd (project max_cost_pct_of_builder cannot exceed 25%), capped at $0.50
 * Strictly honors `projectMaxCostUsd` and `projectMaxCostPctOfBuilder` (including 0) by taking the minimum across all caps.
 */
export function computeCriticBudgetCap(
  tier: VerificationTier,
  builderCostUsd?: number,
  projectMaxCostUsd?: number,
  projectMaxCostPctOfBuilder?: number,
): number {
  if (tier === 'fast') return 0;
  let cap = tier === 'milestone' ? 0.5 : 0.15;
  if (typeof projectMaxCostUsd === 'number' && Number.isFinite(projectMaxCostUsd)) {
    cap = Math.min(cap, Math.max(0, projectMaxCostUsd));
  }
  const tierHardPct = tier === 'milestone' ? 0.25 : 0.15;
  const effectivePct =
    typeof projectMaxCostPctOfBuilder === 'number' &&
    Number.isFinite(projectMaxCostPctOfBuilder)
      ? Math.min(tierHardPct, Math.max(0, projectMaxCostPctOfBuilder) / 100)
      : tierHardPct;
  if (effectivePct === 0) {
    cap = 0;
  } else if (builderCostUsd !== undefined && Number.isFinite(builderCostUsd)) {
    cap = Math.min(cap, Math.max(0, builderCostUsd) * effectivePct);
  }
  return cap;
}

/**
 * Enforces hard concurrency-safe cost circuit breaking across parallel specialists,
 * Stage 1, Stage 2, and repair calls using upfront reservation + settlement.
 */
export class CostCircuitBreaker {
  readonly budgetCapUsd: number;
  private spent = 0;
  private reserved = 0;
  private readonly reservations = new Map<string, number>();
  private seq = 0;
  private tripped = false;
  private overshot = false;

  constructor(budgetCapUsd: number) {
    this.budgetCapUsd = Math.max(0, budgetCapUsd);
  }

  get spentUsd(): number {
    return this.spent;
  }

  get reservedUsd(): number {
    return this.reserved;
  }

  get isTripped(): boolean {
    return this.tripped;
  }

  get overshotCap(): boolean {
    return this.overshot;
  }

  remainingUsd(): number {
    return Math.max(0, this.budgetCapUsd - (this.spent + this.reserved));
  }

  canSpend(estimatedCostUsd = 0): boolean {
    if (this.tripped) return false;
    const amount = Math.max(0, estimatedCostUsd);
    if (this.budgetCapUsd === 0) return amount === 0;
    return this.spent + this.reserved + amount <= this.budgetCapUsd + 1e-9;
  }

  /**
   * Synchronously reserves `estimatedCostUsd` before an async LLM call starts
   * so concurrent `Promise.all` specialists cannot collectively overshoot `budgetCapUsd`.
   */
  reserve(estimatedCostUsd: number): {
    granted: boolean;
    reservationId: string;
    reservedUsd: number;
  } {
    const amount = Math.max(0, estimatedCostUsd);
    if (this.tripped) {
      return { granted: false, reservationId: '', reservedUsd: 0 };
    }
    if (this.budgetCapUsd === 0 && amount > 0) {
      this.tripped = true;
      return { granted: false, reservationId: '', reservedUsd: 0 };
    }
    if (this.spent + this.reserved + amount > this.budgetCapUsd + 1e-9) {
      this.tripped = true;
      return { granted: false, reservationId: '', reservedUsd: 0 };
    }
    const reservationId = `res-${++this.seq}`;
    this.reservations.set(reservationId, amount);
    this.reserved += amount;
    return { granted: true, reservationId, reservedUsd: amount };
  }

  /**
   * Settles a prior reservation with the actual incurred cost.
   */
  settle(
    reservationId: string,
    actualCostUsd: number,
  ): { allowed: boolean; tripped: boolean; overshot: boolean } {
    const prev = this.reservations.get(reservationId);
    if (prev !== undefined) {
      this.reservations.delete(reservationId);
      this.reserved = Math.max(0, this.reserved - prev);
    }
    this.spent += Math.max(0, actualCostUsd);
    if (this.spent > this.budgetCapUsd + 1e-9) {
      this.tripped = true;
      this.overshot = true;
      return { allowed: false, tripped: true, overshot: true };
    }
    return { allowed: true, tripped: false, overshot: false };
  }

  /**
   * Releases an unused reservation (e.g. if the provider call threw before completing).
   */
  release(reservationId: string): void {
    const prev = this.reservations.get(reservationId);
    if (prev !== undefined) {
      this.reservations.delete(reservationId);
      this.reserved = Math.max(0, this.reserved - prev);
    }
  }

  record(costUsd: number): { allowed: boolean; tripped: boolean; overshot: boolean } {
    this.spent += Math.max(0, costUsd);
    if (this.spent > this.budgetCapUsd + 1e-9) {
      this.tripped = true;
      this.overshot = true;
      return { allowed: false, tripped: true, overshot: true };
    }
    return { allowed: true, tripped: false, overshot: false };
  }
}

export function resolveProviderOrigin(provider: CriticLLMProvider): {
  isMock: boolean;
  providerOrigin: CriticProviderOrigin;
} {
  const providerOrigin: CriticProviderOrigin =
    provider.providerOrigin ?? (provider.isMock ? 'mock_sdk' : 'production');
  const isMock = provider.isMock ?? providerOrigin !== 'production';
  return { isMock, providerOrigin };
}

export interface CriticExecutionPlan {
  provider: CriticLLMProvider | null;
  selectedModel: string | null;
  diversity: CriticDiversity;
  routingCeiling: RoutingDecision;
  singleProviderFallback: boolean;
  reason?: string;
}

/**
 * Selects a Critic provider enforcing DESIGN.md Section 5 Single-Provider (1-Key BYOK)
 * Graceful Degradation:
 * - Prefers a cross-family provider ONLY when both builderModel and critic family are known
 *   (!== 'other') and belong to distinct families (`diversity: 'cross_family'`).
 * - When builderModel is omitted or resolves to `'other'`, marks `diversity: 'unknown_builder'`
 *   and caps routing at `human_spot_check` unless a `hard_gate` witness is present.
 * - When only same-family provider(s) exist, keeps the highest-capability provider,
 *   sets `diversity: 'same_family'`, and caps routing at `human_spot_check` unless a
 *   `hard_gate` witness is present.
 */
export function selectCriticExecutionPlan(opts: {
  builderModel?: string;
  providers: CriticLLMProvider[];
  hasHardGateWitness?: boolean;
}): CriticExecutionPlan {
  const providers = opts.providers.filter(Boolean);
  if (providers.length === 0) {
    return {
      provider: null,
      selectedModel: null,
      diversity: 'none',
      routingCeiling: 'human_required',
      singleProviderFallback: false,
      reason: 'No critic LLM provider configured',
    };
  }

  const builderFamily = detectModelFamily(opts.builderModel);
  const hasKnownBuilder =
    Boolean(opts.builderModel?.trim()) && builderFamily !== 'other';

  const getProviderFamily = (p: CriticLLMProvider): ModelFamily =>
    p.family !== 'other' ? p.family : detectModelFamily(p.defaultModel);

  const crossFamily = hasKnownBuilder
    ? providers.find((p) => {
        const fam = getProviderFamily(p);
        return fam !== 'other' && fam !== builderFamily;
      })
    : undefined;

  if (crossFamily) {
    const origin = resolveProviderOrigin(crossFamily);
    const blockedMock = origin.isMock || origin.providerOrigin === 'mock_fixture';
    return {
      provider: crossFamily,
      selectedModel: crossFamily.defaultModel,
      diversity: 'cross_family',
      routingCeiling: blockedMock ? 'human_spot_check' : 'auto_promote',
      singleProviderFallback: false,
      ...(blockedMock
        ? { reason: 'Critic used mock provider; production auto_promote disabled' }
        : {}),
    };
  }

  const primary = providers[0]!;
  const primaryOrigin = resolveProviderOrigin(primary);
  const canAutoPromoteWithWitness = Boolean(opts.hasHardGateWitness) && !primaryOrigin.isMock;
  if (!hasKnownBuilder) {
    return {
      provider: primary,
      selectedModel: primary.defaultModel,
      diversity: 'unknown_builder',
      routingCeiling: canAutoPromoteWithWitness ? 'auto_promote' : 'human_spot_check',
      singleProviderFallback: true,
      reason:
        'Builder model family is unknown or omitted; cannot verify cross-family independence',
    };
  }

  // Single-provider BYOK fallback: keep primary capable model, enforce same_family ceiling
  return {
    provider: primary,
    selectedModel: primary.defaultModel,
    diversity: 'same_family',
    routingCeiling: canAutoPromoteWithWitness ? 'auto_promote' : 'human_spot_check',
    singleProviderFallback: true,
    reason:
      'Single-provider BYOK fallback: kept full-capability model with Task-first->Diff + executable falsification',
  };
}

export interface MockCriticProviderOptions {
  name?: string;
  defaultModel?: string;
  family?: ModelFamily;
  costPerCallUsd?: number;
  isMock?: boolean;
  providerOrigin?: CriticProviderOrigin;
  handler?: (
    req: CriticLLMRequest,
  ) => Promise<Partial<CriticLLMResponse> | string> | Partial<CriticLLMResponse> | string;
  responses?: Partial<Record<CriticLLMRequest['stage'], string>>;
}

/**
 * Deterministic mock/test CriticLLMProvider that records every incoming request
 * for strict Stage 1 diff-blindness and zero-CoT auditing.
 */
export class MockCriticProvider implements CriticLLMProvider {
  readonly name: string;
  readonly defaultModel: string;
  readonly family: ModelFamily;
  readonly isMock: boolean;
  readonly providerOrigin: CriticProviderOrigin;
  readonly estimatedCostPerCallUsd: number;
  readonly recordedRequests: CriticLLMRequest[] = [];
  private readonly costPerCallUsd: number;
  private readonly handler?: MockCriticProviderOptions['handler'];
  private readonly responses?: MockCriticProviderOptions['responses'];

  constructor(opts?: MockCriticProviderOptions) {
    this.name = opts?.name ?? 'mock-critic';
    this.defaultModel = opts?.defaultModel ?? 'claude-sonnet-5.5';
    this.family = opts?.family ?? detectModelFamily(this.defaultModel);
    const explicitProd = opts?.isMock === false || opts?.providerOrigin === 'production';
    this.isMock = opts?.isMock ?? !explicitProd;
    this.providerOrigin = opts?.providerOrigin ?? (this.isMock ? 'mock_sdk' : 'production');
    this.costPerCallUsd = opts?.costPerCallUsd ?? 0.01;
    this.estimatedCostPerCallUsd = this.costPerCallUsd;
    this.handler = opts?.handler;
    this.responses = opts?.responses;
  }

  async complete(req: CriticLLMRequest): Promise<CriticLLMResponse> {
    this.recordedRequests.push(req);

    if (this.handler) {
      const out = await this.handler(req);
      if (typeof out === 'string') {
        return {
          content: out,
          model: req.model ?? this.defaultModel,
          family: this.family,
          cost_usd: this.costPerCallUsd,
        };
      }
      return {
        content: out.content ?? '[]',
        model: out.model ?? req.model ?? this.defaultModel,
        family: out.family ?? this.family,
        cost_usd: out.cost_usd ?? this.costPerCallUsd,
        tokens_in: out.tokens_in,
        tokens_out: out.tokens_out,
      };
    }

    const mapped = this.responses?.[req.stage];
    return {
      content: mapped ?? '[]',
      model: req.model ?? this.defaultModel,
      family: this.family,
      cost_usd: this.costPerCallUsd,
    };
  }
}

export interface HttpCriticProviderOptions {
  name?: string;
  family: ModelFamily;
  defaultModel: string;
  apiKey?: string;
  baseUrl?: string;
  timeoutMs?: number;
  estimatedCostPerCallUsd?: number;
}

/**
 * Real HTTP LLM provider scaffolding for Anthropic / OpenAI / DeepSeek / Google APIs.
 * Fails explicitly when API key is missing or outbound network is unavailable.
 */
export class HttpCriticProvider implements CriticLLMProvider {
  readonly name: string;
  readonly family: ModelFamily;
  readonly defaultModel: string;
  readonly isMock = false;
  readonly providerOrigin: CriticProviderOrigin = 'production';
  readonly estimatedCostPerCallUsd: number;
  private readonly apiKey?: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;

  constructor(opts: HttpCriticProviderOptions) {
    this.name = opts.name ?? `http-${opts.family}`;
    this.family = opts.family;
    this.defaultModel = opts.defaultModel;
    this.estimatedCostPerCallUsd =
      opts.estimatedCostPerCallUsd !== undefined &&
      Number.isFinite(opts.estimatedCostPerCallUsd) &&
      opts.estimatedCostPerCallUsd > 0
        ? opts.estimatedCostPerCallUsd
        : 0.005;
    this.apiKey = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? 20_000;
    this.baseUrl =
      opts.baseUrl ??
      (opts.family === 'anthropic'
        ? 'https://api.anthropic.com/v1/messages'
        : opts.family === 'deepseek'
          ? 'https://api.deepseek.com/v1/chat/completions'
          : opts.family === 'google'
            ? 'https://generativelanguage.googleapis.com/v1beta'
            : 'https://api.openai.com/v1/chat/completions');
  }

  async complete(req: CriticLLMRequest): Promise<CriticLLMResponse> {
    if (!this.apiKey) {
      throw new Error(
        `HttpCriticProvider (${this.name}) cannot execute without an API key`,
      );
    }

    const model = req.model ?? this.defaultModel;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const isAnthropic = this.family === 'anthropic';
      const headers: Record<string, string> = isAnthropic
        ? {
            'content-type': 'application/json',
            'x-api-key': this.apiKey,
            'anthropic-version': '2023-06-01',
          }
        : {
            'content-type': 'application/json',
            authorization: `Bearer ${this.apiKey}`,
          };

      const body = isAnthropic
        ? {
            model,
            max_tokens: req.max_tokens ?? 2048,
            temperature: req.temperature ?? 0,
            system: req.system_prompt,
            messages: [{ role: 'user', content: req.user_prompt }],
          }
        : {
            model,
            max_tokens: req.max_tokens ?? 2048,
            temperature: req.temperature ?? 0,
            messages: [
              { role: 'system', content: req.system_prompt },
              { role: 'user', content: req.user_prompt },
            ],
          };

      const resp = await fetch(this.baseUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      if (!resp.ok) {
        const text = await resp.text().catch(() => '');
        throw new Error(`HTTP ${resp.status} from ${this.name}: ${text.slice(0, 300)}`);
      }

      const json = (await resp.json()) as Record<string, unknown>;
      let content = '';
      if (isAnthropic && Array.isArray(json.content)) {
        const first = json.content[0] as { text?: string } | undefined;
        content = first?.text ?? '';
      } else if (Array.isArray(json.choices)) {
        const first = json.choices[0] as { message?: { content?: string } } | undefined;
        content = first?.message?.content ?? '';
      }

      const usage = (json.usage ?? {}) as Record<string, number>;
      const tokensIn = usage.input_tokens ?? usage.prompt_tokens ?? 0;
      const tokensOut = usage.output_tokens ?? usage.completion_tokens ?? 0;
      const estimatedCost = (tokensIn * 3 + tokensOut * 15) / 1_000_000;

      return {
        content,
        model,
        family: this.family,
        cost_usd: estimatedCost,
        tokens_in: tokensIn,
        tokens_out: tokensOut,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
